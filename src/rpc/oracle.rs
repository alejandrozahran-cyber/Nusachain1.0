//! Phase 5/6 price oracle: signed median price feed, multi-asset
//! (phase 6: ZRAX + token symbols, deviation rejection + slash
//! evidence, per-asset staleness).
//!
//! Model:
//! - Oracles (env `ORACLE_ADDRESSES`; batch 25: operator fallback is
//!   dev-only — in production an empty list means nobody is an
//!   oracle, fail closed)
//!   submit observations via `POST /oracle/price`
//!   `{"oracle":"nusa1...","asset":"ZRAX","price_usd":1.25,"timestamp":123}`.
//!   The signed-request envelope binds signer == `oracle`
//!   (`actor_for_path`), admission checks the oracle role (403), and
//!   this handler re-checks membership deterministically at execution.
//!   `price_usd` accepts a JSON number or a decimal string. Phase 6:
//!   `asset` may be `ZRAX` or any token symbol (`DEMO`, ...); symbols
//!   are normalized to upper case. Price semantics: USD per *whole*
//!   unit of the asset; consumers value base-unit amounts as
//!   `amount / 10^decimals * price_usd` with the asset's own
//!   TokenRegistry decimals (phase 7; native ZRAX is 12 by
//!   definition).
//!   Sanity bounds: ZRAX $0.01..=$100 (phase 5), other assets
//!   $1e-8..=$1e9.
//! - State is one snapshot (module `"oracle"`):
//!   `{"v":1,"submissions":{"<ASSET>":{"<oracle>":{"price_usd":..,"timestamp":..}}},
//!     "deviations":[...],"slash_evidence":[...]}`
//!   — the latest submission per oracle per asset, plus phase 6
//!   deviation/slash-evidence records. It is replicated through the
//!   module log like every other module snapshot, so every validator
//!   computes the identical median. (`v` stays 1: extra fields are
//!   additive; a phase 5 binary restoring it keeps submissions and
//!   drops evidence.)
//! - Deviation guard (phase 6) + market-crash corroboration
//!   (phase 7): a submission deviating more than
//!   `ORACLE_MAX_DEVIATION_PCT` (default 10%) from the current fresh
//!   median of the *other* oracles (needs at least
//!   `ORACLE_DEVIATION_MIN_OBSERVATIONS`, default 2, other fresh
//!   observations — bootstrap submissions are not judged) is
//!   **rejected** (not inserted into the median), held as a pending
//!   deviation, recorded in `deviations`, and a slash-evidence
//!   record is stored (see [`OracleSlashEvidence`]).
//!   A genuine market crash is distinguished from a single deviant
//!   oracle by corroboration: when pending deviations from at
//!   least a 2/3 quorum of the *active* oracles for the asset
//!   (distinct oracles with a fresh accepted or pending observation,
//!   including the submitter; minimum 2) agree within a tight band
//!   (`ORACLE_CRASH_BAND_PCT`, default half the max deviation), the
//!   move is accepted as a market move — all corroborating pending
//!   observations and the current submission enter the median, and
//!   their slash evidence is retracted (removed from the snapshot,
//!   so a later slash-oracle fails evidence verification). A lone
//!   deviant, or deviants disagreeing with each other, stay rejected
//!   with slashable evidence. Staleness rules are unchanged: pending
//!   deviations expire with the staleness window (evidence remains).
//!   Honest limits: the first honest movers are still rejected
//!   until the quorum forms, and a slash executed in that window
//!   would hit an honest first mover — the slash path should apply
//!   a corroboration grace period (coordinator wiring, see
//!   CHANGES-PHASE7-HARDENING.md); 2/3 of active oracles colluding
//!   can move the price, the same trust assumption as BFT quorum;
//!   evidence proves deviation from the then-median, not intent.
//! - Batch 25 quorum: the median is only an effective price when at
//!   least `ORACLE_MIN_SUBMITTERS` **distinct** oracles have fresh
//!   submissions (default 3; production floor 3, cannot be lowered
//!   there). One or two submitters = no price, exactly like a stale
//!   feed — a single compromised/operator key can no longer set the
//!   price lending/stablecoin liquidate against. Stale submissions
//!   never count toward quorum.
//! - The effective price per asset is the **median** of submissions
//!   that are fresh relative to the deterministic execution clock
//!   (`deterministic_now_secs`, i.e. block timestamp during replicated
//!   execution): `|now - timestamp| <= ORACLE_STALE_SECS` (default
//!   300; per-asset override `ORACLE_STALE_SECS_<ASSET>`). Median of
//!   an even count is the mean of the two middle
//!   values. Sorting is by exact f64 total order, so the result is
//!   bit-identical on every node.
//! - No fresh submission = no price. Price-dependent handlers
//!   (stablecoin mint/burn/rebalance/liquidate, lending
//!   borrow/liquidate) fail with a clear error. There is **no silent
//!   fallback** to a caller-supplied price. The only escape hatch is
//!   an explicit dev seed: env `NUSA_PRICE_USD` is honoured **only**
//!   when `ORACLE_ALLOW_ENV_PRICE=1` (default off) **and never in
//!   production** (batch 25: it would bypass quorum), and responses
//!   then report `price_source: "env:NUSA_PRICE_USD (dev seed)"`.
//!   All validators must share the setting or state hashes diverge.
//!
//! `GET /oracle/price` returns
//! `{"asset":"ZRAX","price_usd":<median|null>,"submissions":<fresh count>,
//!   "stale":<bool>,"source":"oracle:median"|"env:..."|null,
//!   "observations":[{"oracle":..,"price_usd":..,"timestamp":..,"fresh":bool}]}`.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::auth;
use crate::core::module_log::deterministic_now_secs;

/// Sanity bounds for a submitted/seeded price (same as the old
/// stablecoin guard): $0.01..=$100 per ZRAX.
pub const MIN_PRICE_USD: f64 = 0.01;
pub const MAX_PRICE_USD: f64 = 100.0;

/// Batch 43: pure resolvers with hard caps. An unbounded stale
/// window lets ancient prices judge liquidations; an unbounded
/// deviation pct (e.g. 1e308) silently disables the deviation
/// guard; an unbounded min-observations keeps the feed in
/// unjudged bootstrap forever. Caps are safety bounds only —
/// defaults and in-range values are unchanged.
pub fn resolve_stale_window_secs(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.clamp(30, 86_400))
        .unwrap_or(300)
}

pub fn resolve_max_deviation_pct(raw: Option<&str>) -> f64 {
    raw.and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.min(100.0))
        .unwrap_or(10.0)
}

pub fn resolve_deviation_min_observations(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(32))
        .unwrap_or(2)
}

pub fn resolve_crash_band_pct(raw: Option<&str>, max_deviation_pct: f64) -> f64 {
    raw.and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.min(100.0))
        .unwrap_or_else(|| max_deviation_pct / 2.0)
}

pub fn stale_window_secs() -> i64 {
    stale_window_secs_for("ZRAX")
}

/// Phase 6 per-asset staleness: `ORACLE_STALE_SECS_<ASSET>` overrides
/// the global `ORACLE_STALE_SECS` (default 300) for that asset. Must be
/// identical on all validators.
pub fn stale_window_secs_for(asset: &str) -> i64 {
    let asset = normalize_asset(asset).unwrap_or_else(|_| "ZRAX".to_string());
    if asset != "ZRAX" {
        if let Ok(raw) = std::env::var(format!("ORACLE_STALE_SECS_{}", asset)) {
            return resolve_stale_window_secs(Some(&raw));
        }
    }
    resolve_stale_window_secs(std::env::var("ORACLE_STALE_SECS").ok().as_deref())
}

/// Phase 6: max allowed deviation from the current fresh median, in
/// percent (`ORACLE_MAX_DEVIATION_PCT`, default 10). Must be identical
/// on all validators.
pub fn max_deviation_pct() -> f64 {
    resolve_max_deviation_pct(std::env::var("ORACLE_MAX_DEVIATION_PCT").ok().as_deref())
}

/// Phase 6: other fresh observations required before the deviation
/// guard judges a submission (`ORACLE_DEVIATION_MIN_OBSERVATIONS`,
/// default 2). Below this the feed is bootstrapping and submissions
/// are accepted unjudged.
pub fn deviation_min_observations() -> usize {
    resolve_deviation_min_observations(
        std::env::var("ORACLE_DEVIATION_MIN_OBSERVATIONS")
            .ok()
            .as_deref(),
    )
}

/// Phase 7: tight band (percent) within which pending deviant
/// observations corroborate each other as a market move
/// (`ORACLE_CRASH_BAND_PCT`, default half of
/// [`max_deviation_pct`]). Must be identical on all validators.
pub fn crash_band_pct() -> f64 {
    resolve_crash_band_pct(
        std::env::var("ORACLE_CRASH_BAND_PCT").ok().as_deref(),
        max_deviation_pct(),
    )
}

/// Phase 7 quorum of active oracles needed to accept a market move:
/// ceil(2/3 * active), at least 2 (a single oracle never
/// corroborates itself).
pub fn crash_quorum(active_oracles: usize) -> usize {
    (2 * active_oracles).div_ceil(3).max(2)
}

/// Batch 25 default oracle quorum: distinct fresh submitters
/// required before a median counts as a price.
pub const DEFAULT_MIN_SUBMITTERS: usize = 3;

/// Batch 25 pure resolver for `ORACLE_MIN_SUBMITTERS`: default 3;
/// explicit values below 3 are honoured only outside production
/// (local dev with one oracle); production clamps to >= 3.
pub fn resolve_min_submitters(raw: Option<&str>, production: bool) -> usize {
    let v = raw
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_MIN_SUBMITTERS);
    if production {
        v.max(DEFAULT_MIN_SUBMITTERS)
    } else {
        v
    }
    .min(32)
}

/// Effective oracle quorum for this process. Must be identical on
/// all validators (bound into the consensus config hash).
pub fn min_submitters() -> usize {
    resolve_min_submitters(
        std::env::var("ORACLE_MIN_SUBMITTERS").ok().as_deref(),
        auth::production_env(),
    )
}

/// Normalize an asset symbol: trim, upper-case, 1..=16 chars of
/// `[A-Z0-9._-]`. `0xTOKEN_DEMO` resolves to `DEMO` so lending/DEX
/// asset names map onto the oracle symbol.
pub fn normalize_asset(asset: &str) -> Result<String, String> {
    let mut a = asset.trim().to_uppercase();
    if let Some(rest) = a.strip_prefix("0XTOKEN_") {
        a = rest.to_string();
    }
    if a.is_empty()
        || a.len() > 16
        || !a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("invalid oracle asset symbol {:?}", asset));
    }
    Ok(a)
}

/// Absolute deviation of `price` from `median`, in percent of median.
pub fn deviation_pct(price: f64, median: f64) -> f64 {
    if median == 0.0 {
        return f64::INFINITY;
    }
    ((price - median) / median * 100.0).abs()
}

fn validate_price(price: f64) -> Result<f64, String> {
    validate_price_for("ZRAX", price)
}

fn validate_price_for(asset: &str, price: f64) -> Result<f64, String> {
    let (min, max) = if asset == "ZRAX" {
        (MIN_PRICE_USD, MAX_PRICE_USD)
    } else {
        (1e-8, 1e9)
    };
    if !price.is_finite() || !(min..=max).contains(&price) {
        return Err(format!(
            "invalid price_usd {} for {}: must be between {} and {}",
            price, asset, min, max
        ));
    }
    Ok(price)
}

/// Phase 6 slash evidence for a provably deviant oracle submission.
/// The submission itself arrived as a signed module op; this record
/// captures everything the handler can see. The coordinator wires it
/// to staking slash by attaching the op envelope
/// (`signer`/`pubkey`/`nonce`/`timestamp`/`signature` from the
/// `ModuleOp`) and submitting e.g.
/// `POST /validator/slash-oracle {"validator":<oracle>,"reporter":<reporter>,
///  "evidence":{...this record..., "envelope":{...}}}` — execution
/// re-verifies: envelope signer == `oracle`, signature over the
/// canonical op payload, body price/asset/timestamp == record, and
/// `evidence_id` not in `slashed_evidence` (dedupe). Slashing only
/// bites if the oracle also has validator stake; an oracle without
/// stake can only be removed from `ORACLE_ADDRESSES` (documented).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OracleSlashEvidence {
    /// sha256 hex of the canonical evidence string; dedupe key.
    pub evidence_id: String,
    pub oracle: String,
    pub asset: String,
    pub submitted_price_usd: f64,
    pub median_price_usd: f64,
    pub deviation_pct: f64,
    pub max_deviation_pct: f64,
    /// Fresh other-oracle observations the median was computed from.
    pub observations: usize,
    /// Submission timestamp (unix seconds, as submitted).
    pub timestamp: i64,
    /// Deterministic execution clock when judged.
    pub judged_at: i64,
}

fn slash_evidence_id(oracle: &str, asset: &str, price: f64, median: f64, timestamp: i64) -> String {
    use sha2::{Digest, Sha256};
    // f64 bits, not decimal formatting: identical on every node.
    let material = format!(
        "nusa-oracle-deviation:v1:{}:{}:{:016x}:{:016x}:{}",
        oracle,
        asset,
        price.to_bits(),
        median.to_bits(),
        timestamp
    );
    format!("0x{}", hex::encode(Sha256::digest(material.as_bytes())))
}

/// Median with deterministic ordering. Empty input -> None.
pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SubmitPriceRequest {
    pub oracle: String,
    #[serde(default = "default_asset")]
    pub asset: String,
    /// JSON number or decimal string.
    pub price_usd: serde_json::Value,
    /// Observation time (unix seconds). Defaults to the deterministic
    /// execution clock when omitted.
    #[serde(default)]
    pub timestamp: Option<i64>,
}

fn default_asset() -> String {
    "ZRAX".to_string()
}

#[derive(Debug, Clone)]
struct Observation {
    price_usd: f64,
    timestamp: i64,
}

/// Phase 7: a rejected deviant submission held for market-crash
/// corroboration. `evidence_id` links to its slash-evidence record,
/// retracted if a quorum corroborates the move.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PendingDeviation {
    pub oracle: String,
    pub asset: String,
    pub price_usd: f64,
    pub timestamp: i64,
    pub evidence_id: String,
}

#[derive(Clone, Default)]
pub struct OracleService {
    /// asset -> oracle -> latest observation
    submissions: Arc<RwLock<HashMap<String, HashMap<String, Observation>>>>,
    /// Phase 6: recorded deviant submissions (rejected), oldest first.
    deviations: Arc<RwLock<Vec<OracleSlashEvidence>>>,
    /// Phase 7: asset -> oracle -> pending deviant observation.
    pending: Arc<RwLock<HashMap<String, HashMap<String, PendingDeviation>>>>,
}

impl OracleService {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn snapshot(&self) -> serde_json::Value {
        let submissions = self.submissions.read().await;
        let assets: serde_json::Map<String, serde_json::Value> = submissions
            .iter()
            .map(|(asset, per_oracle)| {
                let oracles: serde_json::Map<String, serde_json::Value> = per_oracle
                    .iter()
                    .map(|(oracle, obs)| {
                        (
                            oracle.clone(),
                            json!({"price_usd": obs.price_usd, "timestamp": obs.timestamp}),
                        )
                    })
                    .collect();
                (asset.clone(), serde_json::Value::Object(oracles))
            })
            .collect();
        let deviations = self.deviations.read().await;
        let pending = self.pending.read().await;
        json!({
            "v": 1,
            "submissions": assets,
            // Additive phase 6 fields (v stays 1, see module doc).
            "deviations": serde_json::to_value(&*deviations).unwrap_or_else(|_| json!([])),
            "slash_evidence": serde_json::to_value(&*deviations).unwrap_or_else(|_| json!([])),
            // Additive phase 7 field.
            "pending_deviations": serde_json::to_value(&*pending)
                .unwrap_or_else(|_| json!({})),
        })
    }

    /// Phase 6: recorded slash evidence for deviant submissions,
    /// oldest first. Coordinator: see [`OracleSlashEvidence`].
    pub async fn slash_evidence(&self) -> Vec<OracleSlashEvidence> {
        self.deviations.read().await.clone()
    }

    /// Phase 7: pending deviant observations awaiting market-move
    /// corroboration, sorted by (asset, oracle).
    pub async fn pending_deviations(&self) -> Vec<PendingDeviation> {
        let pending = self.pending.read().await;
        let mut out: Vec<PendingDeviation> =
            pending.values().flat_map(|m| m.values().cloned()).collect();
        out.sort_by(|a, b| (&a.asset, &a.oracle).cmp(&(&b.asset, &b.oracle)));
        out
    }

    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let obj = v.as_object().ok_or("oracle snapshot must be an object")?;
        if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported oracle snapshot version".to_string());
        }
        let assets = obj
            .get("submissions")
            .and_then(|x| x.as_object())
            .ok_or("oracle snapshot missing 'submissions'")?;
        // Batch 68 restore invariants: asset keys that normalize
        // to the same symbol ("ZRAX" vs "0xTOKEN_ZRAX" vs "zrax")
        // must not silently overwrite each other, oracle keys
        // must be plausible submitter addresses, and snapshot
        // size is capped (a tampered snapshot must not install
        // an unbounded feed/evidence set). Timestamps are NOT
        // freshness-checked here: boot restore legitimately
        // carries stale observations, filtered on read.
        const MAX_ORACLE_ASSETS: usize = 256;
        const MAX_ORACLES_PER_ASSET: usize = 256;
        const MAX_DEVIATIONS: usize = 10_000;
        if assets.len() > MAX_ORACLE_ASSETS {
            return Err("oracle snapshot exceeds asset cap".to_string());
        }
        let mut parsed: HashMap<String, HashMap<String, Observation>> = HashMap::new();
        for (asset, per_oracle) in assets {
            let asset_norm = normalize_asset(asset)?;
            if parsed.contains_key(&asset_norm) {
                return Err(format!(
                    "oracle snapshot asset {} collides after normalization",
                    asset
                ));
            }
            let per_oracle = per_oracle
                .as_object()
                .ok_or("oracle snapshot asset entry must be an object")?;
            if per_oracle.len() > MAX_ORACLES_PER_ASSET {
                return Err("oracle snapshot exceeds oracles-per-asset cap".to_string());
            }
            let mut map = HashMap::new();
            for (oracle, obs) in per_oracle {
                if oracle.trim().is_empty() || oracle.starts_with("system:") || oracle.len() > 128 {
                    return Err(format!(
                        "oracle snapshot invalid oracle address {:?}",
                        oracle
                    ));
                }
                let price = obs
                    .get("price_usd")
                    .and_then(|x| x.as_f64())
                    .ok_or("oracle snapshot observation missing price_usd")?;
                validate_price_for(&asset_norm, price)?;
                let timestamp = obs
                    .get("timestamp")
                    .and_then(|x| x.as_i64())
                    .filter(|t| *t >= 0)
                    .ok_or("oracle snapshot observation missing/invalid timestamp")?;
                map.insert(
                    oracle.clone(),
                    Observation {
                        price_usd: price,
                        timestamp,
                    },
                );
            }
            parsed.insert(asset_norm, map);
        }
        // Phase 6 deviations (absent in phase 5 snapshots).
        let deviations: Vec<OracleSlashEvidence> = match obj.get("deviations") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|e| format!("oracle snapshot deviations invalid: {}", e))?,
            None => Vec::new(),
        };
        // Phase 7 pending deviations (absent in phase <=6 snapshots).
        let pending: HashMap<String, HashMap<String, PendingDeviation>> =
            match obj.get("pending_deviations") {
                Some(v) => serde_json::from_value(v.clone())
                    .map_err(|e| format!("oracle snapshot pending_deviations invalid: {}", e))?,
                None => HashMap::new(),
            };
        if deviations.len() > MAX_DEVIATIONS {
            return Err("oracle snapshot exceeds deviations cap".to_string());
        }
        {
            let mut seen_evidence = std::collections::HashSet::new();
            for d in &deviations {
                let asset_norm = normalize_asset(&d.asset)?;
                validate_price_for(&asset_norm, d.submitted_price_usd)?;
                if !d.median_price_usd.is_finite()
                    || d.median_price_usd <= 0.0
                    || !d.deviation_pct.is_finite()
                    || d.deviation_pct < 0.0
                    || d.oracle.trim().is_empty()
                    || d.evidence_id.trim().is_empty()
                {
                    return Err("oracle snapshot deviation record invalid".to_string());
                }
                // Evidence id is a deterministic hash of the
                // record; a forged id breaks slash dedupe binding.
                if d.evidence_id
                    != slash_evidence_id(
                        &d.oracle,
                        &asset_norm,
                        d.submitted_price_usd,
                        d.median_price_usd,
                        d.timestamp,
                    )
                {
                    return Err("oracle snapshot deviation evidence_id mismatch".to_string());
                }
                if !seen_evidence.insert(d.evidence_id.clone()) {
                    return Err("oracle snapshot duplicate deviation evidence".to_string());
                }
            }
        }
        if pending.len() > MAX_ORACLE_ASSETS {
            return Err("oracle snapshot exceeds pending asset cap".to_string());
        }
        for (asset, per_oracle) in &pending {
            let asset_norm = normalize_asset(asset)?;
            if per_oracle.len() > MAX_ORACLES_PER_ASSET {
                return Err("oracle snapshot exceeds pending oracles-per-asset cap".to_string());
            }
            for (oracle_key, entry) in per_oracle {
                // Key/entry binding: corroboration logic keys by
                // (asset, oracle); a mismatched entry could
                // corroborate as a different oracle.
                if oracle_key != &entry.oracle || normalize_asset(&entry.asset)? != asset_norm {
                    return Err("oracle snapshot pending deviation key/entry mismatch".to_string());
                }
                validate_price_for(&asset_norm, entry.price_usd)?;
            }
        }
        *self.submissions.write().await = parsed;
        *self.deviations.write().await = deviations;
        *self.pending.write().await = pending;
        Ok(())
    }

    /// Record one oracle observation. Role membership is re-checked
    /// here so replicated execution rejects non-oracle submissions on
    /// every node even if a proposer included them.
    pub async fn submit_price(&self, req: SubmitPriceRequest) -> Result<serde_json::Value, String> {
        let oracle = auth::require_oracle(Some(&req.oracle))?;
        let asset = normalize_asset(&req.asset)?;
        let price = match &req.price_usd {
            serde_json::Value::Number(n) => n
                .as_f64()
                .ok_or_else(|| "price_usd is not a finite number".to_string())?,
            serde_json::Value::String(s) => s
                .trim()
                .parse::<f64>()
                .map_err(|_| format!("price_usd string is not a number: {:?}", s))?,
            _ => return Err("price_usd must be a number or decimal string".to_string()),
        };
        let price = validate_price_for(&asset, price)?;
        let now = deterministic_now_secs();
        let timestamp = req.timestamp.unwrap_or(now);
        // Reject observations far outside the staleness window: they
        // could never be fresh and would only pollute the snapshot.
        // (Window is symmetric so a slightly-fast oracle clock works.)
        let window = stale_window_secs_for(&asset);
        if (now as i128 - timestamp as i128).abs() > window as i128 {
            return Err(format!(
                "oracle timestamp {} is outside the {}s staleness window around {}",
                timestamp, window, now
            ));
        }
        // Phase 7: expire pending deviations outside the staleness
        // window (their slash evidence remains recorded).
        {
            let mut pending = self.pending.write().await;
            if let Some(per_oracle) = pending.get_mut(&asset) {
                per_oracle.retain(|_, entry| {
                    (now as i128 - entry.timestamp as i128).abs() <= window as i128
                });
            }
        }
        // Phase 6 deviation guard: judge against the fresh median of
        // the OTHER oracles (own previous observation excluded, so an
        // oracle cannot anchor the median to itself).
        let fresh_obs = self.fresh_observations(&asset).await;
        let others: Vec<f64> = fresh_obs
            .iter()
            .filter(|(o, _, _, fresh)| *fresh && o != &oracle)
            .map(|(_, p, _, _)| *p)
            .collect();
        let mut market_move_corroborators: Vec<PendingDeviation> = Vec::new();
        if others.len() >= deviation_min_observations() {
            if let Some(med) = median(&others) {
                let dev = deviation_pct(price, med);
                let max_dev = max_deviation_pct();
                if dev > max_dev {
                    // Phase 7 market-crash corroboration: pending
                    // deviants from other oracles agreeing with this
                    // price within the tight band. Active oracles =
                    // distinct oracles with a fresh accepted or
                    // pending observation, including the submitter.
                    let band = crash_band_pct();
                    let pending_for_asset: Vec<PendingDeviation> = self
                        .pending
                        .read()
                        .await
                        .get(&asset)
                        .map(|m| m.values().cloned().collect())
                        .unwrap_or_default();
                    let corroborators: Vec<PendingDeviation> = pending_for_asset
                        .iter()
                        .filter(|entry| {
                            entry.oracle != oracle && deviation_pct(entry.price_usd, price) <= band
                        })
                        .cloned()
                        .collect();
                    let mut active: std::collections::HashSet<&str> = fresh_obs
                        .iter()
                        .filter(|(_, _, _, fresh)| *fresh)
                        .map(|(o, _, _, _)| o.as_str())
                        .collect();
                    for entry in &pending_for_asset {
                        active.insert(entry.oracle.as_str());
                    }
                    active.insert(oracle.as_str());
                    let quorum = crash_quorum(active.len());
                    if corroborators.len() + 1 < quorum {
                        // Lone / uncorroborated deviant: rejected,
                        // held pending, slash evidence recorded.
                        let evidence = OracleSlashEvidence {
                            evidence_id: slash_evidence_id(&oracle, &asset, price, med, timestamp),
                            oracle: oracle.clone(),
                            asset: asset.clone(),
                            submitted_price_usd: price,
                            median_price_usd: med,
                            deviation_pct: dev,
                            max_deviation_pct: max_dev,
                            observations: others.len(),
                            timestamp,
                            judged_at: now,
                        };
                        let evidence_id = evidence.evidence_id.clone();
                        {
                            let mut deviations = self.deviations.write().await;
                            if !deviations.iter().any(|e| e.evidence_id == evidence_id) {
                                deviations.push(evidence);
                            }
                        }
                        self.pending
                            .write()
                            .await
                            .entry(asset.clone())
                            .or_default()
                            .insert(
                                oracle.clone(),
                                PendingDeviation {
                                    oracle: oracle.clone(),
                                    asset: asset.clone(),
                                    price_usd: price,
                                    timestamp,
                                    evidence_id: evidence_id.clone(),
                                },
                            );
                        return Err(format!(
                            "oracle submission rejected: {} price {} deviates {:.2}% from fresh median {} (max {}%); held pending market-move corroboration ({}/{} quorum), slash evidence {} recorded",
                            asset,
                            price,
                            dev,
                            med,
                            max_dev,
                            corroborators.len() + 1,
                            quorum,
                            evidence_id
                        ));
                    }
                    // Quorum corroborates: this is a market move, not
                    // a deviant oracle. Accept below and retract the
                    // corroborators' evidence.
                    market_move_corroborators = corroborators;
                }
            }
        }
        {
            let mut submissions = self.submissions.write().await;
            let per_oracle = submissions.entry(asset.clone()).or_default();
            for entry in &market_move_corroborators {
                per_oracle.insert(
                    entry.oracle.clone(),
                    Observation {
                        price_usd: entry.price_usd,
                        timestamp: entry.timestamp,
                    },
                );
            }
            per_oracle.insert(
                oracle.clone(),
                Observation {
                    price_usd: price,
                    timestamp,
                },
            );
        }
        {
            // Accepted submission clears the submitter's own pending
            // deviation; a corroborated market move also clears the
            // corroborators' pendings and retracts their evidence.
            let mut pending = self.pending.write().await;
            if let Some(per_oracle) = pending.get_mut(&asset) {
                per_oracle.remove(&oracle);
                for entry in &market_move_corroborators {
                    per_oracle.remove(&entry.oracle);
                }
            }
        }
        if !market_move_corroborators.is_empty() {
            let retract: std::collections::HashSet<&str> = market_move_corroborators
                .iter()
                .map(|e| e.evidence_id.as_str())
                .collect();
            self.deviations
                .write()
                .await
                .retain(|e| !retract.contains(e.evidence_id.as_str()));
        }
        let view = self.price_view_asset(&asset).await;
        Ok(json!({
            "success": true,
            "oracle": oracle,
            "asset": asset,
            "price_usd": price,
            "timestamp": timestamp,
            "median_price_usd": view["price_usd"],
            "fresh_submissions": view["submissions"],
            "market_move": !market_move_corroborators.is_empty(),
            "corroborated_by": market_move_corroborators.len(),
        }))
    }

    /// Observations for `asset` at the deterministic clock:
    /// (oracle, price, timestamp, fresh) sorted by oracle address.
    async fn fresh_observations(&self, asset: &str) -> Vec<(String, f64, i64, bool)> {
        let now = deterministic_now_secs();
        let window = stale_window_secs_for(asset);
        let submissions = self.submissions.read().await;
        let mut out: Vec<(String, f64, i64, bool)> = submissions
            .get(asset)
            .map(|per_oracle| {
                per_oracle
                    .iter()
                    .map(|(oracle, obs)| {
                        let fresh = (now as i128 - obs.timestamp as i128).abs() <= window as i128;
                        (oracle.clone(), obs.price_usd, obs.timestamp, fresh)
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Dev-seed price, only when explicitly enabled. Never silent:
    /// callers report the source string returned alongside.
    fn env_seed_price() -> Option<Result<f64, String>> {
        // Batch 25: the dev seed bypasses quorum by construction, so
        // it is dead in production even if explicitly enabled.
        if auth::production_env() {
            return None;
        }
        let allow = std::env::var("ORACLE_ALLOW_ENV_PRICE")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        if !allow {
            return None;
        }
        let raw = std::env::var("NUSA_PRICE_USD").ok()?;
        Some(
            raw.trim()
                .parse::<f64>()
                .map_err(|_| format!("NUSA_PRICE_USD is set but unparseable: {:?}", raw))
                .and_then(validate_price),
        )
    }

    /// Effective ZRAX/USD price (phase 5 API, unchanged semantics).
    pub async fn nusa_price_usd(&self) -> Result<(f64, &'static str), String> {
        self.asset_price_usd("ZRAX").await
    }

    /// Phase 6: effective USD price for any asset: median of fresh
    /// oracle submissions for that asset, else (ZRAX only) the
    /// explicit dev seed, else an error — fail safely, no
    /// caller-price fallback, no cross-asset substitution.
    /// Returns `(price, source)`.
    pub async fn asset_price_usd(&self, asset: &str) -> Result<(f64, &'static str), String> {
        let asset = normalize_asset(asset)?;
        let fresh: Vec<f64> = self
            .fresh_observations(&asset)
            .await
            .into_iter()
            .filter(|(_, _, _, fresh)| *fresh)
            .map(|(_, price, _, _)| price)
            .collect();
        let quorum = min_submitters();
        if fresh.len() >= quorum {
            if let Some(price) = median(&fresh) {
                return Ok((price, "oracle:median"));
            }
        }
        // Below quorum (or none fresh): only the explicit dev seed
        // may substitute, and it is dead in production. Distinct
        // submitters only — submissions are keyed by oracle, so one
        // oracle resubmitting cannot inflate the count; stale
        // submissions were filtered out above and never count.
        if asset == "ZRAX" {
            match Self::env_seed_price() {
                Some(Ok(price)) => return Ok((price, "env:NUSA_PRICE_USD (dev seed)")),
                Some(Err(e)) => return Err(e),
                None => {}
            }
        }
        if !fresh.is_empty() {
            return Err(format!(
                "oracle quorum not met for {}: {} distinct fresh submitter(s), need >= {} (ORACLE_MIN_SUBMITTERS); median of fewer is not a price",
                asset,
                fresh.len(),
                quorum
            ));
        }
        Err(format!(
            "no fresh oracle price for {}: submit POST /oracle/price (oracle role, asset={}, >= {} distinct fresh submitters) first; caller-supplied prices are not accepted",
            asset, asset, quorum
        ))
    }

    /// Assets with any submission on record, sorted.
    pub async fn assets(&self) -> Vec<String> {
        let mut out: Vec<String> = self.submissions.read().await.keys().cloned().collect();
        out.sort();
        out
    }

    /// `GET /oracle/price` view: phase 5 ZRAX shape at top level plus
    /// phase 6 `assets` map with the same shape per asset and
    /// `deviations` count. Coordinator may add `?asset=SYM` routing to
    /// [`OracleService::price_view_asset`].
    pub async fn price_view(&self) -> serde_json::Value {
        let mut view = self.price_view_asset("ZRAX").await;
        let mut assets = serde_json::Map::new();
        for asset in self.assets().await {
            assets.insert(asset.clone(), self.price_view_asset(&asset).await);
        }
        if let Some(obj) = view.as_object_mut() {
            obj.insert("assets".to_string(), serde_json::Value::Object(assets));
            obj.insert(
                "deviations".to_string(),
                json!(self.deviations.read().await.len()),
            );
        }
        view
    }

    /// Per-asset price view (same shape as the phase 5 ZRAX view).
    pub async fn price_view_asset(&self, asset: &str) -> serde_json::Value {
        let asset = normalize_asset(asset).unwrap_or_else(|_| asset.to_uppercase());
        let observations = self.fresh_observations(&asset).await;
        let fresh_prices: Vec<f64> = observations
            .iter()
            .filter(|(_, _, _, fresh)| *fresh)
            .map(|(_, price, _, _)| *price)
            .collect();
        let quorum = min_submitters();
        let quorum_met = fresh_prices.len() >= quorum;
        let (price, source): (Option<f64>, Option<&str>) = match median(&fresh_prices) {
            Some(p) if quorum_met => (Some(p), Some("oracle:median")),
            _ if asset == "ZRAX" => match Self::env_seed_price() {
                Some(Ok(p)) => (Some(p), Some("env:NUSA_PRICE_USD (dev seed)")),
                _ => (None, None),
            },
            _ => (None, None),
        };
        let pending_json: Vec<serde_json::Value> = self
            .pending
            .read()
            .await
            .get(&asset)
            .map(|m| {
                let mut entries: Vec<_> = m.values().collect();
                entries.sort_by(|a, b| a.oracle.cmp(&b.oracle));
                entries
                    .iter()
                    .map(|e| {
                        json!({
                            "oracle": e.oracle,
                            "price_usd": e.price_usd,
                            "timestamp": e.timestamp,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        json!({
            "asset": asset,
            "price_usd": price,
            "submissions": fresh_prices.len(),
            "min_submitters": quorum,
            "quorum_met": quorum_met,
            "stale": !quorum_met,
            "source": source,
            "stale_window_secs": stale_window_secs_for(&asset),
            "max_deviation_pct": max_deviation_pct(),
            "observations": observations.iter().map(|(oracle, price, ts, fresh)| json!({
                "oracle": oracle,
                "price_usd": price,
                "timestamp": ts,
                "fresh": fresh,
            })).collect::<Vec<_>>(),
            "pending_deviations": pending_json,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_odd_even_empty() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[2.0]), Some(2.0));
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&[1.0, 2.0, 3.0, 4.0]), Some(2.5));
        // Outlier resistance: one wild oracle cannot move the median.
        assert_eq!(median(&[1.0, 1.1, 99.0]), Some(1.1));
    }

    #[tokio::test]
    async fn snapshot_restore_and_staleness() {
        let oracle = OracleService::new();
        let now = deterministic_now_secs();
        // Seed state directly (role check needs env; covered by auth tests).
        oracle
            .restore(json!({"v":1,"submissions":{"ZRAX":{
                "nusa1a":{"price_usd":1.0,"timestamp":now},
                "nusa1b":{"price_usd":3.0,"timestamp":now},
                "nusa1d":{"price_usd":2.0,"timestamp":now},
                "nusa1c":{"price_usd":99.0,"timestamp":now-100_000}
            }}}))
            .await
            .unwrap();
        // Fresh median of [1,3,2] = 2 (quorum 3); stale 99 excluded.
        let (price, source) = oracle.nusa_price_usd().await.unwrap();
        assert_eq!(price, 2.0);
        assert_eq!(source, "oracle:median");
        let view = oracle.price_view().await;
        assert_eq!(view["submissions"], 3);
        assert_eq!(view["stale"], false);
        assert_eq!(view["quorum_met"], true);
        assert_eq!(view["observations"].as_array().unwrap().len(), 4);

        let snap = oracle.snapshot().await;
        let oracle2 = OracleService::new();
        oracle2.restore(snap.clone()).await.unwrap();
        assert_eq!(oracle2.snapshot().await, snap);
        assert!(oracle.restore(json!({"v":2})).await.is_err());

        // All stale -> error, no fallback (env seed off by default).
        let stale = OracleService::new();
        stale
            .restore(json!({"v":1,"submissions":{"ZRAX":{
                "nusa1a":{"price_usd":1.0,"timestamp":now-100_000}
            }}}))
            .await
            .unwrap();
        assert!(stale.nusa_price_usd().await.is_err());
        let view = stale.price_view().await;
        assert_eq!(view["stale"], true);
        assert!(view["price_usd"].is_null());
    }

    #[tokio::test]
    async fn multi_asset_median_and_staleness() {
        let oracle = OracleService::new();
        let now = deterministic_now_secs();
        oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{
                    "nusa1a":{"price_usd":1.0,"timestamp":now},
                    "nusa1b":{"price_usd":1.0,"timestamp":now},
                    "nusa1c":{"price_usd":1.0,"timestamp":now}
                },
                "DEMO":{
                    "nusa1a":{"price_usd":2.0,"timestamp":now},
                    "nusa1b":{"price_usd":4.0,"timestamp":now},
                    "nusa1d":{"price_usd":3.0,"timestamp":now},
                    "nusa1c":{"price_usd":99.0,"timestamp":now-100_000}
                }
            }}))
            .await
            .unwrap();
        // Per-asset medians are independent; stale DEMO obs excluded.
        assert_eq!(oracle.asset_price_usd("DEMO").await.unwrap().0, 3.0);
        assert_eq!(oracle.asset_price_usd("demo").await.unwrap().0, 3.0);
        assert_eq!(oracle.asset_price_usd("0xTOKEN_DEMO").await.unwrap().0, 3.0);
        assert_eq!(oracle.nusa_price_usd().await.unwrap().0, 1.0);
        // Unknown asset fails safely (no substitution).
        let err = oracle.asset_price_usd("NOPE").await.unwrap_err();
        assert!(err.contains("NOPE"), "unexpected: {}", err);
        let view = oracle.price_view().await;
        assert_eq!(view["assets"]["DEMO"]["price_usd"], 3.0);
        assert_eq!(view["assets"]["DEMO"]["submissions"], 3);
        assert_eq!(normalize_asset(" demo ").unwrap(), "DEMO");
        assert!(normalize_asset("bad symbol!").is_err());
        assert!((deviation_pct(1.1, 1.0) - 10.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn deviant_submission_rejected_and_evidence_recorded() {
        // Oracle role via env (unique addresses for this test).
        std::env::set_var("ORACLE_ADDRESSES", "nusa1ora,nusa1orb,nusa1orc");
        let oracle = OracleService::new();
        let now = deterministic_now_secs();
        let submit = |who: &str, price: f64| SubmitPriceRequest {
            oracle: who.to_string(),
            asset: "DEMO".to_string(),
            price_usd: json!(price),
            timestamp: Some(now),
        };
        // Bootstrap: first two submissions unjudged (min observations).
        oracle.submit_price(submit("nusa1ora", 2.0)).await.unwrap();
        oracle.submit_price(submit("nusa1orb", 2.0)).await.unwrap();
        // Third oracle deviates 50% from median 2.0 (> default 10%):
        // rejected, not inserted, evidence recorded.
        let err = oracle
            .submit_price(submit("nusa1orc", 3.0))
            .await
            .unwrap_err();
        assert!(err.contains("deviates"), "unexpected: {}", err);
        // Batch 25: only 2 fresh submitters remain, so there is no
        // effective price at all until a third distinct oracle lands.
        let qerr = oracle.asset_price_usd("DEMO").await.unwrap_err();
        assert!(qerr.contains("quorum"), "unexpected: {}", qerr);
        let evidence = oracle.slash_evidence().await;
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].oracle, "nusa1orc");
        assert_eq!(evidence[0].asset, "DEMO");
        assert_eq!(evidence[0].submitted_price_usd, 3.0);
        assert_eq!(evidence[0].median_price_usd, 2.0);
        assert_eq!(evidence[0].observations, 2);
        // Within tolerance: accepted and moves the median.
        oracle.submit_price(submit("nusa1orc", 2.1)).await.unwrap();
        assert_eq!(oracle.asset_price_usd("DEMO").await.unwrap().0, 2.0);
        // Evidence survives snapshot/restore.
        let snap = oracle.snapshot().await;
        let restored = OracleService::new();
        restored.restore(snap).await.unwrap();
        assert_eq!(restored.slash_evidence().await, evidence);
    }

    #[test]
    fn crash_quorum_is_two_thirds_min_two() {
        assert_eq!(crash_quorum(1), 2);
        assert_eq!(crash_quorum(2), 2);
        assert_eq!(crash_quorum(3), 2);
        assert_eq!(crash_quorum(4), 3);
        assert_eq!(crash_quorum(5), 4);
        assert_eq!(crash_quorum(6), 4);
    }

    /// Phase 7: a quorum of oracles moving together (market crash)
    /// is accepted without slashing; the first mover is initially
    /// rejected+pending, then corroborated, evidence retracted.
    #[tokio::test]
    async fn market_crash_quorum_accepted_without_slash() {
        std::env::set_var("ORACLE_ADDRESSES", "nusa1ora,nusa1orb,nusa1orc");
        let oracle = OracleService::new();
        let now = deterministic_now_secs();
        let submit = |who: &str, price: f64| SubmitPriceRequest {
            oracle: who.to_string(),
            asset: "CRASH".to_string(),
            price_usd: json!(price),
            timestamp: Some(now),
        };
        for who in ["nusa1ora", "nusa1orb", "nusa1orc"] {
            oracle.submit_price(submit(who, 2.0)).await.unwrap();
        }
        assert_eq!(oracle.asset_price_usd("CRASH").await.unwrap().0, 2.0);
        // First mover: -50% vs median, rejected + pending + evidence.
        let err = oracle
            .submit_price(submit("nusa1ora", 1.0))
            .await
            .unwrap_err();
        assert!(err.contains("pending"), "unexpected: {}", err);
        assert_eq!(oracle.asset_price_usd("CRASH").await.unwrap().0, 2.0);
        assert_eq!(oracle.slash_evidence().await.len(), 1);
        assert_eq!(oracle.pending_deviations().await.len(), 1);
        // Second oracle corroborates within the tight band (1.05 vs
        // 1.0): 2 of 3 active = quorum -> market move accepted,
        // evidence retracted, median follows the crash.
        let out = oracle.submit_price(submit("nusa1orb", 1.05)).await.unwrap();
        assert_eq!(out["market_move"], json!(true));
        assert_eq!(out["corroborated_by"], json!(1));
        assert_eq!(oracle.asset_price_usd("CRASH").await.unwrap().0, 1.05);
        assert!(oracle.slash_evidence().await.is_empty());
        assert!(oracle.pending_deviations().await.is_empty());
        // Third oracle now submits near the new median: normal accept.
        oracle.submit_price(submit("nusa1orc", 1.02)).await.unwrap();
        assert_eq!(oracle.asset_price_usd("CRASH").await.unwrap().0, 1.02);
        // Pending state survives snapshot/restore shape (empty here).
        let snap = oracle.snapshot().await;
        let restored = OracleService::new();
        restored.restore(snap).await.unwrap();
        assert_eq!(restored.asset_price_usd("CRASH").await.unwrap().0, 1.02);
    }

    /// Phase 7: deviants that disagree with each other do not
    /// corroborate — both stay rejected with slashable evidence.
    #[tokio::test]
    async fn disagreeing_deviants_stay_slashable() {
        std::env::set_var("ORACLE_ADDRESSES", "nusa1ora,nusa1orb,nusa1orc");
        let oracle = OracleService::new();
        let now = deterministic_now_secs();
        let submit = |who: &str, price: f64| SubmitPriceRequest {
            oracle: who.to_string(),
            asset: "WILD".to_string(),
            price_usd: json!(price),
            timestamp: Some(now),
        };
        for who in ["nusa1ora", "nusa1orb", "nusa1orc"] {
            oracle.submit_price(submit(who, 2.0)).await.unwrap();
        }
        // a: -50%, b: -75% — outside the tight band of each other.
        assert!(oracle.submit_price(submit("nusa1ora", 1.0)).await.is_err());
        assert!(oracle.submit_price(submit("nusa1orb", 0.5)).await.is_err());
        assert_eq!(oracle.asset_price_usd("WILD").await.unwrap().0, 2.0);
        assert_eq!(oracle.slash_evidence().await.len(), 2);
        assert_eq!(oracle.pending_deviations().await.len(), 2);
    }

    #[test]
    fn batch25_min_submitters_production_floor() {
        assert_eq!(resolve_min_submitters(None, false), 3);
        assert_eq!(resolve_min_submitters(None, true), 3);
        assert_eq!(resolve_min_submitters(Some("1"), false), 1);
        // Production cannot lower the quorum below 3.
        assert_eq!(resolve_min_submitters(Some("1"), true), 3);
        assert_eq!(resolve_min_submitters(Some("2"), true), 3);
        assert_eq!(resolve_min_submitters(Some("5"), true), 5);
        assert_eq!(resolve_min_submitters(Some("junk"), true), 3);
        assert_eq!(resolve_min_submitters(Some("0"), false), 3);
    }

    /// Batch 25: 1-2 distinct fresh submitters = no price; the third
    /// distinct fresh submitter unlocks the median; a stale third
    /// does not count.
    #[tokio::test]
    async fn batch25_quorum_three_distinct_fresh_submitters() {
        let now = deterministic_now_secs();
        let one = OracleService::new();
        one.restore(json!({"v":1,"submissions":{"ZRAX":{
            "nusa1a":{"price_usd":1.0,"timestamp":now}
        }}}))
        .await
        .unwrap();
        let err = one.nusa_price_usd().await.unwrap_err();
        assert!(err.contains("quorum"), "unexpected: {}", err);
        assert!(one.price_view().await["price_usd"].is_null());
        assert_eq!(one.price_view().await["quorum_met"], false);

        let two_fresh_one_stale = OracleService::new();
        two_fresh_one_stale
            .restore(json!({"v":1,"submissions":{"ZRAX":{
                "nusa1a":{"price_usd":1.0,"timestamp":now},
                "nusa1b":{"price_usd":1.1,"timestamp":now},
                "nusa1c":{"price_usd":1.2,"timestamp":now-100_000}
            }}}))
            .await
            .unwrap();
        assert!(two_fresh_one_stale.nusa_price_usd().await.is_err());

        let three = OracleService::new();
        three
            .restore(json!({"v":1,"submissions":{"ZRAX":{
                "nusa1a":{"price_usd":1.0,"timestamp":now},
                "nusa1b":{"price_usd":3.0,"timestamp":now},
                "nusa1c":{"price_usd":2.0,"timestamp":now}
            }}}))
            .await
            .unwrap();
        assert_eq!(three.nusa_price_usd().await.unwrap().0, 2.0);
        assert_eq!(three.price_view().await["quorum_met"], true);
        assert_eq!(three.price_view().await["min_submitters"], 3);
    }

    #[test]
    fn batch43_oracle_env_resolvers_capped() {
        assert_eq!(resolve_stale_window_secs(None), 300);
        assert_eq!(resolve_stale_window_secs(Some("999999999")), 86_400);
        assert_eq!(resolve_stale_window_secs(Some("-1")), 300);
        assert_eq!(resolve_stale_window_secs(Some("600")), 600);
        assert_eq!(resolve_max_deviation_pct(Some("1e308")), 100.0);
        assert_eq!(resolve_max_deviation_pct(Some("NaN")), 10.0);
        assert_eq!(resolve_deviation_min_observations(Some("999999")), 32);
        assert_eq!(resolve_crash_band_pct(Some("1e308"), 10.0), 100.0);
        assert_eq!(resolve_crash_band_pct(None, 10.0), 5.0);
    }

    #[tokio::test]
    async fn batch68_restore_rejects_alias_collision_and_forged_evidence() {
        let oracle = OracleService::new();
        // Alias keys normalizing to the same asset must not
        // silently overwrite each other.
        let alias = serde_json::json!({"v": 1, "submissions": {
            "ZRAX": {"nusa1ora": {"price_usd": 1.0, "timestamp": 100}},
            "0xTOKEN_ZRAX": {"nusa1orb": {"price_usd": 2.0, "timestamp": 100}}
        }});
        assert!(oracle.restore(alias).await.is_err());
        // Invalid oracle key / negative timestamp.
        let bad_key = serde_json::json!({"v": 1, "submissions": {
            "ZRAX": {"system:treasury": {"price_usd": 1.0, "timestamp": 100}}
        }});
        assert!(oracle.restore(bad_key).await.is_err());
        let bad_ts = serde_json::json!({"v": 1, "submissions": {
            "ZRAX": {"nusa1ora": {"price_usd": 1.0, "timestamp": -5}}
        }});
        assert!(oracle.restore(bad_ts).await.is_err());
        // Forged evidence_id (not the deterministic hash).
        let forged = serde_json::json!({"v": 1, "submissions": {}, "deviations": [{
            "evidence_id": "0xdeadbeef", "oracle": "nusa1ora", "asset": "ZRAX",
            "submitted_price_usd": 50.0, "median_price_usd": 1.0,
            "deviation_pct": 4900.0, "max_deviation_pct": 10.0,
            "observations": 2, "timestamp": 100, "judged_at": 100
        }]});
        assert!(oracle.restore(forged).await.is_err());
        // Pending key/entry mismatch.
        let mismatch = serde_json::json!({"v": 1, "submissions": {}, "pending_deviations": {
            "ZRAX": {"nusa1ora": {"oracle": "nusa1orb", "asset": "ZRAX",
                "price_usd": 50.0, "timestamp": 100, "evidence_id": "0xabc"}}
        }});
        assert!(oracle.restore(mismatch).await.is_err());
        // Valid snapshot still restores.
        let good = serde_json::json!({"v": 1, "submissions": {
            "ZRAX": {"nusa1ora": {"price_usd": 1.0, "timestamp": 100}}
        }});
        oracle.restore(good).await.unwrap();
    }
}
