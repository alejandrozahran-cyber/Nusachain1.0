//! Phase 5/6 price oracle: signed median price feed, multi-asset
//! (phase 6: NUSA + token symbols, deviation rejection + slash
//! evidence, per-asset staleness).
//!
//! Model:
//! - Oracles (env `ORACLE_ADDRESSES`, fallback `OPERATOR_ADDRESSES`)
//!   submit observations via `POST /oracle/price`
//!   `{"oracle":"nusa1...","asset":"NUSA","price_usd":1.25,"timestamp":123}`.
//!   The signed-request envelope binds signer == `oracle`
//!   (`actor_for_path`), admission checks the oracle role (403), and
//!   this handler re-checks membership deterministically at execution.
//!   `price_usd` accepts a JSON number or a decimal string. Phase 6:
//!   `asset` may be `NUSA` or any token symbol (`DEMO`, ...); symbols
//!   are normalized to upper case. Price semantics: USD per *whole*
//!   unit of the asset; consumers value base-unit amounts as
//!   `amount / 1e12 * price_usd` (token decimals are assumed 12 — the
//!   TokenRegistry carries no decimals metadata, documented gap).
//!   Sanity bounds: NUSA $0.01..=$100 (phase 5), other assets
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
//! - Deviation guard (phase 6): a submission deviating more than
//!   `ORACLE_MAX_DEVIATION_PCT` (default 10%) from the current fresh
//!   median of the *other* oracles (needs at least
//!   `ORACLE_DEVIATION_MIN_OBSERVATIONS`, default 2, other fresh
//!   observations — bootstrap submissions are not judged) is
//!   **rejected** (not inserted), recorded in `deviations`, and a
//!   slash-evidence record is stored (see [`OracleSlashEvidence`]).
//!   Honest limits: during a genuine >10% market move the first
//!   honest movers are rejected until enough observations expire or
//!   the threshold is raised; the evidence proves deviation from the
//!   then-median, not intent.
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
//!   when `ORACLE_ALLOW_ENV_PRICE=1` (default off), and responses
//!   then report `price_source: "env:NUSA_PRICE_USD (dev seed)"`.
//!   All validators must share the setting or state hashes diverge.
//!
//! `GET /oracle/price` returns
//! `{"asset":"NUSA","price_usd":<median|null>,"submissions":<fresh count>,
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
/// stablecoin guard): $0.01..=$100 per NUSA.
pub const MIN_PRICE_USD: f64 = 0.01;
pub const MAX_PRICE_USD: f64 = 100.0;

pub fn stale_window_secs() -> i64 {
    stale_window_secs_for("NUSA")
}

/// Phase 6 per-asset staleness: `ORACLE_STALE_SECS_<ASSET>` overrides
/// the global `ORACLE_STALE_SECS` (default 300) for that asset. Must be
/// identical on all validators.
pub fn stale_window_secs_for(asset: &str) -> i64 {
    let asset = normalize_asset(asset).unwrap_or_else(|_| "NUSA".to_string());
    if asset != "NUSA" {
        if let Some(n) = std::env::var(format!("ORACLE_STALE_SECS_{}", asset))
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|n| *n > 0)
        {
            return n;
        }
    }
    std::env::var("ORACLE_STALE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(300)
}

/// Phase 6: max allowed deviation from the current fresh median, in
/// percent (`ORACLE_MAX_DEVIATION_PCT`, default 10). Must be identical
/// on all validators.
pub fn max_deviation_pct() -> f64 {
    std::env::var("ORACLE_MAX_DEVIATION_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .unwrap_or(10.0)
}

/// Phase 6: other fresh observations required before the deviation
/// guard judges a submission (`ORACLE_DEVIATION_MIN_OBSERVATIONS`,
/// default 2). Below this the feed is bootstrapping and submissions
/// are accepted unjudged.
pub fn deviation_min_observations() -> usize {
    std::env::var("ORACLE_DEVIATION_MIN_OBSERVATIONS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(2)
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
        || !a.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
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
    validate_price_for("NUSA", price)
}

fn validate_price_for(asset: &str, price: f64) -> Result<f64, String> {
    let (min, max) = if asset == "NUSA" {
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

fn slash_evidence_id(
    oracle: &str,
    asset: &str,
    price: f64,
    median: f64,
    timestamp: i64,
) -> String {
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
    "NUSA".to_string()
}

#[derive(Debug, Clone)]
struct Observation {
    price_usd: f64,
    timestamp: i64,
}

#[derive(Clone, Default)]
pub struct OracleService {
    /// asset -> oracle -> latest observation
    submissions: Arc<RwLock<HashMap<String, HashMap<String, Observation>>>>,
    /// Phase 6: recorded deviant submissions (rejected), oldest first.
    deviations: Arc<RwLock<Vec<OracleSlashEvidence>>>,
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
        json!({
            "v": 1,
            "submissions": assets,
            // Additive phase 6 fields (v stays 1, see module doc).
            "deviations": serde_json::to_value(&*deviations).unwrap_or_else(|_| json!([])),
            "slash_evidence": serde_json::to_value(&*deviations).unwrap_or_else(|_| json!([])),
        })
    }

    /// Phase 6: recorded slash evidence for deviant submissions,
    /// oldest first. Coordinator: see [`OracleSlashEvidence`].
    pub async fn slash_evidence(&self) -> Vec<OracleSlashEvidence> {
        self.deviations.read().await.clone()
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
        let mut parsed: HashMap<String, HashMap<String, Observation>> = HashMap::new();
        for (asset, per_oracle) in assets {
            let per_oracle = per_oracle
                .as_object()
                .ok_or("oracle snapshot asset entry must be an object")?;
            let mut map = HashMap::new();
            for (oracle, obs) in per_oracle {
                let price = obs
                    .get("price_usd")
                    .and_then(|x| x.as_f64())
                    .ok_or("oracle snapshot observation missing price_usd")?;
                let asset_norm = normalize_asset(asset)?;
                validate_price_for(&asset_norm, price)?;
                let timestamp = obs
                    .get("timestamp")
                    .and_then(|x| x.as_i64())
                    .ok_or("oracle snapshot observation missing timestamp")?;
                map.insert(oracle.clone(), Observation { price_usd: price, timestamp });
            }
            parsed.insert(normalize_asset(asset)?, map);
        }
        // Phase 6 deviations (absent in phase 5 snapshots).
        let deviations: Vec<OracleSlashEvidence> = match obj.get("deviations") {
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|e| format!("oracle snapshot deviations invalid: {}", e))?,
            None => Vec::new(),
        };
        *self.submissions.write().await = parsed;
        *self.deviations.write().await = deviations;
        Ok(())
    }

    /// Record one oracle observation. Role membership is re-checked
    /// here so replicated execution rejects non-oracle submissions on
    /// every node even if a proposer included them.
    pub async fn submit_price(
        &self,
        req: SubmitPriceRequest,
    ) -> Result<serde_json::Value, String> {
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
        // Phase 6 deviation guard: judge against the fresh median of
        // the OTHER oracles (own previous observation excluded, so an
        // oracle cannot anchor the median to itself).
        let others: Vec<f64> = self
            .fresh_observations(&asset)
            .await
            .into_iter()
            .filter(|(o, _, _, fresh)| *fresh && o != &oracle)
            .map(|(_, p, _, _)| p)
            .collect();
        if others.len() >= deviation_min_observations() {
            if let Some(med) = median(&others) {
                let dev = deviation_pct(price, med);
                let max_dev = max_deviation_pct();
                if dev > max_dev {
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
                    return Err(format!(
                        "oracle submission rejected: {} price {} deviates {:.2}% from fresh median {} (max {}%); slash evidence {} recorded",
                        asset, price, dev, med, max_dev, evidence_id
                    ));
                }
            }
        }
        {
            let mut submissions = self.submissions.write().await;
            submissions
                .entry(asset.clone())
                .or_default()
                .insert(oracle.clone(), Observation { price_usd: price, timestamp });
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
                        let fresh =
                            (now as i128 - obs.timestamp as i128).abs() <= window as i128;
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

    /// Effective NUSA/USD price (phase 5 API, unchanged semantics).
    pub async fn nusa_price_usd(&self) -> Result<(f64, &'static str), String> {
        self.asset_price_usd("NUSA").await
    }

    /// Phase 6: effective USD price for any asset: median of fresh
    /// oracle submissions for that asset, else (NUSA only) the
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
        if let Some(price) = median(&fresh) {
            return Ok((price, "oracle:median"));
        }
        if asset == "NUSA" {
            match Self::env_seed_price() {
                Some(Ok(price)) => return Ok((price, "env:NUSA_PRICE_USD (dev seed)")),
                Some(Err(e)) => return Err(e),
                None => {}
            }
        }
        Err(format!(
            "no fresh oracle price for {}: submit POST /oracle/price              (oracle role, asset={}) first; caller-supplied prices are not accepted",
            asset, asset
        ))
    }

    /// Assets with any submission on record, sorted.
    pub async fn assets(&self) -> Vec<String> {
        let mut out: Vec<String> = self.submissions.read().await.keys().cloned().collect();
        out.sort();
        out
    }

    /// `GET /oracle/price` view: phase 5 NUSA shape at top level plus
    /// phase 6 `assets` map with the same shape per asset and
    /// `deviations` count. Coordinator may add `?asset=SYM` routing to
    /// [`OracleService::price_view_asset`].
    pub async fn price_view(&self) -> serde_json::Value {
        let mut view = self.price_view_asset("NUSA").await;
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

    /// Per-asset price view (same shape as the phase 5 NUSA view).
    pub async fn price_view_asset(&self, asset: &str) -> serde_json::Value {
        let asset = normalize_asset(asset).unwrap_or_else(|_| asset.to_uppercase());
        let observations = self.fresh_observations(&asset).await;
        let fresh_prices: Vec<f64> = observations
            .iter()
            .filter(|(_, _, _, fresh)| *fresh)
            .map(|(_, price, _, _)| *price)
            .collect();
        let (price, source): (Option<f64>, Option<&str>) = match median(&fresh_prices) {
            Some(p) => (Some(p), Some("oracle:median")),
            None if asset == "NUSA" => match Self::env_seed_price() {
                Some(Ok(p)) => (Some(p), Some("env:NUSA_PRICE_USD (dev seed)")),
                _ => (None, None),
            },
            None => (None, None),
        };
        json!({
            "asset": asset,
            "price_usd": price,
            "submissions": fresh_prices.len(),
            "stale": fresh_prices.is_empty(),
            "source": source,
            "stale_window_secs": stale_window_secs_for(&asset),
            "max_deviation_pct": max_deviation_pct(),
            "observations": observations.iter().map(|(oracle, price, ts, fresh)| json!({
                "oracle": oracle,
                "price_usd": price,
                "timestamp": ts,
                "fresh": fresh,
            })).collect::<Vec<_>>(),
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
            .restore(json!({"v":1,"submissions":{"NUSA":{
                "nusa1a":{"price_usd":1.0,"timestamp":now},
                "nusa1b":{"price_usd":3.0,"timestamp":now},
                "nusa1c":{"price_usd":99.0,"timestamp":now-100_000}
            }}}))
            .await
            .unwrap();
        // Fresh median of [1,3] = 2; stale 99 excluded.
        let (price, source) = oracle.nusa_price_usd().await.unwrap();
        assert_eq!(price, 2.0);
        assert_eq!(source, "oracle:median");
        let view = oracle.price_view().await;
        assert_eq!(view["submissions"], 2);
        assert_eq!(view["stale"], false);
        assert_eq!(view["observations"].as_array().unwrap().len(), 3);

        let snap = oracle.snapshot().await;
        let oracle2 = OracleService::new();
        oracle2.restore(snap.clone()).await.unwrap();
        assert_eq!(oracle2.snapshot().await, snap);
        assert!(oracle.restore(json!({"v":2})).await.is_err());

        // All stale -> error, no fallback (env seed off by default).
        let stale = OracleService::new();
        stale
            .restore(json!({"v":1,"submissions":{"NUSA":{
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
                "NUSA":{"nusa1a":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{
                    "nusa1a":{"price_usd":2.0,"timestamp":now},
                    "nusa1b":{"price_usd":4.0,"timestamp":now},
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
        assert_eq!(view["assets"]["DEMO"]["submissions"], 2);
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
        assert_eq!(oracle.asset_price_usd("DEMO").await.unwrap().0, 2.0);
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
}
