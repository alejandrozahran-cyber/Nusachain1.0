// ZRAX Stablecoin (ZRAXD) RPC Wrapper
// REST API for algorithmic USD-pegged stablecoin
//
// Balance effects: mint debits collateral into escrow
// (`system:stablecoin:collateral` native, `system:stablecoin:
// collateral:{ASSET}` token holder); burn pays collateral back out;
// liquidation moves seized collateral to `system:stablecoin:
// liquidated`. Transfers happen before ledger mutation, so a failed
// transfer leaves positions/reserves unchanged (multi-leg failures
// roll back completed legs).
//
// Phase 6 ZRAXD is a real TokenRegistry ERC20 (`0xTOKEN_ZRAXD`,
// observable/transferable via /token/*). The registry has fixed
// total supply and no mint/burn, so the token is created once with
// total supply = MAX_TOTAL_SUPPLY held by the reserve holder
// `system:stablecoin:nusd_reserve`; mint = reserve -> user transfer,
// burn = user -> reserve, rebalance expansion = reserve ->
// `system:stablecoin:rebalance`, contraction = back. Circulating
// supply = cap - reserve balance; the internal `nusd_supply` ledger
// must track it. If a user transfers ZRAXD away they cannot burn
// (debt stays) until they hold it again. Legacy phase <=5 positions
// are migrated on first use: when the token is freshly created,
// each position holder is credited their `nusd_minted` from reserve.
// If someone pre-created a `ZRAXD` token not held by the reserve,
// mint fails honestly (reserve insufficient) — do not pre-create it.
// Coordinator wiring: construct with `Stablecoin::with_deps(state,
// shared_token_registry, oracle)` so ZRAXD balances are the node's
// shared registry (server.rs currently uses `with_oracle`, which
// gives the stablecoin a private registry — ZRAXD would not show in
// /token/balance until rewired).
//
// Phase 6/7 multi-asset collateral: mint accepts `collateral_asset`
// (default "ZRAX") + `collateral_amount` (default `nusa_amount`);
// token collateral is valued at its oracle price using each token's
// dynamic `decimals` metadata from `TokenRegistry`.
// One collateral asset per position: minting with a different asset
// than the existing position is rejected (burn/liquidate first).
// Burn returns collateral in the position's asset; missing/stale
// oracle price for that asset fails safely.
//
// Price (phase 5/7 oracle): mint/burn/rebalance/liquidate/position
// use the median of fresh signed oracle submissions
// (`OracleService::nusa_price_usd` / `asset_price_usd`);
// caller-supplied `nusa_price` and `market_price` are IGNORED (kept
// optional in request shapes for compatibility) with no fallback to
// them. Rebalance pulls the fresh ZRAX/USD (and optional ZRAXD/USD)
// oracle median directly, rejects missing/stale feeds, and adjusts
// supply and collateral ratio around the $1.00 ± $0.01 peg. Pause/
// unpause/rebalance are operator-only (phase 5 roles).
//
// Batch 25: liquidation is PARTIAL (close factor 50% of debt,
// seize = repaid value + 5% bonus, proportional; full close only
// when underwater, collateral value < debt). When seized collateral
// cannot cover the remaining debt, the shortfall is written off as
// recorded `bad_debt` (protocol + per-position ledger, snapshot
// persisted) — ZRAXD supply only falls by ZRAXD actually repaid/
// recovered, so unbacked supply stays visible instead of vanishing
// from the books. Health decisions use fixed-point bps
// (`health_bps`), f64 remains display-only. Pause blocks mint +
// rebalance only: burn (repay/exit) and liquidation stay open so
// users are never trapped by an emergency pause.
//
// Batch 17: rebalance expansion is real minting out of the reserve,
// so it is bounded by excess collateral — post-expansion supply must
// stay backed at the base 150% ratio by oracle-valued collateral
// (headroom = collateral_usd / 1.50 - supply, floored; step is
// exactly supply/100). No headroom = no expansion, no CR loosening.
// Before any leg, circulating supply (cap - reserve balance) must
// equal the internal ledger exactly, else rebalance fails closed.
// Contraction burns only what the rebalance account holds, back to
// the reserve; user balances are never touched. ZRAXD is separate
// from native ZRAX: no native mint path is involved (19M cap intact).

use crate::core::auth;
use crate::core::WorldState;
use crate::rpc::oracle::OracleService;
use crate::rpc::token::{CreateTokenRequest, TokenRegistry};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

const ESCROW_ACCOUNT: &str = "system:stablecoin:collateral";
const LIQUIDATED_ACCOUNT: &str = "system:stablecoin:liquidated";
/// Phase 6: ZRAXD TokenRegistry symbol/address and reserve holder.
pub const NUSD_SYMBOL: &str = "ZRAXD";
pub const NUSD_TOKEN_ADDRESS: &str = "0xTOKEN_ZRAXD";
pub const NUSD_RESERVE: &str = "system:stablecoin:nusd_reserve";
const REBALANCE_ACCOUNT: &str = "system:stablecoin:rebalance";

fn is_native(asset: &str) -> bool {
    asset.eq_ignore_ascii_case("ZRAX")
}

/// Collateral escrow holder for an asset (native account or token holder).
fn collateral_escrow(asset: &str) -> String {
    if is_native(asset) {
        ESCROW_ACCOUNT.to_string()
    } else {
        format!("system:stablecoin:collateral:{}", asset)
    }
}

/// Parse a u128 stored in snapshot JSON as a decimal string (preferred,
/// lossless for full u128) or, for robustness, as a JSON number.
fn parse_u128_value(v: &serde_json::Value) -> Result<u128, String> {
    match v {
        serde_json::Value::String(s) => s
            .parse::<u128>()
            .map_err(|_| format!("invalid u128 in snapshot: {}", s)),
        serde_json::Value::Number(n) => n
            .as_u64()
            .map(|x| x as u128)
            .ok_or_else(|| "invalid u128 number in snapshot".to_string()),
        _ => Err("expected u128 string in snapshot".to_string()),
    }
}

// ===== Data Structures =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StablecoinStats {
    pub total_supply: String,
    pub target_price: f64,
    pub current_price: f64,
    pub collateral_ratio: f64,
    pub nusa_reserves: String,
    pub nusd_supply: String,
    pub collateral_ratio_percent: String,
    pub peg_deviation: String,
    /// Phase 6: TokenRegistry address of ZRAXD (`0xTOKEN_ZRAXD`).
    pub nusd_token_address: String,
    /// Batch 25: cumulative ZRAXD debt written off as bad debt
    /// (still circulating, explicitly unbacked until covered).
    pub bad_debt: String,
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPosition {
    pub user: String,
    pub nusa_deposited: String,
    pub nusd_minted: String,
    pub collateral_ratio: f64,
    pub health_status: String, // "safe", "warning", "liquidatable"
    /// Phase 6: collateral asset of the position ("ZRAX" or token symbol).
    pub collateral_asset: String,
    /// Phase 6: collateral amount in that asset's base units.
    pub collateral_amount: String,
    /// Phase 6: user's actual ZRAXD TokenRegistry balance.
    pub nusd_balance: String,
    /// Batch 25: fixed-point health, collateral/debt in bps
    /// (12000 = 120%). Decision-grade; `collateral_ratio` is display.
    pub health_bps: String,
    /// Batch 25: this position's cumulative written-off bad debt.
    pub bad_debt: String,
}

// ===== Request/Response Types =====

#[derive(Debug, Deserialize)]
pub struct MintRequest {
    pub user: String,
    pub nusa_amount: String,
    /// Phase 6: collateral asset symbol (default "ZRAX"). When a
    /// token symbol, `collateral_amount` (or `nusa_amount` if absent)
    /// is the token base-unit amount debited from the user.
    #[serde(default)]
    pub collateral_asset: Option<String>,
    #[serde(default)]
    pub collateral_amount: Option<String>,
    /// Ignored since phase 5 (oracle median is used); kept so old
    /// clients still parse.
    #[serde(default)]
    #[allow(dead_code)]
    pub nusa_price: f64,
}

#[derive(Debug, Deserialize)]
pub struct BurnRequest {
    pub user: String,
    pub nusd_amount: String,
    /// Ignored since phase 5 (oracle median is used).
    #[serde(default)]
    #[allow(dead_code)]
    pub nusa_price: f64,
}

#[derive(Debug, Deserialize)]
pub struct RebalanceRequest {
    /// Deprecated/ignored: rebalance is fully oracle-driven.
    #[serde(default)]
    #[allow(dead_code)]
    pub market_price: Option<f64>,
    /// Ignored since phase 5 (oracle median is used).
    #[serde(default)]
    #[allow(dead_code)]
    pub nusa_price: f64,
    /// Operator performing the rebalance (must be signer + in
    /// OPERATOR_ADDRESSES).
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MintResponse {
    pub success: bool,
    pub user: String,
    pub nusa_deposited: String,
    pub nusd_minted: String,
    pub collateral_ratio: f64,
    pub health: f64,
    /// Oracle median price actually used.
    pub price_used: f64,
    /// "oracle:median" or "env:NUSA_PRICE_USD (dev seed)".
    pub price_source: String,
    /// Phase 6: collateral asset/amount actually debited.
    pub collateral_asset: String,
    pub collateral_deposited: String,
    /// Phase 6: ZRAXD token address + user's ZRAXD balance after mint.
    pub nusd_token_address: String,
    pub nusd_balance: String,
}

#[derive(Debug, Serialize)]
pub struct BurnResponse {
    pub success: bool,
    pub user: String,
    pub nusd_burned: String,
    /// Native collateral returned ("0" for token-collateral positions).
    pub nusa_returned: String,
    pub remaining_collateral: String,
    pub price_used: f64,
    pub price_source: String,
    /// Phase 6: collateral asset/amount actually returned.
    pub collateral_asset: String,
    pub collateral_returned: String,
    pub nusd_token_address: String,
    pub nusd_balance: String,
}

#[derive(Debug, Serialize)]
pub struct RebalanceResponse {
    pub success: bool,
    pub previous_price: f64,
    pub current_price: f64,
    pub action_taken: String,
    pub supply_change: String,
    pub collateral_ratio: f64,
    /// Effective ZRAX price (oracle median).
    pub price_used: f64,
    pub price_source: String,
}

// ===== Internal Structures =====

#[derive(Debug, Clone)]
struct StablecoinData {
    total_supply: u128,
    target_price: f64,
    current_price: f64,
    collateral_ratio: f64,
    nusa_reserves: u128,
    nusd_supply: u128,
    paused: bool, // Emergency pause (mint/rebalance only, batch 25)
    /// Batch 25: cumulative written-off bad debt (ZRAXD base units).
    bad_debt: u128,
    max_supply_cap: u128, // Maximum ZRAXD supply
    last_rebalance: u64,  // Timestamp for cooldown
}

#[derive(Debug, Clone)]
struct Position {
    user: String,
    nusa_deposited: u128,
    nusd_minted: u128,
    last_action: u64, // Timestamp for cooldown
    /// Phase 6: single collateral asset per position.
    collateral_asset: String,
    /// Phase 6: collateral base units (mirrors nusa_deposited for ZRAX).
    collateral_amount: u128,
    /// Batch 25: cumulative bad debt written off from this position.
    bad_debt: u128,
}

// ===== Safety Constants =====

const MIN_COLLATERAL: u128 = 100; // Minimum 100 ZRAX
const MIN_MINT: u128 = 10; // Minimum 10 ZRAXD
const MAX_MINT_PER_USER: u128 = 1_000_000_000_000_000_000; // 1M ZRAXD per user, in base units (1 ZRAXD = 1e12 units, same as ZRAX)
const MAX_TOTAL_SUPPLY: u128 = 100_000_000_000_000_000_000; // 100M ZRAXD total cap, in base units
const MIN_PRICE: f64 = 0.01; // Minimum $0.01 (sanity check)
const MAX_PRICE: f64 = 100.0; // Maximum $100 (sanity check)
const REBALANCE_COOLDOWN: u64 = 60; // 60 seconds between rebalances
const ACTION_COOLDOWN: u64 = 1; // 1 second between user actions
const BASE_COLLATERAL_RATIO: f64 = 1.50;
const MAX_COLLATERAL_RATIO: f64 = 2.50;
const CR_ADJUST_STEP: f64 = 0.05;
/// Secondary collateral: bridged USDC is a (near-)pegged asset, so it
/// mints ZRAXD at a lower, SEPARATE ratio than volatile ZRAX (110% vs the
/// dynamic >= 150% ZRAX ratio) with its own liquidation threshold (105%).
/// Rebalance never moves these; they are always capped by the ZRAX ratio.
pub const USDC_COLLATERAL_ASSET: &str = "USDC";
pub const USDC_COLLATERAL_RATIO: f64 = 1.10;
pub const USDC_LIQUIDATION_THRESHOLD: f64 = 1.05;
/// Batch 25 liquidation close factor: at most 50% of debt repaid
/// per liquidation (full close only when underwater).
pub const CLOSE_FACTOR_BPS: u128 = 5_000;
/// Batch 25 liquidation bonus: seized value = repaid value + 5%
/// (the pre-existing reported bonus, now actually seized).
pub const LIQUIDATION_BONUS_BPS: u128 = 500;
/// Health bps sentinel for a debt-free position (displayed as 100%).
pub const HEALTH_BPS_NO_DEBT: u128 = 1_000_000;

fn is_usdc_collateral(asset: &str) -> bool {
    asset.eq_ignore_ascii_case(USDC_COLLATERAL_ASSET)
}

/// Mint collateral ratio for `asset` given the live ZRAX ratio.
fn mint_ratio_for(asset: &str, nusa_ratio: f64) -> f64 {
    if is_usdc_collateral(asset) {
        USDC_COLLATERAL_RATIO.min(nusa_ratio)
    } else {
        nusa_ratio
    }
}

/// Liquidation threshold for `asset` given the global one.
fn liquidation_threshold_for(asset: &str, base_threshold: f64) -> f64 {
    if is_usdc_collateral(asset) {
        USDC_LIQUIDATION_THRESHOLD.min(base_threshold)
    } else {
        base_threshold
    }
}

// ===== Main Stablecoin Protocol =====

#[derive(Clone)]
pub struct Stablecoin {
    state: Arc<WorldState>,
    tokens: TokenRegistry,
    oracle: OracleService,
    data: Arc<RwLock<StablecoinData>>,
    positions: Arc<RwLock<HashMap<String, Position>>>,
    // Behind a lock so restore(&self) can replace it too.
    liquidation_threshold: Arc<RwLock<f64>>, // 120% = 1.2
}

impl Stablecoin {
    /// Standalone stablecoin with its own empty oracle (tests).
    /// The RPC server uses [`Stablecoin::with_oracle`].
    pub fn new(state: Arc<WorldState>) -> Self {
        Self::with_oracle(state, OracleService::new())
    }

    pub fn with_oracle(state: Arc<WorldState>, oracle: OracleService) -> Self {
        let tokens = TokenRegistry::new(state.clone());
        Self::with_deps(state, tokens, oracle)
    }

    /// Phase 6: shared TokenRegistry (coordinator wiring in
    /// server.rs) so ZRAXD is the node's real token.
    pub fn with_deps(state: Arc<WorldState>, tokens: TokenRegistry, oracle: OracleService) -> Self {
        Self {
            state,
            tokens,
            oracle,
            data: Arc::new(RwLock::new(StablecoinData {
                total_supply: 0,
                target_price: 1.0,
                current_price: 1.0,
                collateral_ratio: 1.5, // 150%
                nusa_reserves: 0,
                nusd_supply: 0,
                paused: false,
                bad_debt: 0,
                max_supply_cap: MAX_TOTAL_SUPPLY,
                last_rebalance: 0,
            })),
            positions: Arc::new(RwLock::new(HashMap::new())),
            liquidation_threshold: Arc::new(RwLock::new(1.2)),
        }
    }

    /// Serialize ALL internal state (protocol data, positions, liquidation
    /// threshold) as versioned JSON: `{"v":1,"data":{...},"positions":
    /// {user:{...}},"liquidation_threshold":1.2}` with u128 values as
    /// decimal strings. Escrow balance lives in WorldState accounts,
    /// persisted with the accounts, not here.
    pub async fn snapshot(&self) -> serde_json::Value {
        let data = self.data.read().await;
        let positions = self.positions.read().await;
        let liquidation_threshold = *self.liquidation_threshold.read().await;
        let positions_json: serde_json::Map<String, serde_json::Value> = positions
            .iter()
            .map(|(user, pos)| {
                (
                    user.clone(),
                    json!({
                        "user": pos.user,
                        "nusa_deposited": pos.nusa_deposited.to_string(),
                        "nusd_minted": pos.nusd_minted.to_string(),
                        "last_action": pos.last_action,
                        "collateral_asset": pos.collateral_asset,
                        "collateral_amount": pos.collateral_amount.to_string(),
                        // Batch 64: per-position bad debt was read
                        // on restore but never written, so it was
                        // silently lost across restart.
                        "bad_debt": pos.bad_debt.to_string(),
                    }),
                )
            })
            .collect();
        json!({
            "v": 1,
            "data": {
                "total_supply": data.total_supply.to_string(),
                "target_price": data.target_price,
                "current_price": data.current_price,
                "collateral_ratio": data.collateral_ratio,
                "nusa_reserves": data.nusa_reserves.to_string(),
                "nusd_supply": data.nusd_supply.to_string(),
                "paused": data.paused,
                "bad_debt": data.bad_debt.to_string(),
                "max_supply_cap": data.max_supply_cap.to_string(),
                "last_rebalance": data.last_rebalance,
            },
            "positions": positions_json,
            "liquidation_threshold": liquidation_threshold,
        })
    }

    /// Replace ALL internal state from a `snapshot()` value. Everything is
    /// parsed/validated before live state is touched, so a bad snapshot
    /// leaves the protocol unchanged.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let obj = v
            .as_object()
            .ok_or("stablecoin snapshot must be a JSON object")?;
        if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported stablecoin snapshot version".to_string());
        }
        let d = obj
            .get("data")
            .and_then(|x| x.as_object())
            .ok_or("stablecoin snapshot missing 'data' object")?;
        let get_u128 = |key: &str| -> Result<u128, String> {
            d.get(key)
                .ok_or_else(|| format!("stablecoin snapshot data missing {}", key))
                .and_then(parse_u128_value)
        };
        let get_f64 = |key: &str| -> Result<f64, String> {
            d.get(key)
                .and_then(|x| x.as_f64())
                .filter(|x| x.is_finite())
                .ok_or_else(|| format!("stablecoin snapshot data missing/invalid {}", key))
        };
        let data = StablecoinData {
            total_supply: get_u128("total_supply")?,
            target_price: get_f64("target_price")?,
            current_price: get_f64("current_price")?,
            collateral_ratio: get_f64("collateral_ratio")?,
            nusa_reserves: get_u128("nusa_reserves")?,
            nusd_supply: get_u128("nusd_supply")?,
            paused: d
                .get("paused")
                .and_then(|x| x.as_bool())
                .ok_or("stablecoin snapshot data missing paused")?,
            // Batch 25 additive: pre-batch-25 snapshots have no bad_debt.
            bad_debt: match d.get("bad_debt") {
                Some(v) => parse_u128_value(v)?,
                None => 0,
            },
            max_supply_cap: get_u128("max_supply_cap")?,
            last_rebalance: d
                .get("last_rebalance")
                .and_then(|x| x.as_u64())
                .ok_or("stablecoin snapshot data missing last_rebalance")?,
        };
        let positions_obj = obj
            .get("positions")
            .and_then(|x| x.as_object())
            .ok_or("stablecoin snapshot missing 'positions' object")?;
        let mut positions = HashMap::new();
        for (user, pos_v) in positions_obj {
            let p = pos_v.as_object().ok_or_else(|| {
                format!("stablecoin snapshot position {} must be an object", user)
            })?;
            let get_pos_u128 = |key: &str| -> Result<u128, String> {
                p.get(key)
                    .ok_or_else(|| format!("stablecoin snapshot position missing {}", key))
                    .and_then(parse_u128_value)
            };
            let nusa_deposited = get_pos_u128("nusa_deposited")?;
            positions.insert(
                user.clone(),
                Position {
                    user: p
                        .get("user")
                        .and_then(|x| x.as_str())
                        .unwrap_or(user.as_str())
                        .to_string(),
                    nusa_deposited,
                    nusd_minted: get_pos_u128("nusd_minted")?,
                    last_action: p
                        .get("last_action")
                        .and_then(|x| x.as_u64())
                        .ok_or("stablecoin snapshot position missing last_action")?,
                    // Phase 5 snapshots: native collateral only.
                    collateral_asset: p
                        .get("collateral_asset")
                        .and_then(|x| x.as_str())
                        .unwrap_or("ZRAX")
                        .to_string(),
                    collateral_amount: match p.get("collateral_amount") {
                        Some(v) => parse_u128_value(v)?,
                        None => nusa_deposited,
                    },
                    bad_debt: match p.get("bad_debt") {
                        Some(v) => parse_u128_value(v)?,
                        None => 0,
                    },
                },
            );
        }
        let liquidation_threshold = match obj.get("liquidation_threshold") {
            Some(x) => Some(
                x.as_f64()
                    .filter(|t| t.is_finite() && *t > 1.0 && *t <= BASE_COLLATERAL_RATIO)
                    .ok_or("stablecoin snapshot liquidation_threshold invalid")?,
            ),
            None => None,
        };

        // Batch 64 restore invariants, validated before live state
        // is touched. Internal: supply ledger coherence
        // (total == nusd_supply <= fixed cap), protocol params in
        // the ranges the live paths maintain (a snapshot ratio
        // below the base would mint unbacked ZRAXD per collateral;
        // a raised cap would mint past the token reserve),
        // positions keyed by their user with normalized collateral
        // asset, native/non-native collateral mirrors exact, no
        // debt without collateral, per-user mint cap, and the
        // aggregate ledgers (reserves = native collateral sum;
        // minted + bad debt <= supply, the difference being
        // rebalance expansion held by the rebalance account).
        if data.max_supply_cap != MAX_TOTAL_SUPPLY
            || data.nusd_supply > data.max_supply_cap
            || data.total_supply != data.nusd_supply
        {
            return Err("stablecoin snapshot supply/cap incoherent".to_string());
        }
        if data.target_price != 1.0
            || !(MIN_PRICE..=MAX_PRICE).contains(&data.current_price)
            || !(BASE_COLLATERAL_RATIO..=MAX_COLLATERAL_RATIO).contains(&data.collateral_ratio)
        {
            return Err("stablecoin snapshot price/ratio params out of range".to_string());
        }
        let mut sum_minted: u128 = 0;
        let mut sum_position_bad_debt: u128 = 0;
        let mut sum_native_collateral: u128 = 0;
        let mut collateral_by_asset: HashMap<String, u128> = HashMap::new();
        for (user, pos) in &positions {
            if pos.user != *user || user.trim().is_empty() || user.starts_with("system:") {
                return Err(format!(
                    "stablecoin snapshot position {} user mismatch/system",
                    user
                ));
            }
            if crate::rpc::oracle::normalize_asset(&pos.collateral_asset)
                .map(|a| a != pos.collateral_asset)
                .unwrap_or(true)
            {
                return Err(format!(
                    "stablecoin snapshot position {} collateral asset {:?} not normalized",
                    user, pos.collateral_asset
                ));
            }
            if is_native(&pos.collateral_asset) {
                if pos.nusa_deposited != pos.collateral_amount {
                    return Err(format!(
                        "stablecoin snapshot position {} native collateral mirror mismatch",
                        user
                    ));
                }
                sum_native_collateral = sum_native_collateral
                    .checked_add(pos.collateral_amount)
                    .ok_or("stablecoin snapshot collateral overflow")?;
            } else if pos.nusa_deposited != 0 {
                return Err(format!(
                    "stablecoin snapshot position {} non-native nusa_deposited nonzero",
                    user
                ));
            }
            if pos.nusd_minted > MAX_MINT_PER_USER {
                return Err(format!(
                    "stablecoin snapshot position {} minted above per-user cap",
                    user
                ));
            }
            if pos.nusd_minted > 0 && pos.collateral_amount == 0 {
                return Err(format!(
                    "stablecoin snapshot position {} debt without collateral",
                    user
                ));
            }
            sum_minted = sum_minted
                .checked_add(pos.nusd_minted)
                .ok_or("stablecoin snapshot minted overflow")?;
            sum_position_bad_debt = sum_position_bad_debt
                .checked_add(pos.bad_debt)
                .ok_or("stablecoin snapshot bad debt overflow")?;
            let entry = collateral_by_asset
                .entry(pos.collateral_asset.clone())
                .or_insert(0);
            *entry = entry
                .checked_add(pos.collateral_amount)
                .ok_or("stablecoin snapshot collateral overflow")?;
        }
        if data.nusa_reserves != sum_native_collateral {
            return Err(format!(
                "stablecoin snapshot nusa_reserves {} != native collateral sum {}",
                data.nusa_reserves, sum_native_collateral
            ));
        }
        // Per-position bad debt only started persisting in batch
        // 64 snapshots; older ones restore it as 0, so the sum may
        // legitimately lag the protocol total — never exceed it.
        if sum_position_bad_debt > data.bad_debt {
            return Err(
                "stablecoin snapshot position bad debt exceeds protocol bad debt".to_string(),
            );
        }
        if sum_minted
            .checked_add(data.bad_debt)
            .map(|t| t > data.nusd_supply)
            .unwrap_or(true)
        {
            return Err(format!(
                "stablecoin snapshot minted {} + bad debt {} exceeds supply {}",
                sum_minted, data.bad_debt, data.nusd_supply
            ));
        }

        // Cross-ledger escrow checks. Data is available at every
        // production restore point (token registry restored
        // before stablecoin; account balances final/rolled back):
        // native escrow must cover reserves, each token-collateral
        // escrow holder must cover that asset's collateral, and
        // when the ZRAXD token exists its circulating supply must
        // equal the ledger exactly (same invariant rebalance
        // enforces). ZRAXD token absent = legacy pre-token
        // snapshot: the designed migration on first use credits
        // positions from a freshly created reserve, so only the
        // internal bounds above apply.
        let native_escrow = self
            .state
            .try_get_balance(ESCROW_ACCOUNT)
            .await?
            .unwrap_or(0);
        if native_escrow < data.nusa_reserves {
            return Err(format!(
                "stablecoin snapshot reserves {} exceed native escrow {} (phantom collateral rejected)",
                data.nusa_reserves, native_escrow
            ));
        }
        for (asset, total) in &collateral_by_asset {
            if is_native(asset) || *total == 0 {
                continue;
            }
            let holder = collateral_escrow(asset);
            let balance = self
                .tokens
                .erc20_balance_amount(&format!("0xTOKEN_{}", asset), &holder)
                .await
                .map_err(|e| {
                    format!(
                        "stablecoin snapshot collateral asset {} token unavailable: {}",
                        asset, e
                    )
                })?;
            if balance < *total {
                return Err(format!(
                    "stablecoin snapshot {} collateral {} exceeds escrow holder balance {}",
                    asset, total, balance
                ));
            }
        }
        if self.tokens.resolve_erc20(NUSD_SYMBOL).await.is_ok() {
            let decimals = self.tokens.token_decimals(NUSD_SYMBOL).await?;
            if decimals != crate::rpc::token::DEFAULT_DECIMALS {
                return Err(format!(
                    "stablecoin restore: ZRAXD decimals {} != canonical {}",
                    decimals,
                    crate::rpc::token::DEFAULT_DECIMALS
                ));
            }
            let listed = self.tokens.list_erc20_tokens().await?;
            let supply = listed["tokens"]
                .as_array()
                .and_then(|tokens| {
                    tokens
                        .iter()
                        .find(|t| t["symbol"].as_str() == Some(NUSD_SYMBOL))
                })
                .and_then(|t| t["total_supply"].as_str())
                .and_then(|s| s.parse::<u128>().ok())
                .ok_or("stablecoin restore: ZRAXD supply not found")?;
            if supply != MAX_TOTAL_SUPPLY {
                return Err(format!(
                    "stablecoin restore: ZRAXD total supply {} != cap {} (counterfeit rejected)",
                    supply, MAX_TOTAL_SUPPLY
                ));
            }
            let reserve_bal = self.nusd_balance(NUSD_RESERVE).await;
            let circulating = MAX_TOTAL_SUPPLY
                .checked_sub(reserve_bal)
                .ok_or("stablecoin restore: ZRAXD reserve balance exceeds total cap")?;
            if circulating != data.nusd_supply {
                return Err(format!(
                    "stablecoin snapshot supply ledger {} != ZRAXD circulating {} (phantom supply rejected)",
                    data.nusd_supply, circulating
                ));
            }
        }
        // Fully parsed: swap in (lock order data -> positions -> threshold).
        let mut live_data = self.data.write().await;
        let mut live_positions = self.positions.write().await;
        let mut live_threshold = self.liquidation_threshold.write().await;
        *live_data = data;
        *live_positions = positions;
        if let Some(t) = liquidation_threshold {
            *live_threshold = t;
        }
        Ok(())
    }

    // ===== Emergency Controls =====

    pub async fn pause(&self, operator: Option<&str>) -> Result<serde_json::Value, String> {
        auth::require_operator(operator)?;
        let mut data = self.data.write().await;
        data.paused = true;
        Ok(serde_json::json!({
            "success": true,
            "message": "Stablecoin system PAUSED - mint/rebalance disabled; burn (repay/exit) and liquidation remain open"
        }))
    }

    pub async fn unpause(&self, operator: Option<&str>) -> Result<serde_json::Value, String> {
        auth::require_operator(operator)?;
        let mut data = self.data.write().await;
        data.paused = false;
        Ok(serde_json::json!({
            "success": true,
            "message": "Stablecoin system RESUMED - Operations enabled"
        }))
    }

    pub async fn is_paused(&self) -> bool {
        let data = self.data.read().await;
        data.paused
    }

    // ===== Price Validation =====

    fn validate_price(price: f64) -> Result<(), String> {
        if price.is_nan() || price.is_infinite() {
            return Err("Invalid price: NaN or Infinite".to_string());
        }
        if price < MIN_PRICE || price > MAX_PRICE {
            return Err(format!(
                "Invalid price: ${:.2} (must be between ${:.2} and ${:.2})",
                price, MIN_PRICE, MAX_PRICE
            ));
        }
        Ok(())
    }

    /// Effective ZRAX price from the oracle median (phase 5).
    /// Caller-supplied prices are never used; no fresh oracle price
    /// is an error, not a fallback.
    async fn effective_price(&self) -> Result<(f64, &'static str), String> {
        self.oracle.nusa_price_usd().await
    }

    /// Phase 6: effective oracle price for a collateral asset.
    async fn asset_price(&self, asset: &str) -> Result<(f64, &'static str), String> {
        self.oracle.asset_price_usd(asset).await
    }

    /// Phase 6: ensure the ZRAXD TokenRegistry token exists, creating
    /// it (cap supply to the reserve holder) and migrating legacy
    /// position balances on first creation. `positions` is the
    /// caller's locked position map (migration credits each holder
    /// their `nusd_minted`, sorted by user for determinism). Returns
    /// true when the token was freshly created.
    fn mul_div_u128(a: u128, b: u128, denom: u128) -> Result<u128, String> {
        if denom == 0 {
            return Err("Division by zero".to_string());
        }
        if a == 0 || b == 0 {
            return Ok(0);
        }
        if let Some(prod) = a.checked_mul(b) {
            return Ok(prod / denom);
        }
        let a_lo = a & 0xffff_ffff_ffff_ffff;
        let a_hi = a >> 64;
        let b_lo = b & 0xffff_ffff_ffff_ffff;
        let b_hi = b >> 64;
        let p0 = a_lo * b_lo;
        let p1 = a_lo * b_hi;
        let p2 = a_hi * b_lo;
        let p3 = a_hi * b_hi;
        let mid = (p0 >> 64) + (p1 & 0xffff_ffff_ffff_ffff) + (p2 & 0xffff_ffff_ffff_ffff);
        let lo = (p0 & 0xffff_ffff_ffff_ffff) | (mid << 64);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
        if hi >= denom {
            return Err("Overflow in proportional collateral calculation".to_string());
        }
        let mut rem: u128 = hi;
        let mut quot: u128 = 0;
        for i in (0..128).rev() {
            let bit = (lo >> i) & 1;
            let carry = rem >> 127;
            rem = (rem << 1) | bit;
            if carry != 0 || rem >= denom {
                rem = rem.wrapping_sub(denom);
                quot |= 1u128 << i;
            }
        }
        Ok(quot)
    }

    /// Initialize `0xTOKEN_ZRAXD` at boot/genesis so no user can front-run
    /// the reserved ZRAXD token symbol.
    pub async fn ensure_nusd_initialized(&self) -> Result<(), String> {
        let positions = self.positions.read().await;
        let _ = self.ensure_nusd_token(&positions).await?;
        Ok(())
    }

    async fn ensure_nusd_token(
        &self,
        positions: &HashMap<String, Position>,
    ) -> Result<bool, String> {
        if self.tokens.resolve_erc20(NUSD_SYMBOL).await.is_ok() {
            return Ok(false);
        }
        self.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some(NUSD_RESERVE.to_string()),
                name: "Zarax USD".to_string(),
                symbol: NUSD_SYMBOL.to_string(),
                total_supply: MAX_TOTAL_SUPPLY,
                token_type: "ERC20".to_string(),
                decimals: Some(crate::rpc::token::DEFAULT_DECIMALS),
            })
            .await
            .map_err(|e| format!("creating ZRAXD token failed: {}", e))?;
        // Migrate legacy ledger balances into real token balances.
        let mut holders: Vec<(&String, u128)> = positions
            .iter()
            .filter(|(_, pos)| pos.nusd_minted > 0)
            .map(|(user, pos)| (user, pos.nusd_minted))
            .collect();
        holders.sort_by(|a, b| a.0.cmp(b.0));
        for (user, amount) in holders {
            self.tokens
                .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, user, amount)
                .await
                .map_err(|e| format!("ZRAXD legacy migration for {} failed: {}", user, e))?;
        }
        Ok(true)
    }

    /// Phase 6: actual ZRAXD token balance of a holder (0 if the token
    /// does not exist yet).
    pub async fn nusd_balance(&self, holder: &str) -> u128 {
        self.tokens
            .erc20_balance_amount(NUSD_TOKEN_ADDRESS, holder)
            .await
            .unwrap_or(0)
    }

    /// Move collateral leg: native via WorldState, token via registry.
    async fn move_collateral(
        &self,
        asset: &str,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        if is_native(asset) {
            self.state
                .transfer_balance(from, to, amount)
                .await
                .map(|_| ())
                .map_err(|e| format!("native collateral leg failed: {}", e))
        } else {
            self.tokens.transfer_asset(asset, from, to, amount).await
        }
    }

    // ===== Cooldown Check =====

    fn check_cooldown(last_action: u64, cooldown: u64) -> Result<(), String> {
        if last_action == 0 {
            return Ok(());
        }

        let now = crate::core::module_log::deterministic_now_secs() as u64;

        if now < last_action + cooldown {
            let remaining = (last_action + cooldown) - now;
            return Err(format!(
                "Cooldown active: Please wait {} seconds",
                remaining
            ));
        }
        Ok(())
    }

    // ===== Mint ZRAXD =====

    /// Mint ZRAXD against collateral (native ZRAX or, phase 6, a
    /// token asset valued at its oracle price): debits collateral
    /// into escrow and transfers real ZRAXD reserve -> user before
    /// any ledger mutation; failures roll back completed legs and
    /// leave position/reserves unchanged. Price is the oracle median
    /// for the collateral asset (module doc).
    pub async fn mint(&self, req: MintRequest) -> Result<MintResponse, String> {
        if self.is_paused().await {
            return Err("System is PAUSED - Operations disabled".to_string());
        }
        let asset =
            crate::rpc::oracle::normalize_asset(req.collateral_asset.as_deref().unwrap_or("ZRAX"))?;
        // A liability of this protocol is not independent collateral.
        if asset == NUSD_SYMBOL {
            return Err("ZRAXD cannot be used as its own collateral".to_string());
        }
        let amount_str = req
            .collateral_amount
            .clone()
            .unwrap_or_else(|| req.nusa_amount.clone());
        let collateral_amount = amount_str
            .parse::<u128>()
            .map_err(|_| "Invalid collateral amount".to_string())?;
        if collateral_amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if collateral_amount < MIN_COLLATERAL {
            return Err(format!(
                "Minimum collateral is {} base units",
                MIN_COLLATERAL
            ));
        }
        // Oracle price for the collateral asset; missing/stale fails.
        let (price, price_source) = self.asset_price(&asset).await?;
        let coll_dec = self.tokens.asset_decimals_or_default(&asset).await;
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;

        let mut data = self.data.write().await;
        let mut positions = self.positions.write().await;

        // Validate everything against current state before moving balance.
        let nusd_to_mint = Self::collateral_to_nusd(
            collateral_amount,
            price,
            mint_ratio_for(&asset, data.collateral_ratio),
            coll_dec,
            nusd_dec,
        );
        if nusd_to_mint < MIN_MINT {
            return Err(format!(
                "Would mint {} ZRAXD, minimum is {} ZRAXD. Deposit more collateral.",
                nusd_to_mint, MIN_MINT
            ));
        }
        if data
            .nusd_supply
            .checked_add(nusd_to_mint)
            .is_none_or(|t| t > data.max_supply_cap)
        {
            return Err(format!(
                "Supply cap reached: {} / {} ZRAXD",
                data.nusd_supply, data.max_supply_cap
            ));
        }
        let (existing_collateral, existing_minted, last_action) = match positions.get(&req.user) {
            Some(pos) => {
                // One collateral asset per position (phase 6).
                if pos.collateral_amount > 0 && pos.collateral_asset != asset {
                    return Err(format!(
                        "position collateral asset is {}; burn/liquidate before minting against {}",
                        pos.collateral_asset, asset
                    ));
                }
                (pos.collateral_amount, pos.nusd_minted, pos.last_action)
            }
            None => (0, 0, 0),
        };
        Self::check_cooldown(last_action, ACTION_COOLDOWN)?;
        if existing_minted
            .checked_add(nusd_to_mint)
            .is_none_or(|t| t > MAX_MINT_PER_USER)
        {
            return Err(format!(
                "Max mint per user exceeded: {} ZRAXD",
                MAX_MINT_PER_USER
            ));
        }
        let new_collateral = existing_collateral
            .checked_add(collateral_amount)
            .ok_or("Overflow in calculation")?;
        let new_minted = existing_minted
            .checked_add(nusd_to_mint)
            .ok_or("Overflow in calculation")?;
        // A new mint must satisfy the configured ratio for the entire
        // position, including debt that accumulated before a price move.
        let projected_health =
            Self::checked_health_bps_for(new_collateral, new_minted, price, coll_dec, nusd_dec)?;
        let required_bps =
            (mint_ratio_for(&asset, data.collateral_ratio) * 10_000.0).round() as u128;
        if projected_health < required_bps {
            return Err(format!(
                "Projected collateral ratio {} bps is below required {} bps",
                projected_health, required_bps
            ));
        }
        let new_reserves = if is_native(&asset) {
            data.nusa_reserves
                .checked_add(collateral_amount)
                .ok_or("Overflow in calculation")?
        } else {
            data.nusa_reserves
        };

        // Ensure real ZRAXD token (migrates legacy balances once),
        // debit collateral, then pay ZRAXD reserve -> user. Roll back
        // the collateral leg if the ZRAXD leg fails.
        self.ensure_nusd_token(&positions).await?;
        let escrow = collateral_escrow(&asset);
        self.move_collateral(&asset, &req.user, &escrow, collateral_amount)
            .await
            .map_err(|e| format!("Collateral debit failed: {}", e))?;
        if let Err(e) = self
            .tokens
            .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, &req.user, nusd_to_mint)
            .await
        {
            let _ = self
                .move_collateral(&asset, &escrow, &req.user, collateral_amount)
                .await;
            return Err(format!(
                "ZRAXD mint transfer failed (reserve insufficient?): {}",
                e
            ));
        }

        // Mutate ledger (cannot fail from here on).
        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let position = positions.entry(req.user.clone()).or_insert(Position {
            user: req.user.clone(),
            nusa_deposited: 0,
            nusd_minted: 0,
            last_action: 0,
            collateral_asset: asset.clone(),
            collateral_amount: 0,
            bad_debt: 0,
        });
        position.collateral_asset = asset.clone();
        position.collateral_amount = new_collateral;
        position.nusa_deposited = if is_native(&asset) { new_collateral } else { 0 };
        position.nusd_minted = new_minted;
        position.last_action = now;

        data.nusa_reserves = new_reserves;
        data.nusd_supply += nusd_to_mint;
        data.total_supply += nusd_to_mint;

        let health = Self::calculate_health_with_decimals(position, price, coll_dec, nusd_dec);
        let nusd_balance = self.nusd_balance(&req.user).await;
        Ok(MintResponse {
            success: true,
            user: req.user,
            nusa_deposited: position.nusa_deposited.to_string(),
            nusd_minted: position.nusd_minted.to_string(),
            collateral_ratio: mint_ratio_for(&asset, data.collateral_ratio),
            health,
            price_used: price,
            price_source: price_source.to_string(),
            collateral_asset: asset,
            collateral_deposited: new_collateral.to_string(),
            nusd_token_address: NUSD_TOKEN_ADDRESS.to_string(),
            nusd_balance: nusd_balance.to_string(),
        })
    }

    // ===== Burn ZRAXD =====

    /// Burn ZRAXD and reclaim collateral in the position's asset
    /// (phase 6): transfers real ZRAXD user -> reserve (fails if the
    /// user no longer holds it), then pays collateral out of escrow;
    /// failures roll back and leave position/reserves unchanged.
    /// Price is the oracle median for the collateral asset.
    pub async fn burn(&self, req: BurnRequest) -> Result<BurnResponse, String> {
        // Batch 25: pause must never trap users — burn is repay/exit
        // and stays open while paused (mint/rebalance are blocked).
        let _paused = self.is_paused().await;
        let nusd_amount = req
            .nusd_amount
            .parse::<u128>()
            .map_err(|_| "Invalid ZRAXD amount".to_string())?;
        if nusd_amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let mut data = self.data.write().await;
        let mut positions = self.positions.write().await;

        // Validate + compute before moving balance.
        let (asset, deposited, minted, last_action) = {
            let position = positions
                .get(&req.user)
                .ok_or_else(|| "User has no position".to_string())?;
            (
                position.collateral_asset.clone(),
                position.collateral_amount,
                position.nusd_minted,
                position.last_action,
            )
        };
        Self::check_cooldown(last_action, ACTION_COOLDOWN)?;
        if nusd_amount > minted {
            return Err("Cannot burn more ZRAXD than minted".to_string());
        }
        let (price, price_source) = self.asset_price(&asset).await?;
        let coll_dec = self.tokens.asset_decimals_or_default(&asset).await;
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;
        let collateral_to_return = if nusd_amount == minted {
            deposited
        } else {
            let proportional = Self::mul_div_u128(deposited, nusd_amount, minted)?;
            let remaining_coll = deposited - proportional;
            let remaining_nusd = minted - nusd_amount;
            // Batch 25 fixed-point health (bps), not f64.
            let remaining_health_bps = Self::checked_health_bps_for(
                remaining_coll,
                remaining_nusd,
                price,
                coll_dec,
                nusd_dec,
            )?;
            let required_bps =
                (mint_ratio_for(&asset, data.collateral_ratio) * 10_000.0).round() as u128;
            if remaining_health_bps < required_bps {
                return Err(format!(
                    "Partial burn would leave position undercollateralized (remaining health {} bps < required {} bps)",
                    remaining_health_bps, required_bps
                ));
            }
            proportional
        };
        if collateral_to_return > deposited {
            return Err("Insufficient collateral".to_string());
        }
        if is_native(&asset) && collateral_to_return > data.nusa_reserves {
            return Err("Insufficient reserves".to_string());
        }

        // Real ZRAXD leg first (user must actually hold the ZRAXD).
        self.ensure_nusd_token(&positions).await?;
        self.tokens
            .transfer_asset(NUSD_SYMBOL, &req.user, NUSD_RESERVE, nusd_amount)
            .await
            .map_err(|e| {
                format!(
                    "ZRAXD burn transfer failed (insufficient ZRAXD balance?): {}",
                    e
                )
            })?;
        // Collateral payout; roll the ZRAXD leg back on failure.
        let escrow = collateral_escrow(&asset);
        if let Err(e) = self
            .move_collateral(&asset, &escrow, &req.user, collateral_to_return)
            .await
        {
            let _ = self
                .tokens
                .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, &req.user, nusd_amount)
                .await;
            return Err(format!(
                "Collateral payout failed (escrow insufficient?): {}",
                e
            ));
        }

        // Mutate ledger (cannot fail from here on).
        data.nusd_supply = data.nusd_supply.saturating_sub(nusd_amount);
        data.total_supply = data.total_supply.saturating_sub(nusd_amount);
        if is_native(&asset) {
            data.nusa_reserves = data.nusa_reserves.saturating_sub(collateral_to_return);
        }
        let position = positions.get_mut(&req.user).unwrap();
        position.nusd_minted = position.nusd_minted.saturating_sub(nusd_amount);
        position.collateral_amount = position
            .collateral_amount
            .saturating_sub(collateral_to_return);
        if is_native(&asset) {
            position.nusa_deposited = position.collateral_amount;
        }
        position.last_action = crate::core::module_log::deterministic_now_secs() as u64;
        let remaining = position.collateral_amount;
        let nusd_balance = self.nusd_balance(&req.user).await;

        Ok(BurnResponse {
            success: true,
            user: req.user,
            nusd_burned: nusd_amount.to_string(),
            nusa_returned: if is_native(&asset) {
                collateral_to_return.to_string()
            } else {
                "0".to_string()
            },
            remaining_collateral: remaining.to_string(),
            price_used: price,
            price_source: price_source.to_string(),
            collateral_asset: asset,
            collateral_returned: collateral_to_return.to_string(),
            nusd_token_address: NUSD_TOKEN_ADDRESS.to_string(),
            nusd_balance: nusd_balance.to_string(),
        })
    }

    // ===== Rebalance (Oracle-Driven Algorithmic Peg Maintenance) =====

    /// Rebalance supply and collateral ratio toward the $1.00 ± $0.01 peg
    /// (operator-only), driven strictly by the live `OracleService` median
    /// feeds (caller-supplied `market_price` / `nusa_price` are ignored).
    /// Fails automatically if the ZRAX/USD oracle feed (or any active
    /// collateral asset feed) is missing or stale.
    pub async fn rebalance(&self, req: RebalanceRequest) -> Result<RebalanceResponse, String> {
        auth::require_operator(req.operator.as_deref())?;
        if self.is_paused().await {
            return Err("System is PAUSED - Operations disabled".to_string());
        }

        // Mandatory fresh oracle ZRAX/USD price (rejects empty/stale oracle).
        let (nusa_price, price_source) = self.effective_price().await?;
        Self::validate_price(nusa_price)?;

        let mut data = self.data.write().await;
        let positions = self.positions.read().await;

        Self::check_cooldown(data.last_rebalance, REBALANCE_COOLDOWN)?;

        // Exact supply accounting invariant (batch 17): circulating
        // ZRAXD (cap - reserve token balance) must equal the internal
        // ledger before any rebalance leg moves. Drift (tampered or
        // legacy-inconsistent state) fails closed with no mutation;
        // expansion can therefore never mint unbacked ZRAXD against a
        // reserve that does not actually hold it.
        self.ensure_nusd_token(&positions).await?;
        let reserve_bal = self.nusd_balance(NUSD_RESERVE).await;
        let circulating = MAX_TOTAL_SUPPLY.checked_sub(reserve_bal).ok_or_else(|| {
            "ZRAXD reserve balance exceeds total cap; rebalance refused".to_string()
        })?;
        if circulating != data.nusd_supply {
            return Err(format!(
                "ZRAXD supply accounting mismatch: ledger {} != circulating {} (cap - reserve); rebalance refused",
                data.nusd_supply, circulating
            ));
        }

        // Oracle value of all active collateral (fail-closed on any
        // missing/stale collateral-asset feed, in every branch — not
        // only the implied-peg fallback). Used both for the implied
        // peg and for the expansion backing bound below.
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;
        let (total_collateral_usd, collateral_usd_e9) = {
            let mut active: Vec<(&String, &Position)> = positions
                .iter()
                .filter(|(_, p)| p.collateral_amount > 0)
                .collect();
            active.sort_by(|a, b| a.0.cmp(b.0));
            if !active.is_empty() {
                let mut sum = 0.0;
                let mut sum_e9 = 0u128;
                for (_, pos) in active {
                    let (p_usd, _) = self.asset_price(&pos.collateral_asset).await?;
                    Self::validate_price(p_usd)?;
                    let c_dec = self
                        .tokens
                        .asset_decimals_or_default(&pos.collateral_asset)
                        .await;
                    sum +=
                        (pos.collateral_amount as f64 / TokenRegistry::scale_factor(c_dec)) * p_usd;
                    let value_e9 =
                        Self::rebalance_collateral_value_e9(pos.collateral_amount, p_usd, c_dec)?;
                    sum_e9 = sum_e9
                        .checked_add(value_e9)
                        .ok_or("rebalance collateral valuation overflow")?;
                }
                (sum, sum_e9)
            } else {
                let decimals = crate::rpc::token::NATIVE_DECIMALS;
                (
                    (data.nusa_reserves as f64 / TokenRegistry::scale_factor(decimals))
                        * nusa_price,
                    Self::rebalance_collateral_value_e9(data.nusa_reserves, nusa_price, decimals)?,
                )
            }
        };
        if !total_collateral_usd.is_finite() || total_collateral_usd < 0.0 {
            return Err("Invalid collateral valuation from oracle".to_string());
        }

        // Determine oracle-driven ZRAXD peg price:
        // 1) Direct fresh ZRAXD/USD oracle feed if available;
        // 2) Otherwise implied peg derived from active oracle-valued collateral
        //    backing circulating ZRAXD at the base 150% collateral ratio.
        let effective_nusd_price = match self.oracle.asset_price_usd(NUSD_SYMBOL).await {
            Ok((p, _)) => {
                Self::validate_price(p)?;
                p
            }
            Err(_) if data.nusd_supply == 0 => data.target_price,
            Err(_) => {
                let nusd_whole = data.nusd_supply as f64 / TokenRegistry::scale_factor(nusd_dec);
                let implied = (total_collateral_usd / nusd_whole) / BASE_COLLATERAL_RATIO;
                if !implied.is_finite() {
                    return Err("Invalid implied peg price from oracle valuation".to_string());
                }
                implied.clamp(MIN_PRICE, MAX_PRICE)
            }
        };

        // Decide the action and validate it before mutating anything.
        // Step is exactly 1% of supply in integer base units (floor).
        enum Action {
            Expand(u128),
            Contract(u128),
            /// Expansion signalled but no excess collateral backs it.
            ExpandBlocked,
            None,
        }
        let step = data.nusd_supply / 100;
        let mut new_cr = data.collateral_ratio;
        let action = if effective_nusd_price > data.target_price + 0.01 {
            // Backing bound (batch 17): expansion is real minting out
            // of the reserve, so post-expansion supply must stay
            // backed at the base collateral ratio by oracle-valued
            // collateral. Headroom = collateral_usd / BASE_CR - supply
            // (floored, conservative). No headroom = no expansion and
            // no CR loosening, however strong the peg signal.
            // 150% = 1_500_000_000 in USD-e9. Round collateral value
            // down before computing the backing cap and reject overflow.
            // The peg signal and the existing 1% step/cap rules remain
            // unchanged; no float-to-u128 saturation can expand supply.
            let max_backed = Self::rebalance_backing_cap(collateral_usd_e9, nusd_dec)?;
            let headroom = max_backed.saturating_sub(data.nusd_supply);
            let cap_room = data.max_supply_cap.saturating_sub(data.nusd_supply);
            let expansion_amount = step.min(headroom).min(cap_room);
            if expansion_amount == 0 {
                Action::ExpandBlocked
            } else {
                if new_cr > BASE_COLLATERAL_RATIO {
                    new_cr = (new_cr - CR_ADJUST_STEP).max(BASE_COLLATERAL_RATIO);
                }
                Action::Expand(expansion_amount)
            }
        } else if effective_nusd_price < data.target_price - 0.01 {
            let rebalance_bal = self.nusd_balance(REBALANCE_ACCOUNT).await;
            // Only contract what the rebalance reserve holds; never touch user balances.
            let contract_amount = std::cmp::min(step, rebalance_bal);
            new_cr = (new_cr + CR_ADJUST_STEP).min(MAX_COLLATERAL_RATIO);
            Action::Contract(contract_amount)
        } else {
            Action::None
        };

        // Pre-validate exact ledger math before moving any tokens, so
        // a tampered ledger cannot strand a completed transfer leg.
        match &action {
            Action::Expand(amount) => {
                data.nusd_supply
                    .checked_add(*amount)
                    .ok_or("ZRAXD supply overflow on expansion")?;
                data.total_supply
                    .checked_add(*amount)
                    .ok_or("ZRAXD total supply overflow on expansion")?;
            }
            Action::Contract(amount) => {
                data.nusd_supply
                    .checked_sub(*amount)
                    .ok_or("ZRAXD supply underflow on contraction")?;
                data.total_supply
                    .checked_sub(*amount)
                    .ok_or("ZRAXD total supply underflow on contraction")?;
            }
            _ => {}
        }

        // Real ZRAXD leg before ledger mutation (phase 6). The token
        // was ensured above for the accounting invariant.
        match &action {
            Action::Expand(amount) if *amount > 0 => {
                self.tokens
                    .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, REBALANCE_ACCOUNT, *amount)
                    .await
                    .map_err(|e| format!("Rebalance expansion transfer failed: {}", e))?;
            }
            Action::Contract(amount) if *amount > 0 => {
                self.tokens
                    .transfer_asset(NUSD_SYMBOL, REBALANCE_ACCOUNT, NUSD_RESERVE, *amount)
                    .await
                    .map_err(|e| format!("Rebalance contraction transfer failed: {}", e))?;
            }
            _ => {}
        }

        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let previous_price = data.current_price;
        data.current_price = effective_nusd_price;
        data.last_rebalance = now;
        data.collateral_ratio = new_cr;

        let (action_taken, supply_change) = match action {
            Action::Expand(amount) => {
                // Amount was bounded by cap room + reserve invariant,
                // so checked math cannot overflow; keep it exact.
                data.nusd_supply = data
                    .nusd_supply
                    .checked_add(amount)
                    .ok_or("ZRAXD supply overflow on expansion")?;
                data.total_supply = data
                    .total_supply
                    .checked_add(amount)
                    .ok_or("ZRAXD total supply overflow on expansion")?;
                ("Supply expansion", format!("+{} ZRAXD", amount))
            }
            Action::Contract(amount) => {
                data.nusd_supply = data
                    .nusd_supply
                    .checked_sub(amount)
                    .ok_or("ZRAXD supply underflow on contraction")?;
                data.total_supply = data
                    .total_supply
                    .checked_sub(amount)
                    .ok_or("ZRAXD total supply underflow on contraction")?;
                if amount > 0 {
                    ("Supply contraction", format!("-{} ZRAXD", amount))
                } else {
                    ("Collateral ratio tightened", "0 ZRAXD".to_string())
                }
            }
            Action::ExpandBlocked => (
                "Expansion blocked: no excess collateral",
                "0 ZRAXD".to_string(),
            ),
            Action::None => ("No action needed", "0 ZRAXD".to_string()),
        };

        Ok(RebalanceResponse {
            success: true,
            previous_price,
            current_price: effective_nusd_price,
            action_taken: action_taken.to_string(),
            supply_change,
            collateral_ratio: new_cr,
            price_used: nusa_price,
            price_source: price_source.to_string(),
        })
    }

    // ===== Get Stats =====

    pub async fn get_stats(&self) -> StablecoinStats {
        let data = self.data.read().await;

        let deviation =
            ((data.current_price - data.target_price) / data.target_price * 100.0).abs();
        let collateral_value = if data.nusd_supply == 0 {
            0.0
        } else {
            (data.nusa_reserves as f64 / data.nusd_supply as f64) * 100.0
        };

        StablecoinStats {
            total_supply: data.total_supply.to_string(),
            target_price: data.target_price,
            current_price: data.current_price,
            collateral_ratio: data.collateral_ratio,
            nusa_reserves: data.nusa_reserves.to_string(),
            nusd_supply: data.nusd_supply.to_string(),
            collateral_ratio_percent: format!("{:.2}%", collateral_value),
            peg_deviation: format!("{:.2}%", deviation),
            nusd_token_address: NUSD_TOKEN_ADDRESS.to_string(),
            bad_debt: data.bad_debt.to_string(),
            paused: data.paused,
        }
    }

    // ===== Get User Position =====

    pub async fn get_position(
        &self,
        user: &str,
        _caller_price: f64,
    ) -> Result<UserPosition, String> {
        // Oracle median for the position's collateral asset only; the
        // caller price argument is ignored.
        let positions = self.positions.read().await;
        let position = positions
            .get(user)
            .ok_or_else(|| "User has no position".to_string())?
            .clone();
        drop(positions);
        let (price, _price_source) = self.asset_price(&position.collateral_asset).await?;
        let coll_dec = self
            .tokens
            .asset_decimals_or_default(&position.collateral_asset)
            .await;
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;

        let health_bps = Self::checked_health_bps_for(
            position.collateral_amount,
            position.nusd_minted,
            price,
            coll_dec,
            nusd_dec,
        )?;
        let (safe_at_bps, warn_at_bps): (u128, u128) =
            if is_usdc_collateral(&position.collateral_asset) {
                (11_000, 10_500)
            } else {
                (15_000, 12_000)
            };
        let health_status = if position.nusd_minted == 0 || health_bps >= safe_at_bps {
            "safe"
        } else if health_bps >= warn_at_bps {
            "warning"
        } else {
            "liquidatable"
        };
        let collateral_value =
            (position.collateral_amount as f64 / TokenRegistry::scale_factor(coll_dec)) * price;
        let debt_value = position.nusd_minted as f64 / TokenRegistry::scale_factor(nusd_dec);
        let ratio = if debt_value == 0.0 {
            0.0
        } else {
            (collateral_value / debt_value) * 100.0
        };

        Ok(UserPosition {
            user: user.to_string(),
            nusa_deposited: position.nusa_deposited.to_string(),
            nusd_minted: position.nusd_minted.to_string(),
            collateral_ratio: ratio,
            health_status: health_status.to_string(),
            collateral_asset: position.collateral_asset.clone(),
            collateral_amount: position.collateral_amount.to_string(),
            nusd_balance: self.nusd_balance(user).await.to_string(),
            health_bps: health_bps.to_string(),
            bad_debt: position.bad_debt.to_string(),
        })
    }

    // ===== List All Positions =====

    pub async fn list_positions(&self) -> Result<serde_json::Value, String> {
        let positions = self.positions.read().await;

        let position_list: Vec<serde_json::Value> = positions
            .values()
            .map(|p| {
                serde_json::json!({
                    "user": p.user,
                    "nusa_deposited": p.nusa_deposited.to_string(),
                    "nusd_minted": p.nusd_minted.to_string(),
                    "collateral_asset": p.collateral_asset,
                    "collateral_amount": p.collateral_amount.to_string()
                })
            })
            .collect();

        Ok(serde_json::json!({
            "count": position_list.len(),
            "positions": position_list
        }))
    }

    // ===== Liquidate Position =====

    /// Liquidate an unhealthy position (batch 25 partial):
    /// close factor 50% of debt (full when underwater), seize
    /// proportional collateral worth repaid + 5% bonus into
    /// `system:stablecoin:liquidated`. ZRAXD is recovered user ->
    /// reserve up to the repay target; if recovery falls short and
    /// collateral is fully seized, the shortfall plus any uncovered
    /// remainder is recorded as bad debt (supply only falls by the
    /// recovered amount). If recovery is zero and the position is
    /// not underwater, nothing is seized — use the liquidator path.
    /// Allowed while paused (risk-reducing exit). Price is the
    /// oracle median (quorum-gated) for the collateral asset.
    pub async fn liquidate(
        &self,
        user: &str,
        _caller_price: f64,
    ) -> Result<serde_json::Value, String> {
        let liquidation_threshold = *self.liquidation_threshold.read().await;
        let mut data = self.data.write().await;
        let mut positions = self.positions.write().await;
        let (asset, debt, collateral) = {
            let position = positions
                .get(user)
                .ok_or_else(|| "User has no position".to_string())?;
            (
                position.collateral_asset.clone(),
                position.nusd_minted,
                position.collateral_amount,
            )
        };
        if debt == 0 {
            return Err("Position has no debt to liquidate".to_string());
        }
        let (price, price_source) = self.asset_price(&asset).await?;
        let coll_dec = self.tokens.asset_decimals_or_default(&asset).await;
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;
        let health_bps = Self::checked_health_bps_for(collateral, debt, price, coll_dec, nusd_dec)?;
        let threshold_bps =
            (liquidation_threshold_for(&asset, liquidation_threshold) * 10_000.0).round() as u128;
        if health_bps >= threshold_bps {
            return Err(format!(
                "Position is healthy (health {} bps, threshold {} bps)",
                health_bps, threshold_bps
            ));
        }
        let (repay_target, seize, plan_bad_debt) =
            Self::liquidation_plan(debt, collateral, health_bps);

        self.ensure_nusd_token(&positions).await?;
        let recovered = std::cmp::min(repay_target, self.nusd_balance(user).await);
        // Seize only against actual recovery, unless the plan fully
        // seizes an underwater/exhausted position (bad-debt close).
        let fully_seized = seize >= collateral;
        if recovered == 0 && !fully_seized {
            return Err(
                "No ZRAXD recoverable from user for partial liquidation; use liquidate_with_liquidator"
                    .to_string(),
            );
        }
        let (seize_actual, bad_debt_new, debt_remaining) = if fully_seized {
            // Position closes: uncovered debt (incl. recovery
            // shortfall) is bad debt, recorded below.
            (collateral, debt - recovered, 0)
        } else if recovered < repay_target {
            // Partial recovery: seize proportionally to what was
            // actually recovered, remaining debt stays on position.
            let (_, seize_prop, _) = Self::liquidation_plan(debt, collateral, health_bps);
            let seize_prop = Self::mul_div_u128(seize_prop, recovered, repay_target.max(1))
                .unwrap_or(0)
                .min(collateral);
            (seize_prop, 0, debt - recovered)
        } else {
            (seize, plan_bad_debt, debt - recovered - plan_bad_debt)
        };
        let _ = plan_bad_debt;
        if recovered > 0 {
            self.tokens
                .transfer_asset(NUSD_SYMBOL, user, NUSD_RESERVE, recovered)
                .await
                .map_err(|e| format!("Liquidation ZRAXD recovery failed: {}", e))?;
        }
        let escrow = collateral_escrow(&asset);
        if let Err(e) = self
            .move_collateral(&asset, &escrow, LIQUIDATED_ACCOUNT, seize_actual)
            .await
        {
            if recovered > 0 {
                let _ = self
                    .tokens
                    .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, user, recovered)
                    .await;
            }
            return Err(format!(
                "Liquidation collateral transfer failed (escrow insufficient?): {}",
                e
            ));
        }

        data.nusd_supply = data.nusd_supply.saturating_sub(recovered);
        data.total_supply = data.total_supply.saturating_sub(recovered);
        data.bad_debt = data.bad_debt.saturating_add(bad_debt_new);
        if is_native(&asset) {
            data.nusa_reserves = data.nusa_reserves.saturating_sub(seize_actual);
        }
        let position = positions.get_mut(user).unwrap();
        position.nusd_minted = debt_remaining;
        position.collateral_amount = collateral - seize_actual;
        position.nusa_deposited = if is_native(&asset) {
            position.collateral_amount
        } else {
            0
        };
        position.bad_debt = position.bad_debt.saturating_add(bad_debt_new);
        position.last_action = crate::core::module_log::deterministic_now_secs() as u64;
        let total_bad_debt = data.bad_debt;

        Ok(serde_json::json!({
            "success": true,
            "user": user,
            "debt_cleared": (debt - debt_remaining).to_string(),
            "debt_repaid": recovered.to_string(),
            "debt_remaining": debt_remaining.to_string(),
            "nusd_recovered": recovered.to_string(),
            "nusd_shortfall": (repay_target - recovered).to_string(),
            "bad_debt_recorded": bad_debt_new.to_string(),
            "total_bad_debt": total_bad_debt.to_string(),
            "partial": debt_remaining > 0,
            "close_factor_bps": CLOSE_FACTOR_BPS.to_string(),
            "collateral_asset": asset,
            "collateral_seized": seize_actual.to_string(),
            "collateral_remaining": (collateral - seize_actual).to_string(),
            "collateral_moved_to": LIQUIDATED_ACCOUNT,
            "health_bps_before": health_bps.to_string(),
            "health_before": format!("{:.2}%", health_bps as f64 / 100.0),
            "price_used": price,
            "price_source": price_source
        }))
    }

    /// Liquidate where an external `liquidator` repays ZRAXD to
    /// `NUSD_RESERVE` and receives seized collateral (batch 25
    /// partial: close factor 50%, full when underwater; repay capped
    /// so seize value = repaid + 5% fits collateral, uncovered
    /// remainder recorded as bad debt). Allowed while paused.
    pub async fn liquidate_with_liquidator(
        &self,
        liquidator: &str,
        user: &str,
        _caller_price: f64,
    ) -> Result<serde_json::Value, String> {
        let liq = liquidator.trim();
        if liq.is_empty() {
            return Err("liquidator address is required".to_string());
        }
        if liq == user {
            return Err("liquidator cannot liquidate own vault (use burn)".to_string());
        }
        let liquidation_threshold = *self.liquidation_threshold.read().await;
        let mut data = self.data.write().await;
        let mut positions = self.positions.write().await;
        let (asset, debt, collateral) = {
            let position = positions
                .get(user)
                .ok_or_else(|| "User has no position".to_string())?;
            (
                position.collateral_asset.clone(),
                position.nusd_minted,
                position.collateral_amount,
            )
        };
        if debt == 0 {
            return Err("Position has no debt to liquidate".to_string());
        }
        let (price, price_source) = self.asset_price(&asset).await?;
        let coll_dec = self.tokens.asset_decimals_or_default(&asset).await;
        let nusd_dec = self.tokens.asset_decimals_or_default(NUSD_SYMBOL).await;
        let health_bps = Self::checked_health_bps_for(collateral, debt, price, coll_dec, nusd_dec)?;
        let threshold_bps =
            (liquidation_threshold_for(&asset, liquidation_threshold) * 10_000.0).round() as u128;
        if health_bps >= threshold_bps {
            return Err(format!(
                "Position is healthy (health {} bps, threshold {} bps)",
                health_bps, threshold_bps
            ));
        }
        let (repay, seize, bad_debt_new) = Self::liquidation_plan(debt, collateral, health_bps);
        let debt_remaining = debt - repay - bad_debt_new;
        let bonus_value = Self::mul_div_u128(repay, LIQUIDATION_BONUS_BPS, 10_000).unwrap_or(0);

        self.ensure_nusd_token(&positions).await?;
        if repay > 0 {
            self.tokens
                .transfer_asset(NUSD_SYMBOL, liq, NUSD_RESERVE, repay)
                .await
                .map_err(|e| format!("Liquidator ZRAXD repayment failed: {}", e))?;
        }
        let escrow = collateral_escrow(&asset);
        if let Err(e) = self.move_collateral(&asset, &escrow, liq, seize).await {
            if repay > 0 {
                let _ = self
                    .tokens
                    .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, liq, repay)
                    .await;
            }
            return Err(format!(
                "Liquidation collateral payout failed (escrow insufficient?): {}",
                e
            ));
        }

        data.nusd_supply = data.nusd_supply.saturating_sub(repay);
        data.total_supply = data.total_supply.saturating_sub(repay);
        data.bad_debt = data.bad_debt.saturating_add(bad_debt_new);
        if is_native(&asset) {
            data.nusa_reserves = data.nusa_reserves.saturating_sub(seize);
        }
        let position = positions.get_mut(user).unwrap();
        position.nusd_minted = debt_remaining;
        position.collateral_amount = collateral - seize;
        position.nusa_deposited = if is_native(&asset) {
            position.collateral_amount
        } else {
            0
        };
        position.bad_debt = position.bad_debt.saturating_add(bad_debt_new);
        position.last_action = crate::core::module_log::deterministic_now_secs() as u64;
        let total_bad_debt = data.bad_debt;

        Ok(serde_json::json!({
            "success": true,
            "liquidator": liq,
            "user": user,
            "debt_cleared": (repay + bad_debt_new).to_string(),
            "debt_repaid": repay.to_string(),
            "debt_remaining": debt_remaining.to_string(),
            "bad_debt_recorded": bad_debt_new.to_string(),
            "total_bad_debt": total_bad_debt.to_string(),
            "partial": debt_remaining > 0,
            "close_factor_bps": CLOSE_FACTOR_BPS.to_string(),
            "collateral_asset": asset,
            "collateral_seized": seize.to_string(),
            "collateral_remaining": (collateral - seize).to_string(),
            "collateral_moved_to": liq,
            "liquidator_bonus_value_nusd": bonus_value.to_string(),
            "health_bps_before": health_bps.to_string(),
            "health_before": format!("{:.2}%", health_bps as f64 / 100.0),
            "price_used": price,
            "price_source": price_source
        }))
    }

    // ===== Helper Functions =====

    #[allow(dead_code)]
    fn scale_between(from_dec: u8, to_dec: u8) -> f64 {
        10f64.powi(to_dec as i32 - from_dec as i32)
    }

    fn rebalance_collateral_value_e9(
        amount: u128,
        price: f64,
        decimals: u8,
    ) -> Result<u128, String> {
        Self::validate_price(price)?;
        let scaled = (price * 1_000_000_000.0).floor();
        if !scaled.is_finite() || scaled <= 0.0 || scaled >= u128::MAX as f64 {
            return Err("invalid rebalance oracle price conversion".to_string());
        }
        let scale = 10u128
            .checked_pow(decimals as u32)
            .ok_or("rebalance collateral decimals overflow")?;
        Self::mul_div_u128(amount, scaled as u128, scale)
    }

    fn rebalance_backing_cap(collateral_usd_e9: u128, decimals: u8) -> Result<u128, String> {
        let scale = 10u128
            .checked_pow(decimals as u32)
            .ok_or("rebalance stablecoin decimals overflow")?;
        Self::mul_div_u128(collateral_usd_e9, scale, 1_500_000_000)
    }

    fn collateral_to_nusd(amount: u128, price: f64, cr: f64, coll_dec: u8, nusd_dec: u8) -> u128 {
        if amount == 0 || !price.is_finite() || price <= 0.0 || !cr.is_finite() || cr <= 0.0 {
            return 0;
        }
        // Integer bps/fixed-point 256-bit arithmetic avoids IEEE-754 truncation
        // (e.g. 110 / 1.1 == 99.99999999999998 instead of exact 100).
        let price_e9 = (price * 1_000_000_000.0).round() as u128;
        let cr_bps = (cr * 10_000.0).round() as u128;
        if price_e9 == 0 || cr_bps == 0 {
            return 0;
        }
        // value_nusd = amount * price_e9 * 10^nusd_dec / (cr_bps * 10^(coll_dec + 5))
        let denom_base = match cr_bps.checked_mul(100_000) {
            Some(v) => v,
            None => return 0,
        };
        if nusd_dec >= coll_dec {
            let scale = 10u128.pow((nusd_dec - coll_dec) as u32);
            let num_factor = match price_e9.checked_mul(scale) {
                Some(v) => v,
                None => return 0,
            };
            Self::mul_div_u128(amount, num_factor, denom_base).unwrap_or(0)
        } else {
            let scale = 10u128.pow((coll_dec - nusd_dec) as u32);
            let denom = match denom_base.checked_mul(scale) {
                Some(v) => v,
                None => return 0,
            };
            Self::mul_div_u128(amount, price_e9, denom).unwrap_or(0)
        }
    }

    /// Exact ratio in basis points after the existing oracle conversion
    /// to price_e9. Keep the decimal denominators until the final division:
    /// separately flooring USD-e9 values can turn a nonzero debt into zero.
    /// Mutating risk decisions reject missing or out-of-range inputs.
    fn checked_health_bps_for(
        collateral_amount: u128,
        debt: u128,
        asset_price: f64,
        coll_dec: u8,
        nusd_dec: u8,
    ) -> Result<u128, String> {
        use num_bigint::BigUint;
        use num_traits::ToPrimitive;
        if debt == 0 {
            return Ok(HEALTH_BPS_NO_DEBT);
        }
        if coll_dec > crate::rpc::token::MAX_DECIMALS || nusd_dec > crate::rpc::token::MAX_DECIMALS
        {
            return Err("Invalid collateral or debt decimal scale".to_string());
        }
        let scaled_price = (asset_price * 1_000_000_000.0).round();
        if !scaled_price.is_finite() || scaled_price < 1.0 || scaled_price >= u128::MAX as f64 {
            return Err("Invalid oracle price for collateral health".to_string());
        }
        let numerator = BigUint::from(collateral_amount)
            * BigUint::from(scaled_price as u128)
            * BigUint::from(10u128.pow(nusd_dec as u32))
            * BigUint::from(10_000u32);
        let denominator = BigUint::from(debt)
            * BigUint::from(1_000_000_000u32)
            * BigUint::from(10u128.pow(coll_dec as u32));
        // Saturation is safe for display of ratios greater than u128::MAX;
        // the mathematical ratio is already larger than all risk thresholds.
        Ok((numerator / denominator).to_u128().unwrap_or(u128::MAX))
    }

    // Display/test compatibility; mutation paths use the checked result.
    fn health_bps_for(
        collateral_amount: u128,
        debt: u128,
        asset_price: f64,
        coll_dec: u8,
        nusd_dec: u8,
    ) -> u128 {
        Self::checked_health_bps_for(collateral_amount, debt, asset_price, coll_dec, nusd_dec)
            .unwrap_or(0)
    }

    fn health_bps(position: &Position, asset_price: f64, coll_dec: u8, nusd_dec: u8) -> u128 {
        Self::health_bps_for(
            position.collateral_amount,
            position.nusd_minted,
            asset_price,
            coll_dec,
            nusd_dec,
        )
    }

    /// Display-only percent health derived from fixed-point bps.
    fn calculate_health_with_decimals(
        position: &Position,
        asset_price: f64,
        coll_dec: u8,
        nusd_dec: u8,
    ) -> f64 {
        if position.nusd_minted == 0 {
            return 100.0;
        }
        Self::health_bps(position, asset_price, coll_dec, nusd_dec) as f64 / 100.0
    }

    /// Batch 25 partial-liquidation plan (pure, unit-tested):
    /// returns (repay_target, seize_collateral, bad_debt_if_fully_seized).
    /// Close factor 50% unless underwater (health < 100%), where the
    /// full debt is targeted; repay is capped so seized value
    /// (repay + 5% bonus) never exceeds collateral value — the
    /// uncovered remainder becomes recorded bad debt and the
    /// position closes instead of lingering with debt and no
    /// collateral.
    fn liquidation_plan(debt: u128, collateral: u128, health_bps: u128) -> (u128, u128, u128) {
        if debt == 0 {
            return (0, 0, 0);
        }
        let underwater = health_bps < 10_000;
        let close_target = if underwater {
            debt
        } else {
            // ceil(debt * CLOSE_FACTOR_BPS / 10_000), at least 1.
            Self::mul_div_u128(debt, CLOSE_FACTOR_BPS, 10_000)
                .unwrap_or(debt)
                .max(1)
                .min(debt)
        };
        // Max repay whose +bonus seize value fits the collateral:
        // 1.05 * repay <= health * debt  =>  repay <= debt*health_bps/10_500.
        let max_repay_for_collateral =
            Self::mul_div_u128(debt, health_bps, 10_000 + LIQUIDATION_BONUS_BPS)
                .unwrap_or(0)
                .min(debt);
        let repay = close_target.min(max_repay_for_collateral);
        if repay < close_target || collateral == 0 {
            // Collateral exhausted by this liquidation: seize all,
            // write off the remaining debt as bad debt.
            return (repay, collateral, debt - repay);
        }
        // Proportional seize: collateral * (1.05*repay) / (health*debt).
        let seize = Self::mul_div_u128(
            collateral,
            repay.saturating_mul(10_000 + LIQUIDATION_BONUS_BPS),
            debt.saturating_mul(health_bps.max(1)),
        )
        .unwrap_or(collateral)
        .min(collateral);
        if seize >= collateral && repay < debt {
            (repay, collateral, debt - repay)
        } else {
            (repay, seize, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rebalance_backing_cap_floors_and_rejects_overflow() {
        assert_eq!(
            super::Stablecoin::rebalance_collateral_value_e9(151, 1.0, 2).unwrap(),
            1_510_000_000
        );
        assert_eq!(
            super::Stablecoin::rebalance_backing_cap(1_510_000_000, 2).unwrap(),
            100
        );
        assert!(super::Stablecoin::rebalance_backing_cap(u128::MAX, 38).is_err());
        assert!(super::Stablecoin::rebalance_collateral_value_e9(1, 1.0, 255).is_err());
    }

    use super::*;

    async fn seed_oracle(coin: &Stablecoin, price: f64) {
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{"ZRAX":{"nusa1oracle":{"price_usd":price,"timestamp":now},"nusa1oracle2":{"price_usd":price,"timestamp":now},"nusa1oracle3":{"price_usd":price,"timestamp":now}}}}))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn mint_fails_without_oracle_and_ignores_caller_price() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        state.set_balance("alice", 10_000).await;
        // No oracle price: caller price must NOT be used as fallback.
        let err = coin
            .mint(MintRequest {
                user: "alice".to_string(),
                nusa_amount: "1500".to_string(),
                collateral_asset: None,
                collateral_amount: None,
                nusa_price: 1.0,
            })
            .await
            .unwrap_err();
        assert!(err.contains("oracle"), "unexpected: {}", err);
        assert_eq!(state.get_balance("alice").await, Some(10_000));

        // Oracle says $2; caller claims $100 — oracle wins.
        seed_oracle(&coin, 2.0).await;
        let minted = coin
            .mint(MintRequest {
                user: "alice".to_string(),
                nusa_amount: "1500".to_string(),
                collateral_asset: None,
                collateral_amount: None,
                nusa_price: 100.0,
            })
            .await
            .unwrap();
        assert_eq!(minted.price_used, 2.0);
        assert_eq!(minted.price_source, "oracle:median");
        // 1500 * 2 / 1.5 = 2000 ZRAXD units.
        assert_eq!(minted.nusd_minted, "2000");
    }

    #[tokio::test]
    async fn existing_self_collateral_guard_refuses_aliases_without_state_changes() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;
        coin.mint(mint_req("alice", "1500")).await.unwrap();
        assert_eq!(coin.nusd_balance("alice").await, 1000);
        // The test borrower actually holds the registered protocol token,
        // and has no position that could otherwise reject the new asset.
        coin.tokens
            .transfer_asset(NUSD_SYMBOL, "alice", "bob", 1000)
            .await
            .unwrap();
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle.restore(json!({"v":1,"submissions":{
            "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
            "ZRAXD":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}}
        }})).await.unwrap();
        let before = coin.snapshot().await;
        let token_before = coin.tokens.snapshot().await;
        let balance_before = coin.nusd_balance("bob").await;
        assert_eq!(balance_before, 1000);
        for alias in ["ZRAXD", "zraxd", "0xTOKEN_ZRAXD", "  zraxd  "] {
            let error = coin
                .mint(MintRequest {
                    user: "bob".into(),
                    nusa_amount: "0".into(),
                    collateral_asset: Some(alias.into()),
                    collateral_amount: Some("1000".into()),
                    nusa_price: 0.0,
                })
                .await
                .unwrap_err();
            assert!(
                error.contains("cannot be used as its own collateral"),
                "{error}"
            );
            assert_eq!(coin.snapshot().await, before);
            assert_eq!(coin.tokens.snapshot().await, token_before);
            assert_eq!(coin.nusd_balance("bob").await, balance_before);
        }
    }

    #[tokio::test]
    async fn existing_projected_ratio_guard_refuses_mint_after_price_decline() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;
        coin.mint(mint_req("alice", "1500")).await.unwrap();
        assert_eq!(coin.nusd_balance("alice").await, 1000);
        // Disable only the synthetic fixture cooldown, without changing
        // collateral or debt. At $0.75 the additional 1,500 units could
        // mint 750 at 150% on their own, but the combined position is
        // 2,250 / 1,750 < 150% and must be refused before moving funds.
        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        seed_oracle(&coin, 0.75).await;
        let before = coin.snapshot().await;
        let token_before = coin.tokens.snapshot().await;
        let balance_before = state.get_balance("alice").await;
        let escrow_before = state.get_balance(ESCROW_ACCOUNT).await;
        let error = coin.mint(mint_req("alice", "1500")).await.unwrap_err();
        assert!(error.contains("Projected collateral ratio"), "{error}");
        assert_eq!(coin.snapshot().await, before);
        assert_eq!(coin.tokens.snapshot().await, token_before);
        assert_eq!(state.get_balance("alice").await, balance_before);
        assert_eq!(state.get_balance(ESCROW_ACCOUNT).await, escrow_before);
    }

    #[tokio::test]
    async fn mint_burn_move_real_balances() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;

        // Mint against 1_500 ZRAX collateral: alice -> escrow.
        let minted = coin
            .mint(MintRequest {
                user: "alice".to_string(),
                nusa_amount: "1500".to_string(),
                collateral_asset: None,
                collateral_amount: None,
                nusa_price: 1.0,
            })
            .await
            .unwrap();
        let nusd_minted: u128 = minted.nusd_minted.parse().unwrap();
        assert!(nusd_minted > 0);
        assert_eq!(state.get_balance("alice").await, Some(8_500));
        assert_eq!(
            state.get_balance("system:stablecoin:collateral").await,
            Some(1_500)
        );
        assert_eq!(coin.get_stats().await.nusa_reserves, "1500");

        // Clear the 1s action cooldown via snapshot/restore, then burn all.
        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();

        let burned = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: nusd_minted.to_string(),
                nusa_price: 1.0,
            })
            .await
            .unwrap();
        let returned: u128 = burned.nusa_returned.parse().unwrap();
        assert!(returned > 0 && returned <= 1_500);
        assert_eq!(state.get_balance("alice").await, Some(8_500 + returned));
        assert_eq!(
            state.get_balance("system:stablecoin:collateral").await,
            Some(1_500 - returned)
        );
        // Ledger reserves track the escrow account.
        assert_eq!(
            coin.get_stats().await.nusa_reserves,
            (1_500 - returned).to_string()
        );
    }

    #[tokio::test]
    async fn insufficient_balance_mint_leaves_state_unchanged() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("poor", 100).await;
        let before = coin.snapshot().await;

        let err = coin
            .mint(MintRequest {
                user: "poor".to_string(),
                nusa_amount: "1500".to_string(),
                collateral_asset: None,
                collateral_amount: None,
                nusa_price: 1.0,
            })
            .await
            .unwrap_err();
        assert!(err.contains("Insufficient"), "unexpected error: {}", err);
        assert_eq!(coin.snapshot().await, before);
        assert_eq!(state.get_balance("poor").await, Some(100));
        assert_eq!(
            state.get_balance("system:stablecoin:collateral").await,
            None
        );
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;
        coin.mint(MintRequest {
            user: "alice".to_string(),
            nusa_amount: "1500".to_string(),
            collateral_asset: None,
            collateral_amount: None,
            nusa_price: 1.0,
        })
        .await
        .unwrap();

        let snap = coin.snapshot().await;
        assert_eq!(snap["v"], 1);

        let coin2 = Stablecoin::new(state.clone());
        seed_oracle(&coin2, 1.0).await;
        coin2.restore(snap.clone()).await.unwrap();
        assert_eq!(coin2.snapshot().await, snap);
        assert_eq!(coin2.get_stats().await.nusa_reserves, "1500");
        let pos = coin2.get_position("alice", 1.0).await.unwrap();
        assert_eq!(pos.nusa_deposited, "1500");

        // Restore fully replaces; bad snapshot rejected, state unchanged.
        let empty = Stablecoin::new(state.clone()).snapshot().await;
        coin2.restore(empty).await.unwrap();
        assert_eq!(coin2.get_stats().await.nusa_reserves, "0");
        let before = coin.snapshot().await;
        assert!(coin.restore(json!({"v": 99})).await.is_err());
        assert_eq!(coin.snapshot().await, before);
    }

    /// Batch 64: phantom stablecoin snapshots rejected with live
    /// state untouched — collateral above escrow, supply ledger
    /// above ZRAXD circulating, debt without collateral, lowered
    /// collateral ratio / raised cap, reserves incoherent with
    /// positions. Valid snapshot restores (incl. bad_debt field).
    #[tokio::test]
    async fn batch64_restore_rejects_phantom_stablecoin_state() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;
        coin.mint(MintRequest {
            user: "alice".to_string(),
            nusa_amount: "1500".to_string(),
            collateral_asset: None,
            collateral_amount: None,
            nusa_price: 1.0,
        })
        .await
        .unwrap();
        let snap = coin.snapshot().await;
        assert_eq!(snap["positions"]["alice"]["bad_debt"], "0");
        let before = snap.clone();

        // Phantom collateral: position + reserves inflated past
        // the real escrow balance (1500).
        let mut bad = snap.clone();
        bad["positions"]["alice"]["collateral_amount"] = json!("999999");
        bad["positions"]["alice"]["nusa_deposited"] = json!("999999");
        bad["data"]["nusa_reserves"] = json!("999999");
        assert!(coin.restore(bad).await.is_err());
        // Phantom supply: ledger above circulating (1000).
        let mut bad = snap.clone();
        bad["data"]["nusd_supply"] = json!("5000");
        bad["data"]["total_supply"] = json!("5000");
        assert!(coin.restore(bad).await.is_err());
        // Debt without collateral.
        let mut bad = snap.clone();
        bad["positions"]["alice"]["collateral_amount"] = json!("0");
        bad["positions"]["alice"]["nusa_deposited"] = json!("0");
        bad["data"]["nusa_reserves"] = json!("0");
        assert!(coin.restore(bad).await.is_err());
        // Lowered collateral ratio would mint unbacked ZRAXD.
        let mut bad = snap.clone();
        bad["data"]["collateral_ratio"] = json!(0.1);
        assert!(coin.restore(bad).await.is_err());
        // Raised supply cap past the token reserve.
        let mut bad = snap.clone();
        bad["data"]["max_supply_cap"] = json!("999999999999999999999999");
        assert!(coin.restore(bad).await.is_err());
        // Reserves incoherent with position collateral sum.
        let mut bad = snap.clone();
        bad["data"]["nusa_reserves"] = json!("1");
        assert!(coin.restore(bad).await.is_err());
        // Non-normalized collateral asset (escrow holder mismatch).
        let mut bad = snap.clone();
        bad["positions"]["alice"]["collateral_asset"] = json!("zrax");
        assert!(coin.restore(bad).await.is_err());

        assert_eq!(coin.snapshot().await, before, "live state untouched");
        coin.restore(snap).await.unwrap();
        assert_eq!(coin.get_stats().await.nusd_supply, "1000");
    }

    fn mint_req(user: &str, amount: &str) -> MintRequest {
        MintRequest {
            user: user.to_string(),
            nusa_amount: amount.to_string(),
            collateral_asset: None,
            collateral_amount: None,
            nusa_price: 0.0,
        }
    }

    /// Phase 6: mint/burn move real ZRAXD TokenRegistry balances;
    /// ZRAXD transferred away cannot be burned until held again.
    #[tokio::test]
    async fn nusd_is_real_token_balance() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;

        let minted = coin.mint(mint_req("alice", "1500")).await.unwrap();
        assert_eq!(minted.nusd_minted, "1000");
        assert_eq!(minted.nusd_token_address, "0xTOKEN_ZRAXD");
        assert_eq!(minted.nusd_balance, "1000");
        assert_eq!(coin.nusd_balance("alice").await, 1000);
        assert_eq!(
            coin.nusd_balance(NUSD_RESERVE).await,
            MAX_TOTAL_SUPPLY - 1000
        );

        // Transfer ZRAXD away: burn now fails, debt/collateral intact.
        coin.tokens
            .transfer_asset("ZRAXD", "alice", "bob", 1000)
            .await
            .unwrap();
        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let err = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: "1000".to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap_err();
        assert!(err.contains("ZRAXD"), "unexpected: {}", err);
        assert_eq!(state.get_balance("alice").await, Some(8_500));

        // Bob returns it: burn succeeds, reserve is made whole.
        coin.tokens
            .transfer_asset("ZRAXD", "bob", "alice", 1000)
            .await
            .unwrap();
        let burned = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: "1000".to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(burned.nusd_balance, "0");
        assert_eq!(coin.nusd_balance(NUSD_RESERVE).await, MAX_TOTAL_SUPPLY);
        assert_eq!(coin.get_stats().await.nusd_supply, "0");
    }

    /// Phase 6: token collateral valued via oracle; missing token
    /// price fails safely; burn returns the token.
    #[tokio::test]
    async fn token_collateral_mint_and_burn() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await; // ZRAX only
        coin.tokens
            .create_token(CreateTokenRequest {
                creator: Some("alice".to_string()),
                name: "Demo".to_string(),
                symbol: "DEMO".to_string(),
                total_supply: 100_000,
                token_type: "ERC20".to_string(),
                decimals: None,
            })
            .await
            .unwrap();
        let req = |amount: &str| MintRequest {
            user: "alice".to_string(),
            nusa_amount: "0".to_string(),
            collateral_asset: Some("DEMO".to_string()),
            collateral_amount: Some(amount.to_string()),
            nusa_price: 0.0,
        };
        // No DEMO oracle price: fail safely, DEMO untouched.
        let err = coin.mint(req("3000")).await.unwrap_err();
        assert!(err.contains("DEMO"), "unexpected: {}", err);

        // DEMO $2: 3000 DEMO -> 3000*2/1.5 = 4000 ZRAXD.
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{"nusa1oracle":{"price_usd":2.0,"timestamp":now},"nusa1oracle2":{"price_usd":2.0,"timestamp":now},"nusa1oracle3":{"price_usd":2.0,"timestamp":now}}
            }}))
            .await
            .unwrap();
        let minted = coin.mint(req("3000")).await.unwrap();
        assert_eq!(minted.nusd_minted, "4000");
        assert_eq!(minted.collateral_asset, "DEMO");
        assert_eq!(coin.nusd_balance("alice").await, 4000);
        assert_eq!(
            coin.tokens
                .erc20_balance_amount("0xTOKEN_DEMO", "alice")
                .await
                .unwrap(),
            97_000
        );
        assert_eq!(
            coin.tokens
                .erc20_balance_amount("0xTOKEN_DEMO", "system:stablecoin:collateral:DEMO")
                .await
                .unwrap(),
            3_000
        );

        // Burn all: DEMO returned, ZRAXD back to reserve.
        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let burned = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: "4000".to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(burned.collateral_asset, "DEMO");
        assert_eq!(burned.collateral_returned, "3000");
        assert_eq!(burned.nusa_returned, "0");
        assert_eq!(
            coin.tokens
                .erc20_balance_amount("0xTOKEN_DEMO", "alice")
                .await
                .unwrap(),
            100_000
        );
    }

    fn test_operator_address() -> String {
        let key11 = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let addr11 = crate::core::NusaTxV1::address_from_pubkey(&key11.verifying_key().to_bytes());
        let key12 = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
        let addr12 = crate::core::NusaTxV1::address_from_pubkey(&key12.verifying_key().to_bytes());
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", addr11, addr12));
        addr11
    }

    #[tokio::test]
    async fn rebalance_fails_when_oracle_missing_or_stale() {
        let op = test_operator_address();
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let before = coin.snapshot().await;

        // 1) Empty oracle -> must fail without touching state.
        let err = coin
            .rebalance(RebalanceRequest {
                market_price: None,
                nusa_price: 0.0,
                operator: Some(op.clone()),
            })
            .await
            .unwrap_err();
        assert!(err.contains("oracle"), "unexpected: {}", err);
        assert_eq!(coin.snapshot().await, before);

        // 2) Stale oracle -> must also fail without touching state.
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{"ZRAX":{"nusa1oracle":{"price_usd":1.5,"timestamp":now - 100_000},"nusa1oracle2":{"price_usd":1.5,"timestamp":now - 100_000},"nusa1oracle3":{"price_usd":1.5,"timestamp":now - 100_000}}}}))
            .await
            .unwrap();
        let err = coin
            .rebalance(RebalanceRequest {
                market_price: Some(1.05),
                nusa_price: 1.5,
                operator: Some(op),
            })
            .await
            .unwrap_err();
        assert!(err.contains("oracle"), "unexpected: {}", err);
        assert_eq!(coin.snapshot().await, before);
    }

    #[tokio::test]
    async fn rebalance_uses_oracle_and_adjusts_peg_safely() {
        let op = test_operator_address();
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("alice", 10_000 * whole).await;

        // Seed ZRAX = $1.00 and mint 1000 ZRAXD against 1500 ZRAX collateral.
        seed_oracle(&coin, 1.0).await;
        coin.mint(mint_req("alice", &(1500 * whole).to_string()))
            .await
            .unwrap();
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (1000 * whole).to_string()
        );

        // Within peg ($1.00): caller's bogus market_price=5.0 must be ignored -> No action needed.
        let r0 = coin
            .rebalance(RebalanceRequest {
                market_price: Some(5.0),
                nusa_price: 0.0,
                operator: Some(op.clone()),
            })
            .await
            .unwrap();
        assert_eq!(r0.action_taken, "No action needed");
        assert!((r0.current_price - 1.0).abs() < 1e-6);

        // ZRAX appreciates to $1.50 -> implied peg > $1.01 -> expansion (+1% = 10 ZRAXD to rebalance acct).
        let mut snap = coin.snapshot().await;
        snap["data"]["last_rebalance"] = json!(0);
        coin.restore(snap).await.unwrap();
        seed_oracle(&coin, 1.5).await;

        let r1 = coin
            .rebalance(RebalanceRequest {
                market_price: None,
                nusa_price: 0.0,
                operator: Some(op.clone()),
            })
            .await
            .unwrap();
        assert_eq!(r1.action_taken, "Supply expansion");
        assert_eq!(r1.price_used, 1.5);
        assert_eq!(r1.price_source, "oracle:median");
        assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, 10 * whole);
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (1010 * whole).to_string()
        );

        // Direct ZRAXD oracle feed < $0.99 ($0.95) -> contraction from REBALANCE_ACCOUNT + CR tightened.
        let mut snap = coin.snapshot().await;
        snap["data"]["last_rebalance"] = json!(0);
        coin.restore(snap).await.unwrap();
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "ZRAXD":{"nusa1oracle":{"price_usd":0.95,"timestamp":now},"nusa1oracle2":{"price_usd":0.95,"timestamp":now},"nusa1oracle3":{"price_usd":0.95,"timestamp":now}}
            }}))
            .await
            .unwrap();

        let r2 = coin
            .rebalance(RebalanceRequest {
                market_price: Some(2.0), // ignored
                nusa_price: 0.0,
                operator: Some(op.clone()),
            })
            .await
            .unwrap();
        assert_eq!(r2.action_taken, "Supply contraction");
        assert_eq!(r2.current_price, 0.95);
        assert!(r2.collateral_ratio > 1.5);
        assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, 0);

        // With REBALANCE_ACCOUNT empty and ZRAXD still < $0.99 -> safe CR tightening only (no user burn).
        let mut snap = coin.snapshot().await;
        snap["data"]["last_rebalance"] = json!(0);
        coin.restore(snap).await.unwrap();
        let r3 = coin
            .rebalance(RebalanceRequest {
                market_price: None,
                nusa_price: 0.0,
                operator: Some(op),
            })
            .await
            .unwrap();
        assert_eq!(r3.action_taken, "Collateral ratio tightened");
        assert!(r3.collateral_ratio > r2.collateral_ratio);
    }

    /// Batch 17 adversarial: expansion is real minting out of the
    /// reserve, so it must be backed by excess collateral at the base
    /// 150% ratio. A peg signal alone must never create unbacked ZRAXD.
    #[tokio::test]
    async fn rebalance_expansion_requires_excess_collateral() {
        let op = test_operator_address();
        let whole: u128 = 1_000_000_000_000;
        let req = |operator: Option<String>| RebalanceRequest {
            market_price: None,
            nusa_price: 0.0,
            operator,
        };
        let reset_cooldown = |coin: Stablecoin| async move {
            let mut snap = coin.snapshot().await;
            snap["data"]["last_rebalance"] = json!(0);
            coin.restore(snap).await.unwrap();
        };

        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        state.set_balance("alice", 10_000 * whole).await;
        seed_oracle(&coin, 1.0).await;
        coin.mint(mint_req("alice", &(1500 * whole).to_string()))
            .await
            .unwrap();
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (1000 * whole).to_string()
        );

        // Unauthorized / missing operator: rejected, nothing moves.
        for bad in [None, Some("nusa1mallory".to_string())] {
            let err = coin.rebalance(req(bad)).await.unwrap_err();
            assert!(err.contains("403"), "unexpected: {}", err);
        }
        assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, 0);

        // Direct ZRAXD feed screams expansion ($1.05) but collateral is
        // exactly 150% of supply: zero headroom, expansion blocked —
        // and repeated calls still cannot inflate supply.
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "ZRAXD":{"nusa1oracle":{"price_usd":1.05,"timestamp":now},"nusa1oracle2":{"price_usd":1.05,"timestamp":now},"nusa1oracle3":{"price_usd":1.05,"timestamp":now}}
            }}))
            .await
            .unwrap();
        for _ in 0..3 {
            reset_cooldown(coin.clone()).await;
            let r = coin.rebalance(req(Some(op.clone()))).await.unwrap();
            assert_eq!(r.action_taken, "Expansion blocked: no excess collateral");
            assert_eq!(r.supply_change, "0 ZRAXD");
            assert_eq!(
                coin.get_stats().await.nusd_supply,
                (1000 * whole).to_string()
            );
            assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, 0);
        }

        // Small collateral appreciation: headroom (~5 ZRAXD) is below
        // the 1% step (10 ZRAXD), so expansion is capped at headroom
        // exactly, token balance and ledger move by the same amount,
        // and the next call is blocked again (ratio back at 150%).
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.005,"timestamp":now},"nusa1oracle2":{"price_usd":1.005,"timestamp":now},"nusa1oracle3":{"price_usd":1.005,"timestamp":now}},
                "ZRAXD":{"nusa1oracle":{"price_usd":1.05,"timestamp":now},"nusa1oracle2":{"price_usd":1.05,"timestamp":now},"nusa1oracle3":{"price_usd":1.05,"timestamp":now}}
            }}))
            .await
            .unwrap();
        reset_cooldown(coin.clone()).await;
        let r = coin.rebalance(req(Some(op.clone()))).await.unwrap();
        assert_eq!(r.action_taken, "Supply expansion");
        let expanded = coin.nusd_balance(REBALANCE_ACCOUNT).await;
        assert!(
            expanded > 0 && expanded <= 5 * whole,
            "expanded {}",
            expanded
        );
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (1000 * whole + expanded).to_string()
        );
        // Exact accounting: circulating == ledger after the leg.
        assert_eq!(
            MAX_TOTAL_SUPPLY - coin.nusd_balance(NUSD_RESERVE).await,
            1000 * whole + expanded
        );
        reset_cooldown(coin.clone()).await;
        let r = coin.rebalance(req(Some(op.clone()))).await.unwrap();
        assert_eq!(r.action_taken, "Expansion blocked: no excess collateral");
        assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, expanded);

        // Accounting drift (tampered ledger) fails closed: since
        // batch 64 the tampered snapshot is already rejected at
        // restore (ledger != circulating), live state untouched;
        // rebalance's own accounting check remains defense in
        // depth behind it.
        let mut snap = coin.snapshot().await;
        snap["data"]["last_rebalance"] = json!(0);
        snap["data"]["nusd_supply"] = json!((1000 * whole + expanded + whole).to_string());
        snap["data"]["total_supply"] = json!((1000 * whole + expanded + whole).to_string());
        let err = coin.restore(snap).await.unwrap_err();
        assert!(err.contains("circulating"), "unexpected: {}", err);
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (1000 * whole + expanded).to_string()
        );
        assert_eq!(coin.nusd_balance(REBALANCE_ACCOUNT).await, expanded);
    }

    #[tokio::test]
    async fn dynamic_decimals_collateral_6_and_18() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let nusd_whole: u128 = 1_000_000_000_000; // 12 decimals
        let usdc_whole: u128 = 1_000_000; // 6 decimals
        let weth_whole: u128 = 1_000_000_000_000_000_000; // 18 decimals

        coin.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some("alice".to_string()),
                name: "USD Coin".to_string(),
                symbol: "USDC".to_string(),
                total_supply: 1_000 * usdc_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        coin.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some("bob".to_string()),
                name: "Wrapped Ether".to_string(),
                symbol: "WETH".to_string(),
                total_supply: 10 * weth_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(18),
            })
            .await
            .unwrap();

        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "USDC":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "WETH":{"nusa1oracle":{"price_usd":3000.0,"timestamp":now},"nusa1oracle2":{"price_usd":3000.0,"timestamp":now},"nusa1oracle3":{"price_usd":3000.0,"timestamp":now}}
            }}))
            .await
            .unwrap();

        // Alice deposits 110 USDC ($110) at USDC's 110% secondary CR -> mints 100 ZRAXD (100 * 10^12 base units).
        let mint_a = coin
            .mint(MintRequest {
                user: "alice".to_string(),
                nusa_amount: "0".to_string(),
                collateral_asset: Some("USDC".to_string()),
                collateral_amount: Some((110 * usdc_whole).to_string()),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(mint_a.nusd_minted, (100 * nusd_whole).to_string());
        assert!((mint_a.collateral_ratio - USDC_COLLATERAL_RATIO).abs() < 1e-6);
        assert!((mint_a.health - 110.0).abs() < 1e-6);

        // Bob deposits 1 WETH ($3000) at 150% CR -> mints 2000 ZRAXD (2000 * 10^12 base units).
        let mint_b = coin
            .mint(MintRequest {
                user: "bob".to_string(),
                nusa_amount: "0".to_string(),
                collateral_asset: Some("WETH".to_string()),
                collateral_amount: Some(weth_whole.to_string()),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(mint_b.nusd_minted, (2000 * nusd_whole).to_string());
        assert!((mint_b.health - 150.0).abs() < 1e-6);

        // Burn Alice's 100 ZRAXD -> returns all 110 USDC (6 decimals).
        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let burn_a = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: (100 * nusd_whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(burn_a.collateral_returned, (110 * usdc_whole).to_string());
    }

    #[tokio::test]
    async fn usdc_secondary_collateral_uses_separate_lower_ratio_and_threshold() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let nusa_whole: u128 = 1_000_000_000_000;
        let usdc_whole: u128 = 1_000_000;
        state.set_balance("nusa_user", 1_000 * nusa_whole).await;
        coin.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some("usdc_user".to_string()),
                name: "USD Coin".to_string(),
                symbol: "USDC".to_string(),
                total_supply: 1_000 * usdc_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();

        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "USDC":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}}
            }}))
            .await
            .unwrap();

        // ZRAX uses 150% CR; USDC uses separate 110% CR.
        let m_nusa = coin
            .mint(mint_req("nusa_user", &(150 * nusa_whole).to_string()))
            .await
            .unwrap();
        assert_eq!(m_nusa.collateral_ratio, 1.50);
        assert_eq!(m_nusa.nusd_minted, (100 * nusa_whole).to_string());

        let m_usdc = coin
            .mint(MintRequest {
                user: "usdc_user".to_string(),
                nusa_amount: "0".to_string(),
                collateral_asset: Some("USDC".to_string()),
                collateral_amount: Some((110 * usdc_whole).to_string()),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(m_usdc.collateral_ratio, USDC_COLLATERAL_RATIO);
        assert_eq!(m_usdc.nusd_minted, (100 * nusa_whole).to_string());

        // Safe at 110% despite < 150%.
        let pos = coin.get_position("usdc_user", 0.0).await.unwrap();
        assert_eq!(pos.health_status, "safe");

        // Partial burn (50%) checks 110% CR, not 150%.
        let mut snap = coin.snapshot().await;
        snap["positions"]["usdc_user"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let partial = coin
            .burn(BurnRequest {
                user: "usdc_user".to_string(),
                nusd_amount: (50 * nusa_whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(partial.collateral_returned, (55 * usdc_whole).to_string());

        // Remaining: 55 USDC backing 50 ZRAXD (110%). At $0.98 USDC -> 107.8% (warning, above 105% threshold).
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "USDC":{"nusa1oracle":{"price_usd":0.98,"timestamp":now},"nusa1oracle2":{"price_usd":0.98,"timestamp":now},"nusa1oracle3":{"price_usd":0.98,"timestamp":now}}
            }}))
            .await
            .unwrap();
        let pos_warn = coin.get_position("usdc_user", 0.0).await.unwrap();
        assert_eq!(pos_warn.health_status, "warning");
        assert!(coin
            .liquidate("usdc_user", 0.0)
            .await
            .unwrap_err()
            .contains("healthy"));

        // At $0.94 USDC -> 103.4% (< 105% USDC_LIQUIDATION_THRESHOLD) -> liquidatable.
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "USDC":{"nusa1oracle":{"price_usd":0.94,"timestamp":now},"nusa1oracle2":{"price_usd":0.94,"timestamp":now},"nusa1oracle3":{"price_usd":0.94,"timestamp":now}}
            }}))
            .await
            .unwrap();
        let pos_liq = coin.get_position("usdc_user", 0.0).await.unwrap();
        assert_eq!(pos_liq.health_status, "liquidatable");
        // Batch 25 partial: repay 50% of 50 ZRAXD debt, seize
        // proportional USDC worth 25*1.05 USD at $0.94; position
        // remains with half the debt.
        let liq = coin.liquidate("usdc_user", 0.0).await.unwrap();
        assert_eq!(liq["partial"], true);
        assert_eq!(liq["debt_repaid"], (25 * nusa_whole).to_string());
        assert_eq!(liq["debt_remaining"], (25 * nusa_whole).to_string());
        assert_eq!(liq["bad_debt_recorded"], "0");
        let seized: u128 = liq["collateral_seized"].as_str().unwrap().parse().unwrap();
        assert!(
            seized > 27 * usdc_whole && seized < 29 * usdc_whole,
            "seized {}",
            seized
        );
        let pos_after = coin.get_position("usdc_user", 0.0).await.unwrap();
        assert_eq!(pos_after.nusd_minted, (25 * nusa_whole).to_string());
    }

    #[tokio::test]
    async fn c3_4_and_c3_5_burn_solvency_and_nusd_boot_init() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("alice", 10_000 * whole).await;
        state.set_balance("bob", 10_000 * whole).await;

        // C3-5: ZRAXD cannot be front-run by user; boot init initializes it cleanly.
        assert!(coin
            .tokens
            .create_token(CreateTokenRequest {
                creator: Some("attacker".into()),
                name: "Fake ZRAXD".into(),
                symbol: "ZRAXD".into(),
                total_supply: 1_000,
                token_type: "ERC20".into(),
                decimals: None,
            })
            .await
            .is_err());
        coin.ensure_nusd_initialized().await.unwrap();
        assert!(coin.tokens.resolve_erc20("ZRAXD").await.is_ok());

        // C3-4: Alice mints 100 ZRAXD against 150 ZRAX at $1.00; Bob does the same.
        seed_oracle(&coin, 1.0).await;
        coin.mint(mint_req("alice", &(150 * whole).to_string()))
            .await
            .unwrap();
        coin.mint(mint_req("bob", &(150 * whole).to_string()))
            .await
            .unwrap();

        // Healthy partial burn (50% of debt) at $1.00 returns proportional 50% collateral (75 ZRAX).
        let mut snap = coin.snapshot().await;
        snap["positions"]["bob"]["last_action"] = json!(0);
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let partial = coin
            .burn(BurnRequest {
                user: "bob".into(),
                nusd_amount: (50 * whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(partial.collateral_returned, (75 * whole).to_string());

        // Collateral price crashes 50% ($1.00 -> $0.50). Position is underwater ($75 value vs 100 debt):
        // partial burn is rejected, while full burn frees 100% of Alice's 150 ZRAX (never trapped).
        seed_oracle(&coin, 0.5).await;
        let err = coin
            .burn(BurnRequest {
                user: "alice".into(),
                nusd_amount: (50 * whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap_err();
        assert!(err.contains("undercollateralized"), "unexpected: {}", err);

        let full = coin
            .burn(BurnRequest {
                user: "alice".into(),
                nusd_amount: (100 * whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(full.collateral_returned, (150 * whole).to_string());
    }

    #[tokio::test]
    async fn liquidate_with_liquidator_transfers_nusd_and_pays_collateral() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("borrower", 150 * whole).await;
        state.set_balance("liquidator", 0).await;
        coin.ensure_nusd_initialized().await.unwrap();
        seed_oracle(&coin, 1.0).await;

        // Borrower mints 100 ZRAXD against 150 ZRAX collateral and sends 100 ZRAXD to liquidator.
        coin.mint(mint_req("borrower", &(150 * whole).to_string()))
            .await
            .unwrap();
        coin.tokens
            .transfer_asset(NUSD_SYMBOL, "borrower", "liquidator", 100 * whole)
            .await
            .unwrap();

        // Price drops to $0.70 -> CR = 105% < 120% liquidation threshold.
        seed_oracle(&coin, 0.70).await;
        let liq = coin
            .liquidate_with_liquidator("liquidator", "borrower", 0.0)
            .await
            .unwrap();
        assert_eq!(liq["liquidator"], json!("liquidator"));
        // Batch 25 partial: 50% close factor at 105% health.
        assert_eq!(liq["partial"], true);
        assert_eq!(liq["debt_repaid"], json!((50 * whole).to_string()));
        assert_eq!(liq["debt_remaining"], json!((50 * whole).to_string()));
        assert_eq!(liq["bad_debt_recorded"], json!("0"));
        // Seize worth 50*1.05 USD at $0.70 = 75 ZRAX exactly.
        assert_eq!(liq["collateral_seized"], json!((75 * whole).to_string()));
        assert_eq!(liq["collateral_moved_to"], json!("liquidator"));
        assert_eq!(coin.nusd_balance("liquidator").await, 50 * whole);
        assert_eq!(state.get_balance("liquidator").await, Some(75 * whole));
        let pos = coin.get_position("borrower", 0.0).await.unwrap();
        assert_eq!(pos.nusd_minted, (50 * whole).to_string());
        assert_eq!(pos.collateral_amount, (75 * whole).to_string());
    }

    #[test]
    fn batch25_liquidation_plan_partial_and_bad_debt() {
        // Healthy-ish liquidation zone 110%: repay half, seize
        // proportional, no bad debt, position survives.
        let (repay, seize, bad) = Stablecoin::liquidation_plan(100, 110, 11_000);
        assert_eq!(repay, 50);
        assert_eq!(bad, 0);
        assert!(seize > 50 && seize < 60, "seize {}", seize);
        // Underwater 75%: repay capped at debt*7500/10500 = 71,
        // seize all collateral, remainder is bad debt.
        let (repay, seize, bad) = Stablecoin::liquidation_plan(100, 75, 7_500);
        assert_eq!(repay, 71);
        assert_eq!(seize, 75);
        assert_eq!(bad, 29);
        // No collateral: full write-off.
        let (repay, seize, bad) = Stablecoin::liquidation_plan(100, 0, 0);
        assert_eq!((repay, seize, bad), (0, 0, 100));
        // Health bps fixed point: 150 coll @ $0.70 vs 100 debt = 105%.
        assert_eq!(
            Stablecoin::health_bps_for(150_000_000_000_000, 100_000_000_000_000, 0.70, 12, 12),
            10_500
        );
    }

    #[test]
    fn exact_health_ratio_preserves_sub_display_unit_debt() {
        // Small balances must have the same ratio as scaled-up balances.
        assert_eq!(
            Stablecoin::checked_health_bps_for(150, 100, 1.0, 12, 12).unwrap(),
            15_000
        );
        assert_eq!(
            Stablecoin::checked_health_bps_for(150_000_000, 100_000_000, 1.0, 12, 12).unwrap(),
            15_000
        );
        assert_eq!(
            Stablecoin::checked_health_bps_for(0, 1, 1.0, 12, 12).unwrap(),
            0
        );
        assert_eq!(
            Stablecoin::checked_health_bps_for(0, 0, 0.0, 12, 12).unwrap(),
            HEALTH_BPS_NO_DEBT
        );
        assert!(Stablecoin::checked_health_bps_for(150, 100, f64::NAN, 12, 12).is_err());
        assert!(Stablecoin::checked_health_bps_for(150, 100, 1.0, 19, 12).is_err());
    }

    /// Batch 25: underwater liquidation records bad debt, supply
    /// only falls by repaid amount; pause blocks mint but burn
    /// (exit) and liquidation still work.
    #[tokio::test]
    async fn batch25_bad_debt_and_pause_allows_exit() {
        let operator = {
            let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
            let addr = crate::core::NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes());
            let key12 = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
            let addr12 =
                crate::core::NusaTxV1::address_from_pubkey(&key12.verifying_key().to_bytes());
            std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", addr, addr12));
            addr
        };
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("alice", 1_000 * whole).await;
        state.set_balance("bob", 1_000 * whole).await;
        coin.ensure_nusd_initialized().await.unwrap();
        seed_oracle(&coin, 1.0).await;
        coin.mint(mint_req("alice", &(150 * whole).to_string()))
            .await
            .unwrap();
        coin.mint(mint_req("bob", &(150 * whole).to_string()))
            .await
            .unwrap();
        // Alice sends her ZRAXD away: system liquidation can recover 0.
        coin.tokens
            .transfer_asset(NUSD_SYMBOL, "alice", "bob", 100 * whole)
            .await
            .unwrap();
        // Crash to $0.40: collateral $60 vs $100 debt (underwater).
        seed_oracle(&coin, 0.40).await;
        // Pause: mint blocked, liquidation + burn still open.
        coin.pause(Some(&operator)).await.unwrap();
        assert!(coin
            .mint(mint_req("bob", &(150 * whole).to_string()))
            .await
            .is_err());
        let liq = coin.liquidate("alice", 0.0).await.unwrap();
        assert_eq!(liq["collateral_seized"], (150 * whole).to_string());
        assert_eq!(liq["debt_repaid"], "0");
        // Entire unrecovered debt is recorded bad debt, not erased.
        assert_eq!(liq["bad_debt_recorded"], (100 * whole).to_string());
        assert_eq!(coin.get_stats().await.bad_debt, (100 * whole).to_string());
        // Supply: 200 minted, 0 recovered -> still 200 circulating.
        assert_eq!(
            coin.get_stats().await.nusd_supply,
            (200 * whole).to_string()
        );
        // Bob exits fully while paused (burn = repay/exit).
        let mut snap = coin.snapshot().await;
        snap["positions"]["bob"]["last_action"] = json!(0);
        // Bad debt survives snapshot/restore.
        coin.restore(snap).await.unwrap();
        assert_eq!(coin.get_stats().await.bad_debt, (100 * whole).to_string());
        let burned = coin
            .burn(BurnRequest {
                user: "bob".into(),
                nusd_amount: (100 * whole).to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(burned.collateral_returned, (150 * whole).to_string());
        coin.unpause(Some(&operator)).await.unwrap();
    }
}
