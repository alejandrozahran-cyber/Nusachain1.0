// NUSA Stablecoin (NUSD) RPC Wrapper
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
// Phase 6 NUSD is a real TokenRegistry ERC20 (`0xTOKEN_NUSD`,
// observable/transferable via /token/*). The registry has fixed
// total supply and no mint/burn, so the token is created once with
// total supply = MAX_TOTAL_SUPPLY held by the reserve holder
// `system:stablecoin:nusd_reserve`; mint = reserve -> user transfer,
// burn = user -> reserve, rebalance expansion = reserve ->
// `system:stablecoin:rebalance`, contraction = back. Circulating
// supply = cap - reserve balance; the internal `nusd_supply` ledger
// must track it. If a user transfers NUSD away they cannot burn
// (debt stays) until they hold it again. Legacy phase <=5 positions
// are migrated on first use: when the token is freshly created,
// each position holder is credited their `nusd_minted` from reserve.
// If someone pre-created a `NUSD` token not held by the reserve,
// mint fails honestly (reserve insufficient) — do not pre-create it.
// Coordinator wiring: construct with `Stablecoin::with_deps(state,
// shared_token_registry, oracle)` so NUSD balances are the node's
// shared registry (server.rs currently uses `with_oracle`, which
// gives the stablecoin a private registry — NUSD would not show in
// /token/balance until rewired).
//
// Phase 6 multi-asset collateral: mint accepts `collateral_asset`
// (default "NUSA") + `collateral_amount` (default `nusa_amount`);
// token collateral is valued at its oracle price like lending.
// Phase 7 decimals: collateral USD value =
// `amount / 10^collateral_decimals * price` (decimals from the
// TokenRegistry; native NUSA 12 by definition), minted NUSD base
// units = `usd / collateral_ratio * 10^nusd_decimals` (NUSD's own
// registry decimals; NUSD is created with [`NUSD_DECIMALS`]). No
// 12 assumption remains in mint/burn/health math.
// One collateral asset per position: minting with a different asset
// than the existing position is rejected (burn/liquidate first).
// Burn returns collateral in the position's asset; missing/stale
// oracle price for that asset fails safely.
//
// Price (phase 5 oracle): mint/burn/rebalance/liquidate/position use
// the median of fresh signed oracle submissions
// (`OracleService::nusa_price_usd`); caller-supplied `nusa_price` is
// IGNORED (kept in request shapes for compatibility) and there is no
// fallback to it. With no fresh oracle price these operations fail
// safely. The only escape hatch is the explicit dev seed
// `ORACLE_ALLOW_ENV_PRICE=1` + `NUSA_PRICE_USD` (default off),
// reported as `price_source: "env:NUSA_PRICE_USD (dev seed)"`;
// oracle prices report `"oracle:median"`. Rebalance's `market_price`
// (NUSD market price) remains caller-supplied — remaining gap — and
// pause/unpause/rebalance are operator-only (phase 5 roles).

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
/// Phase 6: NUSD TokenRegistry symbol/address and reserve holder.
pub const NUSD_SYMBOL: &str = "NUSD";
pub const NUSD_TOKEN_ADDRESS: &str = "0xTOKEN_NUSD";
pub const NUSD_RESERVE: &str = "system:stablecoin:nusd_reserve";
const REBALANCE_ACCOUNT: &str = "system:stablecoin:rebalance";

fn is_native(asset: &str) -> bool {
    asset.eq_ignore_ascii_case("NUSA")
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
        serde_json::Value::String(s) => {
            s.parse::<u128>().map_err(|_| format!("invalid u128 in snapshot: {}", s))
        }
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
    /// Phase 6: TokenRegistry address of NUSD (`0xTOKEN_NUSD`).
    pub nusd_token_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPosition {
    pub user: String,
    pub nusa_deposited: String,
    pub nusd_minted: String,
    pub collateral_ratio: f64,
    pub health_status: String, // "safe", "warning", "liquidatable"
    /// Phase 6: collateral asset of the position ("NUSA" or token symbol).
    pub collateral_asset: String,
    /// Phase 6: collateral amount in that asset's base units.
    pub collateral_amount: String,
    /// Phase 6: user's actual NUSD TokenRegistry balance.
    pub nusd_balance: String,
}

// ===== Request/Response Types =====

#[derive(Debug, Deserialize)]
pub struct MintRequest {
    pub user: String,
    pub nusa_amount: String,
    /// Phase 6: collateral asset symbol (default "NUSA"). When a
    /// token symbol, `collateral_amount` (or `nusa_amount` if absent)
    /// is the token base-unit amount debited from the user.
    #[serde(default)]
    pub collateral_asset: Option<String>,
    #[serde(default)]
    pub collateral_amount: Option<String>,
    /// Ignored since phase 5 (oracle median is used); kept so old
    /// clients still parse.
    #[serde(default)]
    pub nusa_price: f64,
}

#[derive(Debug, Deserialize)]
pub struct BurnRequest {
    pub user: String,
    pub nusd_amount: String,
    /// Ignored since phase 5 (oracle median is used).
    #[serde(default)]
    pub nusa_price: f64,
}

#[derive(Debug, Deserialize)]
pub struct RebalanceRequest {
    pub market_price: f64,
    /// Ignored since phase 5 (oracle median is used).
    #[serde(default)]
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
    /// Phase 6: NUSD token address + user's NUSD balance after mint.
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
    /// Effective NUSA price (oracle median).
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
    paused: bool,          // Emergency pause
    max_supply_cap: u128,  // Maximum NUSD supply
    last_rebalance: u64,   // Timestamp for cooldown
}

#[derive(Debug, Clone)]
struct Position {
    user: String,
    nusa_deposited: u128,
    nusd_minted: u128,
    last_action: u64, // Timestamp for cooldown
    /// Phase 6: single collateral asset per position.
    collateral_asset: String,
    /// Phase 6: collateral base units (mirrors nusa_deposited for NUSA).
    collateral_amount: u128,
}

// ===== Safety Constants =====

/// Dust guards in *base units* (pre-existing semantics; not whole
/// units despite the old comments).
const MIN_COLLATERAL: u128 = 100;
const MIN_MINT: u128 = 10;
/// Phase 7: decimals NUSD is created with. If a NUSD token already
/// exists with different decimals, math/caps use its actual
/// registry decimals instead of assuming this value.
pub const NUSD_DECIMALS: u8 = 12;
const MAX_MINT_PER_USER_WHOLE: u128 = 1_000_000; // 1M whole NUSD per user
const MAX_TOTAL_SUPPLY_WHOLE: u128 = 100_000_000; // 100M whole NUSD cap
/// Cap in base units at the creation decimals (legacy constant,
/// kept for snapshot/test compatibility).
const MAX_TOTAL_SUPPLY: u128 = 100_000_000_000_000_000_000;

/// Whole-unit cap converted to base units at `decimals` (saturating).
fn cap_base_units(whole: u128, decimals: u8) -> u128 {
    whole
        .checked_mul(10u128.checked_pow(decimals as u32).unwrap_or(u128::MAX))
        .unwrap_or(u128::MAX)
}
const MIN_PRICE: f64 = 0.01; // Minimum $0.01 (sanity check)
const MAX_PRICE: f64 = 100.0; // Maximum $100 (sanity check)
const REBALANCE_COOLDOWN: u64 = 60; // 60 seconds between rebalances
const ACTION_COOLDOWN: u64 = 1; // 1 second between user actions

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
    /// server.rs) so NUSD is the node's real token.
    pub fn with_deps(
        state: Arc<WorldState>,
        tokens: TokenRegistry,
        oracle: OracleService,
    ) -> Self {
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
        let obj = v.as_object().ok_or("stablecoin snapshot must be a JSON object")?;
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
            let p = pos_v
                .as_object()
                .ok_or_else(|| format!("stablecoin snapshot position {} must be an object", user))?;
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
                        .unwrap_or("NUSA")
                        .to_string(),
                    collateral_amount: match p.get("collateral_amount") {
                        Some(v) => parse_u128_value(v)?,
                        None => nusa_deposited,
                    },
                },
            );
        }
        let liquidation_threshold = match obj.get("liquidation_threshold") {
            Some(x) => Some(
                x.as_f64()
                    .filter(|t| t.is_finite() && *t > 0.0)
                    .ok_or("stablecoin snapshot liquidation_threshold invalid")?,
            ),
            None => None,
        };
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
            "message": "Stablecoin system PAUSED - All operations disabled"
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

    /// Effective NUSA price from the oracle median (phase 5).
    /// Caller-supplied prices are never used; no fresh oracle price
    /// is an error, not a fallback.
    async fn effective_price(&self) -> Result<(f64, &'static str), String> {
        self.oracle.nusa_price_usd().await
    }

    /// Phase 6: effective oracle price for a collateral asset.
    async fn asset_price(&self, asset: &str) -> Result<(f64, &'static str), String> {
        self.oracle.asset_price_usd(asset).await
    }

    /// Phase 6: ensure the NUSD TokenRegistry token exists, creating
    /// it (cap supply to the reserve holder) and migrating legacy
    /// position balances on first creation. `positions` is the
    /// caller's locked position map (migration credits each holder
    /// their `nusd_minted`, sorted by user for determinism). Returns
    /// true when the token was freshly created.
    async fn ensure_nusd_token(
        &self,
        positions: &HashMap<String, Position>,
    ) -> Result<bool, String> {
        if self.tokens.resolve_erc20(NUSD_SYMBOL).await.is_ok() {
            return Ok(false);
        }
        // Phase 7 (transactional): validate the whole legacy
        // migration fits the reserve supply BEFORE creating the
        // token, so creation cannot strand a half-migrated ledger
        // (a retry would see the token exists and skip migration).
        let migration_total: u128 = positions
            .values()
            .map(|pos| pos.nusd_minted)
            .try_fold(0u128, |acc, x| acc.checked_add(x))
            .ok_or("legacy NUSD migration total overflows")?;
        if migration_total > MAX_TOTAL_SUPPLY {
            return Err(format!(
                "legacy NUSD positions total {} exceeds supply cap {}",
                migration_total, MAX_TOTAL_SUPPLY
            ));
        }
        self.tokens
            .create_token(CreateTokenRequest {
                creator: Some(NUSD_RESERVE.to_string()),
                name: "Nusa USD".to_string(),
                symbol: NUSD_SYMBOL.to_string(),
                total_supply: MAX_TOTAL_SUPPLY,
                token_type: "ERC20".to_string(),
                decimals: Some(NUSD_DECIMALS),
            })
            .await
            .map_err(|e| format!("creating NUSD token failed: {}", e))?;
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
                .map_err(|e| format!("NUSD legacy migration for {} failed: {}", user, e))?;
        }
        Ok(true)
    }

    /// Phase 6: actual NUSD token balance of a holder (0 if the token
    /// does not exist yet).
    pub async fn nusd_balance(&self, holder: &str) -> u128 {
        self.tokens
            .erc20_balance_amount(NUSD_TOKEN_ADDRESS, holder)
            .await
            .unwrap_or(0)
    }

    /// Phase 7: NUSD's actual registry decimals, or the creation
    /// decimals if the token does not exist yet (it will be created
    /// with exactly those by `ensure_nusd_token`).
    async fn nusd_decimals(&self) -> u8 {
        self.tokens
            .erc20_decimals(NUSD_SYMBOL)
            .await
            .unwrap_or(NUSD_DECIMALS)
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
            return Err(format!("Cooldown active: Please wait {} seconds", remaining));
        }
        Ok(())
    }

    // ===== Mint NUSD =====

    /// Mint NUSD against collateral (native NUSA or, phase 6, a
    /// token asset valued at its oracle price): debits collateral
    /// into escrow and transfers real NUSD reserve -> user before
    /// any ledger mutation; failures roll back completed legs and
    /// leave position/reserves unchanged. Price is the oracle median
    /// for the collateral asset (module doc).
    pub async fn mint(&self, req: MintRequest) -> Result<MintResponse, String> {
        if self.is_paused().await {
            return Err("System is PAUSED - Operations disabled".to_string());
        }
        let asset = crate::rpc::oracle::normalize_asset(
            req.collateral_asset.as_deref().unwrap_or("NUSA"),
        )?;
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
        // Phase 7: scale by each asset's own decimals (unknown token
        // fails here, before any mutation).
        let collateral_decimals = self.tokens.asset_decimals(&asset).await?;
        let nusd_decimals = self.nusd_decimals().await;

        let mut data = self.data.write().await;
        let mut positions = self.positions.write().await;

        // Validate everything against current state before moving balance.
        let collateral_usd =
            crate::rpc::token::usd_value(collateral_amount, collateral_decimals, price);
        let nusd_to_mint = crate::rpc::token::base_amount_for_usd(
            collateral_usd / data.collateral_ratio,
            nusd_decimals,
            1.0,
        );
        if nusd_to_mint < MIN_MINT {
            return Err(format!(
                "Would mint {} NUSD, minimum is {} NUSD. Deposit more collateral.",
                nusd_to_mint, MIN_MINT
            ));
        }
        let supply_cap = cap_base_units(MAX_TOTAL_SUPPLY_WHOLE, nusd_decimals);
        if data.nusd_supply.checked_add(nusd_to_mint).map_or(true, |t| t > supply_cap) {
            return Err(format!(
                "Supply cap reached: {} / {} NUSD",
                data.nusd_supply, supply_cap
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
        let max_mint_per_user = cap_base_units(MAX_MINT_PER_USER_WHOLE, nusd_decimals);
        if existing_minted.checked_add(nusd_to_mint).map_or(true, |t| t > max_mint_per_user) {
            return Err(format!(
                "Max mint per user exceeded: {} NUSD",
                max_mint_per_user
            ));
        }
        let new_collateral = existing_collateral
            .checked_add(collateral_amount)
            .ok_or("Overflow in calculation")?;
        let new_minted = existing_minted.checked_add(nusd_to_mint)
            .ok_or("Overflow in calculation")?;
        let new_reserves = if is_native(&asset) {
            data.nusa_reserves.checked_add(collateral_amount)
                .ok_or("Overflow in calculation")?
        } else {
            data.nusa_reserves
        };

        // Ensure real NUSD token (migrates legacy balances once),
        // debit collateral, then pay NUSD reserve -> user. Roll back
        // the collateral leg if the NUSD leg fails.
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
            let rollback = self
                .move_collateral(&asset, &escrow, &req.user, collateral_amount)
                .await;
            return Err(format!(
                "NUSD mint transfer failed (reserve insufficient?): {} (collateral rollback: {})",
                e,
                rollback.map(|_| "ok".to_string()).unwrap_or_else(|re| format!("FAILED: {}", re))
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
        });
        position.collateral_asset = asset.clone();
        position.collateral_amount = new_collateral;
        position.nusa_deposited = if is_native(&asset) { new_collateral } else { 0 };
        position.nusd_minted = new_minted;
        position.last_action = now;

        data.nusa_reserves = new_reserves;
        data.nusd_supply += nusd_to_mint;
        data.total_supply += nusd_to_mint;

        let health =
            self.calculate_health_internal(position, price, collateral_decimals, nusd_decimals);
        let nusd_balance = self.nusd_balance(&req.user).await;
        Ok(MintResponse {
            success: true,
            user: req.user,
            nusa_deposited: position.nusa_deposited.to_string(),
            nusd_minted: position.nusd_minted.to_string(),
            collateral_ratio: data.collateral_ratio,
            health,
            price_used: price,
            price_source: price_source.to_string(),
            collateral_asset: asset,
            collateral_deposited: new_collateral.to_string(),
            nusd_token_address: NUSD_TOKEN_ADDRESS.to_string(),
            nusd_balance: nusd_balance.to_string(),
        })
    }

    // ===== Burn NUSD =====

    /// Burn NUSD and reclaim collateral in the position's asset
    /// (phase 6): transfers real NUSD user -> reserve (fails if the
    /// user no longer holds it), then pays collateral out of escrow;
    /// failures roll back and leave position/reserves unchanged.
    /// Price is the oracle median for the collateral asset.
    pub async fn burn(&self, req: BurnRequest) -> Result<BurnResponse, String> {
        if self.is_paused().await {
            return Err("System is PAUSED - Operations disabled".to_string());
        }
        let nusd_amount = req
            .nusd_amount
            .parse::<u128>()
            .map_err(|_| "Invalid NUSD amount".to_string())?;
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
            return Err("Cannot burn more NUSD than minted".to_string());
        }
        let (price, price_source) = self.asset_price(&asset).await?;
        let collateral_decimals = self.tokens.asset_decimals(&asset).await?;
        let nusd_decimals = self.nusd_decimals().await;
        // Debt USD (NUSD at $1, own decimals) * ratio, converted to
        // collateral base units at the collateral's own decimals.
        let debt_usd = crate::rpc::token::usd_value(nusd_amount, nusd_decimals, 1.0);
        let collateral_to_return = crate::rpc::token::base_amount_for_usd(
            debt_usd * data.collateral_ratio,
            collateral_decimals,
            price,
        );
        if collateral_to_return > deposited {
            return Err("Insufficient collateral".to_string());
        }
        if is_native(&asset) && collateral_to_return > data.nusa_reserves {
            return Err("Insufficient reserves".to_string());
        }

        // Real NUSD leg first (user must actually hold the NUSD).
        self.ensure_nusd_token(&positions).await?;
        self.tokens
            .transfer_asset(NUSD_SYMBOL, &req.user, NUSD_RESERVE, nusd_amount)
            .await
            .map_err(|e| {
                format!(
                    "NUSD burn transfer failed (insufficient NUSD balance?): {}",
                    e
                )
            })?;
        // Collateral payout; roll the NUSD leg back on failure.
        let escrow = collateral_escrow(&asset);
        if let Err(e) = self
            .move_collateral(&asset, &escrow, &req.user, collateral_to_return)
            .await
        {
            let rollback = self
                .tokens
                .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, &req.user, nusd_amount)
                .await;
            return Err(format!(
                "Collateral payout failed (escrow insufficient?): {} (NUSD rollback: {})",
                e,
                rollback.map(|_| "ok".to_string()).unwrap_or_else(|re| format!("FAILED: {}", re))
            ));
        }

        // Mutate ledger (cannot fail from here on).
        data.nusd_supply -= nusd_amount;
        data.total_supply -= nusd_amount;
        if is_native(&asset) {
            data.nusa_reserves -= collateral_to_return;
        }
        let position = positions.get_mut(&req.user).unwrap();
        position.nusd_minted -= nusd_amount;
        position.collateral_amount -= collateral_to_return;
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

    // ===== Rebalance (Algorithmic Peg Maintenance) =====

    /// Rebalance supply toward the peg (operator-only). Phase 6:
    /// expansion moves real NUSD reserve -> `system:stablecoin:
    /// rebalance`, contraction moves it back (fails if the rebalance
    /// holder cannot cover it — contraction cannot burn users' NUSD).
    /// NUSA price is the oracle median; `market_price` (NUSD) is
    /// still caller-supplied within bounds (remaining gap; an oracle
    /// NUSD feed could replace it via asset_price("NUSD")).
    pub async fn rebalance(&self, req: RebalanceRequest) -> Result<RebalanceResponse, String> {
        auth::require_operator(req.operator.as_deref())?;
        if self.is_paused().await {
            return Err("System is PAUSED - Operations disabled".to_string());
        }

        Self::validate_price(req.market_price)?;
        let (nusa_price, price_source) = self.effective_price().await?;

        let mut data = self.data.write().await;
        let positions = self.positions.read().await;

        Self::check_cooldown(data.last_rebalance, REBALANCE_COOLDOWN)?;

        // Decide the action and validate it before mutating anything
        // (previously current_price/last_rebalance moved even on error).
        enum Action {
            Expand(u128),
            Contract(u128),
            None,
        }
        let action = if req.market_price > data.target_price + 0.01 {
            let expansion_amount = (data.nusd_supply as f64 * 0.01) as u128; // 1%
            let supply_cap =
                cap_base_units(MAX_TOTAL_SUPPLY_WHOLE, self.nusd_decimals().await);
            if data.nusd_supply.checked_add(expansion_amount).map_or(true, |t| t > supply_cap) {
                return Err(format!(
                    "Cannot expand: Would exceed supply cap ({} NUSD)",
                    supply_cap
                ));
            }
            Action::Expand(expansion_amount)
        } else if req.market_price < data.target_price - 0.01 {
            let contraction_amount = (data.nusd_supply as f64 * 0.01) as u128; // 1%
            if contraction_amount > data.nusd_supply {
                return Err("Insufficient supply for contraction".to_string());
            }
            Action::Contract(contraction_amount)
        } else {
            Action::None
        };

        // Real NUSD leg before ledger mutation (phase 6).
        match &action {
            Action::Expand(amount) if *amount > 0 => {
                self.ensure_nusd_token(&positions).await?;
                self.tokens
                    .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, REBALANCE_ACCOUNT, *amount)
                    .await
                    .map_err(|e| format!("Rebalance expansion transfer failed: {}", e))?;
            }
            Action::Contract(amount) if *amount > 0 => {
                self.ensure_nusd_token(&positions).await?;
                self.tokens
                    .transfer_asset(NUSD_SYMBOL, REBALANCE_ACCOUNT, NUSD_RESERVE, *amount)
                    .await
                    .map_err(|e| {
                        format!(
                            "Rebalance contraction failed (rebalance holder insufficient;                              cannot burn users' NUSD): {}",
                            e
                        )
                    })?;
            }
            _ => {}
        }

        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let previous_price = data.current_price;
        data.current_price = req.market_price;
        data.last_rebalance = now;

        let (action_taken, supply_change) = match action {
            Action::Expand(amount) => {
                data.nusd_supply += amount;
                data.total_supply += amount;
                ("Supply expansion", format!("+{} NUSD", amount))
            }
            Action::Contract(amount) => {
                data.nusd_supply -= amount;
                data.total_supply -= amount;
                ("Supply contraction", format!("-{} NUSD", amount))
            }
            Action::None => ("No action needed", "0 NUSD".to_string()),
        };

        Ok(RebalanceResponse {
            success: true,
            previous_price,
            current_price: req.market_price,
            action_taken: action_taken.to_string(),
            supply_change,
            price_used: nusa_price,
            price_source: price_source.to_string(),
        })
    }

    // ===== Get Stats =====

    pub async fn get_stats(&self) -> StablecoinStats {
        let data = self.data.read().await;

        let deviation = ((data.current_price - data.target_price) / data.target_price * 100.0).abs();
        // Native reserves (12-decimal by definition) vs NUSD supply
        // at NUSD's own decimals; token collateral is not in
        // nusa_reserves, so this remains a native-only ratio.
        let collateral_value = if data.nusd_supply == 0 {
            0.0
        } else {
            let reserves_whole = data.nusa_reserves as f64
                / crate::rpc::token::base_units_per_whole(
                    crate::rpc::token::NATIVE_DECIMALS,
                );
            let supply_whole = data.nusd_supply as f64
                / crate::rpc::token::base_units_per_whole(self.nusd_decimals().await);
            (reserves_whole / supply_whole) * 100.0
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
        }
    }

    // ===== Get User Position =====

    pub async fn get_position(&self, user: &str, _caller_price: f64) -> Result<UserPosition, String> {
        // Oracle median for the position's collateral asset only; the
        // caller price argument is ignored.
        let positions = self.positions.read().await;
        let position = positions
            .get(user)
            .ok_or_else(|| "User has no position".to_string())?
            .clone();
        drop(positions);
        let (price, _price_source) = self.asset_price(&position.collateral_asset).await?;

        let collateral_decimals = self
            .tokens
            .asset_decimals(&position.collateral_asset)
            .await?;
        let nusd_decimals = self.nusd_decimals().await;
        let health =
            self.calculate_health_internal(&position, price, collateral_decimals, nusd_decimals);
        let health_status = if health >= 150.0 {
            "safe"
        } else if health >= 120.0 {
            "warning"
        } else {
            "liquidatable"
        };
        let collateral_value = crate::rpc::token::usd_value(
            position.collateral_amount,
            collateral_decimals,
            price,
        );
        let debt_value =
            crate::rpc::token::usd_value(position.nusd_minted, nusd_decimals, 1.0);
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

    /// Liquidate an unhealthy position: debt is cleared and all
    /// seized collateral (existing math; the 5% bonus is reported but
    /// not paid on top) is moved from collateral escrow to
    /// `system:stablecoin:liquidated` (token holder for token
    /// collateral). Phase 6: the user's NUSD is recovered to the
    /// reserve up to the debt; any shortfall (NUSD transferred away)
    /// stays circulating, backed by the liquidated collateral, and
    /// `nusd_supply` only falls by the recovered amount. Transfers
    /// happen before ledger mutation; failures roll back. Price is
    /// the oracle median for the collateral asset.
    pub async fn liquidate(&self, user: &str, _caller_price: f64) -> Result<serde_json::Value, String> {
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
        let (price, price_source) = self.asset_price(&asset).await?;
        let collateral_decimals = self.tokens.asset_decimals(&asset).await?;
        let nusd_decimals = self.nusd_decimals().await;
        let health = {
            let position = positions.get(user).unwrap();
            self.calculate_health_internal(
                position,
                price,
                collateral_decimals,
                nusd_decimals,
            )
        };
        if health >= liquidation_threshold * 100.0 {
            return Err(format!(
                "Position is healthy ({}% collateral ratio, threshold: {}%)",
                health,
                liquidation_threshold * 100.0
            ));
        }
        let bonus = (collateral as f64 * 0.05) as u128;

        // Recover NUSD user -> reserve up to debt, then seize
        // collateral; roll back recovery if seizure fails.
        self.ensure_nusd_token(&positions).await?;
        let recovered = std::cmp::min(debt, self.nusd_balance(user).await);
        if recovered > 0 {
            self.tokens
                .transfer_asset(NUSD_SYMBOL, user, NUSD_RESERVE, recovered)
                .await
                .map_err(|e| format!("Liquidation NUSD recovery failed: {}", e))?;
        }
        let escrow = collateral_escrow(&asset);
        if let Err(e) = self
            .move_collateral(&asset, &escrow, LIQUIDATED_ACCOUNT, collateral)
            .await
        {
            let rollback_note = if recovered > 0 {
                match self
                    .tokens
                    .transfer_asset(NUSD_SYMBOL, NUSD_RESERVE, user, recovered)
                    .await
                {
                    Ok(()) => "NUSD recovery rolled back".to_string(),
                    Err(re) => format!("ROLLBACK FAILED: {}", re),
                }
            } else {
                "nothing to roll back".to_string()
            };
            return Err(format!(
                "Liquidation collateral transfer failed (escrow insufficient?): {} ({})",
                e, rollback_note
            ));
        }

        // Mutate ledger (cannot fail from here on).
        data.nusd_supply = data.nusd_supply.saturating_sub(recovered);
        data.total_supply = data.total_supply.saturating_sub(recovered);
        if is_native(&asset) {
            data.nusa_reserves = data.nusa_reserves.saturating_sub(collateral);
        }
        let position = positions.get_mut(user).unwrap();
        position.nusd_minted = 0;
        position.collateral_amount = 0;
        position.nusa_deposited = 0;
        position.last_action = crate::core::module_log::deterministic_now_secs() as u64;

        Ok(serde_json::json!({
            "success": true,
            "user": user,
            "debt_cleared": debt.to_string(),
            "nusd_recovered": recovered.to_string(),
            "nusd_shortfall": (debt - recovered).to_string(),
            "collateral_asset": asset,
            "collateral_seized": collateral.to_string(),
            "collateral_moved_to": LIQUIDATED_ACCOUNT,
            "liquidator_bonus": bonus.to_string(),
            "health_before": format!("{:.2}%", health),
            "price_used": price,
            "price_source": price_source
        }))
    }

    // ===== Helper Functions =====

    fn calculate_health_internal(
        &self,
        position: &Position,
        price: f64,
        collateral_decimals: u8,
        nusd_decimals: u8,
    ) -> f64 {
        if position.nusd_minted == 0 {
            return 100.0;
        }

        let collateral_value = crate::rpc::token::usd_value(
            position.collateral_amount,
            collateral_decimals,
            price,
        );
        let debt_value =
            crate::rpc::token::usd_value(position.nusd_minted, nusd_decimals, 1.0);

        (collateral_value / debt_value) * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn seed_oracle(coin: &Stablecoin, price: f64) {
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{"NUSA":{
                "nusa1oracle":{"price_usd":price,"timestamp":now}
            }}}))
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
        // 1500 * 2 / 1.5 = 2000 NUSD units.
        assert_eq!(minted.nusd_minted, "2000");
    }

    #[tokio::test]
    async fn mint_burn_move_real_balances() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;

        // Mint against 1_500 NUSA collateral: alice -> escrow.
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
        assert_eq!(state.get_balance("system:stablecoin:collateral").await, None);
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

    fn mint_req(user: &str, amount: &str) -> MintRequest {
        MintRequest {
            user: user.to_string(),
            nusa_amount: amount.to_string(),
            collateral_asset: None,
            collateral_amount: None,
            nusa_price: 0.0,
        }
    }

    /// Phase 6: mint/burn move real NUSD TokenRegistry balances;
    /// NUSD transferred away cannot be burned until held again.
    #[tokio::test]
    async fn nusd_is_real_token_balance() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        seed_oracle(&coin, 1.0).await;
        state.set_balance("alice", 10_000).await;

        let minted = coin.mint(mint_req("alice", "1500")).await.unwrap();
        assert_eq!(minted.nusd_minted, "1000");
        assert_eq!(minted.nusd_token_address, "0xTOKEN_NUSD");
        assert_eq!(minted.nusd_balance, "1000");
        assert_eq!(coin.nusd_balance("alice").await, 1000);
        assert_eq!(
            coin.nusd_balance(NUSD_RESERVE).await,
            MAX_TOTAL_SUPPLY - 1000
        );

        // Transfer NUSD away: burn now fails, debt/collateral intact.
        coin.tokens
            .transfer_asset("NUSD", "alice", "bob", 1000)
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
        assert!(err.contains("NUSD"), "unexpected: {}", err);
        assert_eq!(state.get_balance("alice").await, Some(8_500));

        // Bob returns it: burn succeeds, reserve is made whole.
        coin.tokens
            .transfer_asset("NUSD", "bob", "alice", 1000)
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
        seed_oracle(&coin, 1.0).await; // NUSA only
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

        // DEMO $2: 3000 DEMO -> 3000*2/1.5 = 4000 NUSD.
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "NUSA":{"nusa1oracle":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{"nusa1oracle":{"price_usd":2.0,"timestamp":now}}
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

        // Burn all: DEMO returned, NUSD back to reserve.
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

    /// Phase 7: 6-decimal collateral mints correctly scaled NUSD
    /// (12-decimal): 3 whole SIX at $2 = $6, /1.5 = 4 whole NUSD.
    /// Under the old assumed-12 math this minted 4_000_000 base units
    /// (1e6x too little); burn must return the exact collateral.
    #[tokio::test]
    async fn six_decimal_collateral_mint_and_burn() {
        let state = Arc::new(WorldState::new_in_memory());
        let coin = Stablecoin::new(state.clone());
        coin.tokens
            .create_token(CreateTokenRequest {
                creator: Some("alice".to_string()),
                name: "Six".to_string(),
                symbol: "SIX".to_string(),
                total_supply: 100_000_000, // 100 whole at 6 decimals
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        let now = crate::core::module_log::deterministic_now_secs();
        coin.oracle
            .restore(json!({"v":1,"submissions":{
                "SIX":{"nusa1oracle":{"price_usd":2.0,"timestamp":now}}
            }}))
            .await
            .unwrap();
        let minted = coin
            .mint(MintRequest {
                user: "alice".to_string(),
                nusa_amount: "0".to_string(),
                collateral_asset: Some("SIX".to_string()),
                collateral_amount: Some("3000000".to_string()), // 3 whole
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(minted.nusd_minted, "4000000000000"); // 4 whole NUSD
        assert_eq!(coin.nusd_balance("alice").await, 4_000_000_000_000);
        let pos = coin.get_position("alice", 0.0).await.unwrap();
        assert_eq!(pos.health_status, "safe");
        assert!((pos.collateral_ratio - 150.0).abs() < 1e-9);

        let mut snap = coin.snapshot().await;
        snap["positions"]["alice"]["last_action"] = json!(0);
        coin.restore(snap).await.unwrap();
        let burned = coin
            .burn(BurnRequest {
                user: "alice".to_string(),
                nusd_amount: "4000000000000".to_string(),
                nusa_price: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(burned.collateral_returned, "3000000");
        assert_eq!(
            coin.tokens
                .erc20_balance_amount("0xTOKEN_SIX", "alice")
                .await
                .unwrap(),
            100_000_000
        );
    }
}
