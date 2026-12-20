// NUSA Lending Protocol RPC Wrapper
// REST API for borrowing, lending, flash loans, liquidations
//
// Balance effects (phase 2 native, phase 5 non-native + oracle):
// every asset moves a real balance through the per-asset escrow
// holder `system:lending:{asset}` (native normalized to
// `system:lending:NUSA`). Native legs use
// `WorldState::transfer_balance`; non-native legs move ERC20 balance
// in the shared TokenRegistry (asset = token symbol or
// `0xTOKEN_{symbol}` address; unknown assets are rejected).
// Supply/collateral debit user -> escrow; borrows and liquidation
// payouts credit escrow -> user and fail if escrow cannot pay (no
// minting); repays debit back. Escrow token balances are observable
// via GET /token/balance/{token_address}/system:lending:{asset}.
//
// Valuation (phase 5 oracle, phase 6 multi-asset, phase 7 decimals):
// positions are valued in USD as
// `amount / 10^decimals * oracle_median_price_usd`, where `decimals`
// is the asset's own decimals from the TokenRegistry (native NUSA
// is 12 by definition; a 6- or 18-decimal token scales accordingly —
// no 12 assumption remains). Oracle price is USD per whole unit.
// Asset
// names map to oracle symbols via `oracle::normalize_asset`
// (`DEMO` and `0xTOKEN_DEMO` both price as `DEMO`). Borrow and
// liquidate are price-dependent and FAIL when any asset in the
// position (collateral, existing debt, requested asset) has no
// fresh oracle price — no 1:1/$1 fallback; supply/collateral/
// repay/flash-loan do not need a price and proceed, recomputing
// health only when all needed prices are available. Interest/APY
// is displayed, not accrued (remaining gap).

#![allow(dead_code)]

use crate::core::WorldState;
use crate::rpc::oracle::OracleService;
use crate::rpc::token::TokenRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

fn is_native(asset: &str) -> bool {
    asset.eq_ignore_ascii_case("NUSA")
}

fn escrow_account(asset: &str) -> String {
    if is_native(asset) {
        "system:lending:NUSA".to_string()
    } else {
        format!("system:lending:{}", asset)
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

fn amount_map_json(map: &HashMap<String, u128>) -> serde_json::Value {
    serde_json::Value::Object(
        map.iter()
            .map(|(k, v)| (k.clone(), json!(v.to_string())))
            .collect(),
    )
}

fn parse_amount_map(v: &serde_json::Value) -> Result<HashMap<String, u128>, String> {
    let obj = v.as_object().ok_or("snapshot amount map must be an object")?;
    let mut out = HashMap::new();
    for (k, val) in obj {
        out.insert(k.clone(), parse_u128_value(val)?);
    }
    Ok(out)
}

// ===== Data Structures =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LendingPool {
    pub asset: String,
    pub total_supplied: String,      // u128 as string
    pub total_borrowed: String,      // u128 as string
    pub supply_apy: f64,
    pub borrow_apy: f64,
    pub utilization_rate: f64,
    pub collateral_factor: f64,      // 0.75 = 75% LTV
    pub available_liquidity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPosition {
    pub user: String,
    pub supplied: HashMap<String, String>,    // asset -> amount
    pub borrowed: HashMap<String, String>,    // asset -> amount
    pub collateral: HashMap<String, String>,  // asset -> amount
    pub health_factor: f64,
    pub borrow_power: String,
    pub total_supplied_value: String,
    pub total_borrowed_value: String,
    pub total_collateral_value: String,
}

// ===== Request/Response Types =====

#[derive(Debug, Deserialize)]
pub struct CreatePoolRequest {
    pub asset: String,
    pub collateral_factor: f64,  // 0.0 - 1.0
}

#[derive(Debug, Deserialize)]
pub struct SupplyRequest {
    pub user: String,
    pub asset: String,
    pub amount: String,  // u128 as string
}

#[derive(Debug, Deserialize)]
pub struct BorrowRequest {
    pub user: String,
    pub asset: String,
    pub amount: String,
}

#[derive(Debug, Deserialize)]
pub struct DepositCollateralRequest {
    pub user: String,
    pub asset: String,
    pub amount: String,
}

#[derive(Debug, Deserialize)]
pub struct RepayRequest {
    pub user: String,
    pub asset: String,
    pub amount: String,
}

#[derive(Debug, Deserialize)]
pub struct FlashLoanRequest {
    pub asset: String,
    pub amount: String,
    pub callback_data: Option<String>,  // For arbitrage logic
    /// Borrower account. Required for native (NUSA) flash loans, which
    /// move real balance escrow -> user -> escrow(+fee); optional for
    /// non-native ledger-only flash loans. Defaults to None so existing
    /// request JSON without this field still parses.
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LiquidateRequest {
    pub liquidator: String,
    pub user: String,
    pub asset: String,
}

#[derive(Debug, Serialize)]
pub struct SupplyResponse {
    pub success: bool,
    pub asset: String,
    pub amount: String,
    pub supply_apy: f64,
    pub new_balance: String,
}

#[derive(Debug, Serialize)]
pub struct BorrowResponse {
    pub success: bool,
    pub asset: String,
    pub amount: String,
    pub borrow_apy: f64,
    pub health_factor: f64,
    pub total_borrowed: String,
}

#[derive(Debug, Serialize)]
pub struct FlashLoanResponse {
    pub success: bool,
    pub amount: String,
    pub fee: String,
    pub total_repayment: String,
}

#[derive(Debug, Serialize)]
pub struct LiquidateResponse {
    pub success: bool,
    pub liquidator: String,
    pub user: String,
    pub debt_cleared: String,
    pub bonus: String,
    pub new_health_factor: f64,
}

#[derive(Debug, Serialize)]
pub struct PoolListResponse {
    pub count: usize,
    pub pools: Vec<LendingPool>,
}

#[derive(Debug, Serialize)]
pub struct PositionResponse {
    pub user: String,
    pub supplied: HashMap<String, String>,
    pub borrowed: HashMap<String, String>,
    pub collateral: HashMap<String, String>,
    pub health_factor: f64,
    pub borrow_power: String,
    pub liquidation_risk: String,  // "safe", "warning", "critical"
}

// ===== Internal Pool Structure =====

#[derive(Debug, Clone)]
struct PoolData {
    asset: String,
    total_supplied: u128,
    total_borrowed: u128,
    supply_apy: f64,
    borrow_apy: f64,
    utilization_rate: f64,
    collateral_factor: f64,
}

#[derive(Debug, Clone)]
struct Position {
    user: String,
    supplied: HashMap<String, u128>,
    borrowed: HashMap<String, u128>,
    collateral: HashMap<String, u128>,
    health_factor: f64,
}

// ===== Main Lending Protocol =====

#[derive(Debug, Clone, Copy)]
struct LendingParams {
    liquidation_threshold: f64,  // 1.2 = 120%
    liquidation_bonus: f64,      // 0.05 = 5%
    flash_loan_fee: f64,         // 0.0009 = 0.09%
}

#[derive(Clone)]
pub struct LendingProtocol {
    state: Arc<WorldState>,
    tokens: TokenRegistry,
    oracle: OracleService,
    pools: Arc<RwLock<HashMap<String, PoolData>>>,
    positions: Arc<RwLock<HashMap<String, Position>>>,
    // Behind a lock so restore(&self) can replace params too.
    params: Arc<RwLock<LendingParams>>,
}


/// Phase 7 valuation inputs for a set of assets, keyed by oracle
/// symbol: fresh median price (USD per whole unit) and the asset's
/// own decimals from the TokenRegistry.
#[derive(Debug, Clone, Default)]
struct Valuation {
    prices: HashMap<String, f64>,
    decimals: HashMap<String, u8>,
}

impl LendingProtocol {
    /// Standalone protocol with its own empty token registry and
    /// oracle (tests). The RPC server uses [`LendingProtocol::with_deps`]
    /// so token legs and prices are the node's shared ones.
    pub fn new(state: Arc<WorldState>) -> Self {
        Self::with_deps(
            state.clone(),
            TokenRegistry::new(state),
            OracleService::new(),
        )
    }

    pub fn with_deps(
        state: Arc<WorldState>,
        tokens: TokenRegistry,
        oracle: OracleService,
    ) -> Self {
        Self {
            state,
            tokens,
            oracle,
            pools: Arc::new(RwLock::new(HashMap::new())),
            positions: Arc::new(RwLock::new(HashMap::new())),
            params: Arc::new(RwLock::new(LendingParams {
                liquidation_threshold: 1.2,
                liquidation_bonus: 0.05,
                flash_loan_fee: 0.0009,
            })),
        }
    }

    /// Serialize ALL internal state (pools, positions, protocol params) as
    /// versioned JSON: `{"v":1,"pools":{asset:{...}},"positions":{user:
    /// {...}},"liquidation_threshold":..,"liquidation_bonus":..,
    /// "flash_loan_fee":..}` with u128 values as decimal strings. Escrow
    /// balances live in WorldState accounts, persisted with the accounts.
    pub async fn snapshot(&self) -> serde_json::Value {
        let pools = self.pools.read().await;
        let positions = self.positions.read().await;
        let params = *self.params.read().await;
        let pools_json: serde_json::Map<String, serde_json::Value> = pools
            .iter()
            .map(|(asset, pool)| {
                (
                    asset.clone(),
                    json!({
                        "asset": pool.asset,
                        "total_supplied": pool.total_supplied.to_string(),
                        "total_borrowed": pool.total_borrowed.to_string(),
                        "supply_apy": pool.supply_apy,
                        "borrow_apy": pool.borrow_apy,
                        "utilization_rate": pool.utilization_rate,
                        "collateral_factor": pool.collateral_factor,
                    }),
                )
            })
            .collect();
        let positions_json: serde_json::Map<String, serde_json::Value> = positions
            .iter()
            .map(|(user, pos)| {
                (
                    user.clone(),
                    json!({
                        "user": pos.user,
                        "supplied": amount_map_json(&pos.supplied),
                        "borrowed": amount_map_json(&pos.borrowed),
                        "collateral": amount_map_json(&pos.collateral),
                        "health_factor": pos.health_factor,
                    }),
                )
            })
            .collect();
        json!({
            "v": 1,
            "pools": pools_json,
            "positions": positions_json,
            "liquidation_threshold": params.liquidation_threshold,
            "liquidation_bonus": params.liquidation_bonus,
            "flash_loan_fee": params.flash_loan_fee,
        })
    }

    /// Replace ALL internal state from a `snapshot()` value. Everything is
    /// parsed/validated before live state is touched, so a bad snapshot
    /// leaves the protocol unchanged. Protocol params
    /// (threshold/bonus/flash fee) are restored when present.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let obj = v.as_object().ok_or("lending snapshot must be a JSON object")?;
        if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported lending snapshot version".to_string());
        }
        let pools_obj = obj
            .get("pools")
            .and_then(|x| x.as_object())
            .ok_or("lending snapshot missing 'pools' object")?;
        let mut pools = HashMap::new();
        for (asset, pool_v) in pools_obj {
            let p = pool_v
                .as_object()
                .ok_or_else(|| format!("lending snapshot pool {} must be an object", asset))?;
            let get_u128 = |key: &str| -> Result<u128, String> {
                p.get(key)
                    .ok_or_else(|| format!("lending snapshot pool missing {}", key))
                    .and_then(parse_u128_value)
            };
            let get_f64 = |key: &str| -> Result<f64, String> {
                p.get(key)
                    .and_then(|x| x.as_f64())
                    .ok_or_else(|| format!("lending snapshot pool missing {}", key))
            };
            pools.insert(
                asset.clone(),
                PoolData {
                    asset: p
                        .get("asset")
                        .and_then(|x| x.as_str())
                        .unwrap_or(asset.as_str())
                        .to_string(),
                    total_supplied: get_u128("total_supplied")?,
                    total_borrowed: get_u128("total_borrowed")?,
                    supply_apy: get_f64("supply_apy")?,
                    borrow_apy: get_f64("borrow_apy")?,
                    utilization_rate: get_f64("utilization_rate")?,
                    collateral_factor: get_f64("collateral_factor")?,
                },
            );
        }
        let positions_obj = obj
            .get("positions")
            .and_then(|x| x.as_object())
            .ok_or("lending snapshot missing 'positions' object")?;
        let mut positions = HashMap::new();
        for (user, pos_v) in positions_obj {
            let p = pos_v
                .as_object()
                .ok_or_else(|| format!("lending snapshot position {} must be an object", user))?;
            let get_map = |key: &str| -> Result<HashMap<String, u128>, String> {
                p.get(key)
                    .ok_or_else(|| format!("lending snapshot position missing {}", key))
                    .and_then(parse_amount_map)
            };
            positions.insert(
                user.clone(),
                Position {
                    user: p
                        .get("user")
                        .and_then(|x| x.as_str())
                        .unwrap_or(user.as_str())
                        .to_string(),
                    supplied: get_map("supplied")?,
                    borrowed: get_map("borrowed")?,
                    collateral: get_map("collateral")?,
                    health_factor: p
                        .get("health_factor")
                        .and_then(|x| x.as_f64())
                        .ok_or("lending snapshot position missing health_factor")?,
                },
            );
        }
        let liquidation_threshold = obj.get("liquidation_threshold").and_then(|x| x.as_f64());
        let liquidation_bonus = obj.get("liquidation_bonus").and_then(|x| x.as_f64());
        let flash_loan_fee = obj.get("flash_loan_fee").and_then(|x| x.as_f64());
        for (name, val) in [
            ("liquidation_threshold", liquidation_threshold),
            ("liquidation_bonus", liquidation_bonus),
            ("flash_loan_fee", flash_loan_fee),
        ] {
            if let Some(x) = val {
                if !x.is_finite() || x < 0.0 {
                    return Err(format!("lending snapshot {} is invalid", name));
                }
            }
        }
        // Fully parsed: swap in (lock order pools -> positions -> params).
        let mut live_pools = self.pools.write().await;
        let mut live_positions = self.positions.write().await;
        let mut live_params = self.params.write().await;
        *live_pools = pools;
        *live_positions = positions;
        if let Some(x) = liquidation_threshold {
            live_params.liquidation_threshold = x;
        }
        if let Some(x) = liquidation_bonus {
            live_params.liquidation_bonus = x;
        }
        if let Some(x) = flash_loan_fee {
            live_params.flash_loan_fee = x;
        }
        Ok(())
    }
    

    /// Move one asset leg: native via WorldState, non-native via
    /// TokenRegistry. Zero is a no-op.
    async fn move_leg(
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
                .map_err(|e| format!("native leg {} {} -> {} failed: {}", amount, from, to, e))
        } else {
            self.tokens.transfer_asset(asset, from, to, amount).await
        }
    }

    /// Oracle symbol for a lending asset name (`0xTOKEN_DEMO` -> `DEMO`).
    fn price_key(asset: &str) -> String {
        crate::rpc::oracle::normalize_asset(asset)
            .unwrap_or_else(|_| asset.trim().to_uppercase())
    }

    /// Fetch fresh oracle prices AND registry decimals for every
    /// asset in `assets` (deduplicated by symbol, sorted for
    /// deterministic errors). Any missing/stale price or unknown
    /// token fails the whole fetch — price-dependent ops must not
    /// value a position with a substituted price or assumed decimals.
    async fn prices_for<'a>(
        &self,
        assets: impl IntoIterator<Item = &'a str>,
    ) -> Result<Valuation, String> {
        let mut keys: Vec<String> = assets.into_iter().map(Self::price_key).collect();
        keys.sort();
        keys.dedup();
        let mut valuation = Valuation::default();
        for key in keys {
            let (price, _source) = self.oracle.asset_price_usd(&key).await?;
            let decimals = self.tokens.asset_decimals(&key).await?;
            valuation.prices.insert(key.clone(), price);
            valuation.decimals.insert(key, decimals);
        }
        Ok(valuation)
    }

    /// Like [`Self::prices_for`] but `None` when any price is
    /// missing/stale or token unknown (health recomputation on
    /// non-price-dependent ops).
    async fn maybe_prices_for<'a>(
        &self,
        assets: impl IntoIterator<Item = &'a str>,
    ) -> Option<Valuation> {
        self.prices_for(assets).await.ok()
    }

    /// USD value of `amount` base units of `asset`:
    /// `amount / 10^decimals * price_usd` with the asset's own
    /// decimals (phase 7). A missing price/decimals entry values at
    /// 0 — callers on price-dependent paths fetch via `prices_for`
    /// first, which errors instead.
    fn value_usd(asset: &str, amount: u128, valuation: &Valuation) -> f64 {
        let key = Self::price_key(asset);
        match (valuation.prices.get(&key), valuation.decimals.get(&key)) {
            (Some(price), Some(decimals)) => {
                crate::rpc::token::usd_value(amount, *decimals, *price)
            }
            _ => 0.0,
        }
    }

    /// Inverse of `value_usd`: base-unit amount of `asset` worth `usd`,
    /// scaled by the asset's own decimals.
    fn amount_for_usd(asset: &str, usd: f64, valuation: &Valuation) -> u128 {
        let key = Self::price_key(asset);
        match (valuation.prices.get(&key), valuation.decimals.get(&key)) {
            (Some(price), Some(decimals)) => {
                crate::rpc::token::base_amount_for_usd(usd, *decimals, *price)
            }
            _ => 0,
        }
    }

    // ===== Pool Management =====
    
    pub async fn create_pool(&self, req: CreatePoolRequest) -> Result<LendingPool, String> {
        let mut pools = self.pools.write().await;
        
        // Validation
        if pools.contains_key(&req.asset) {
            return Err("Pool already exists".to_string());
        }
        
        if req.collateral_factor <= 0.0 || req.collateral_factor > 1.0 {
            return Err("Collateral factor must be between 0 and 1".to_string());
        }
        
        let pool = PoolData {
            asset: req.asset.clone(),
            total_supplied: 0,
            total_borrowed: 0,
            supply_apy: 3.0,   // Base 3% APY
            borrow_apy: 8.0,   // Base 8% APY
            utilization_rate: 0.0,
            collateral_factor: req.collateral_factor,
        };
        
        pools.insert(req.asset.clone(), pool.clone());
        
        Ok(self.pool_to_response(&pool))
    }
    
    pub async fn get_pool(&self, asset: &str) -> Result<LendingPool, String> {
        let pools = self.pools.read().await;
        
        pools.get(asset)
            .map(|p| self.pool_to_response(p))
            .ok_or_else(|| "Pool not found".to_string())
    }
    
    pub async fn list_pools(&self) -> PoolListResponse {
        let pools = self.pools.read().await;
        
        let pool_list: Vec<LendingPool> = pools.values()
            .map(|p| self.pool_to_response(p))
            .collect();
        
        PoolListResponse {
            count: pool_list.len(),
            pools: pool_list,
        }
    }
    
    // ===== Supply & Borrow =====
    
    /// Supply asset to a pool: debits the user into the asset escrow
    /// holder before any ledger mutation; insufficient balance (or
    /// unknown token) fails with pool/position unchanged.
    pub async fn supply(&self, req: SupplyRequest) -> Result<SupplyResponse, String> {
        let amount = req.amount.parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        // Validate first.
        let pool = pools.get(&req.asset)
            .ok_or_else(|| "Pool not found".to_string())?;
        let supply_apy = pool.supply_apy;
        let new_pool_supplied = pool.total_supplied.checked_add(amount)
            .ok_or("Overflow in calculation")?;
        let current_supplied = positions
            .get(&req.user)
            .and_then(|pos| pos.supplied.get(&req.asset).copied())
            .unwrap_or(0);
        let new_balance = current_supplied.checked_add(amount)
            .ok_or("Overflow in calculation")?;

        // Move the leg (locks held, so validated state cannot shift).
        self.move_leg(&req.asset, &req.user, &escrow_account(&req.asset), amount)
            .await
            .map_err(|e| format!("Supply debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let pool = pools.get_mut(&req.asset).unwrap();
        pool.total_supplied = new_pool_supplied;
        self.update_pool_rates_internal(pool);

        let position = positions.entry(req.user.clone()).or_insert(Position {
            user: req.user.clone(),
            supplied: HashMap::new(),
            borrowed: HashMap::new(),
            collateral: HashMap::new(),
            health_factor: 100.0,
        });
        position.supplied.insert(req.asset.clone(), new_balance);

        Ok(SupplyResponse {
            success: true,
            asset: req.asset.clone(),
            amount: amount.to_string(),
            supply_apy,
            new_balance: new_balance.to_string(),
        })
    }

    /// Borrow asset against deposited collateral, valued in USD at
    /// the oracle median price (fails without a fresh price). Paid
    /// out of the asset escrow holder; fails if escrow cannot cover
    /// it (no minting), leaving pool/position unchanged.
    pub async fn borrow(&self, req: BorrowRequest) -> Result<BorrowResponse, String> {
        let amount = req.amount.parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let asset_name = req.asset.clone();

        // Check pool and liquidity
        let borrow_apy = {
            let pool = pools.get(&asset_name)
                .ok_or_else(|| "Pool not found".to_string())?;

            let available = pool.total_supplied.checked_sub(pool.total_borrowed)
                .ok_or("Pool accounting inconsistent: borrowed exceeds supplied")?;
            if available < amount {
                return Err("Insufficient liquidity in pool".to_string());
            }
            pool.borrow_apy
        };

        // Price-dependent (phase 6 multi-asset): require a fresh
        // oracle median for the requested asset AND every collateral
        // / existing-debt asset in the position. Any missing/stale
        // price fails safely — no $1/1:1 substitution.
        let price_assets: Vec<String> = {
            let position = positions.get(&req.user)
                .ok_or_else(|| "User has no collateral deposited".to_string())?;
            let mut assets = vec![asset_name.clone()];
            assets.extend(position.collateral.keys().cloned());
            assets.extend(position.borrowed.keys().cloned());
            assets
        };
        let prices = self
            .prices_for(price_assets.iter().map(|a| a.as_str()))
            .await?;

        // Check user position and calculate power (USD).
        let (borrow_power, current_borrowed) = {
            let position = positions.get(&req.user)
                .ok_or_else(|| "User has no collateral deposited".to_string())?;

            let bp = self.calculate_borrow_power_internal(position, &pools, &prices);
            let cb = self.calculate_total_borrowed_internal(position, &prices);
            (bp, cb)
        };

        let new_borrowed_value =
            current_borrowed + Self::value_usd(&asset_name, amount, &prices);
        if new_borrowed_value > borrow_power {
            return Err(format!(
                "Insufficient collateral. Borrow power (USD): {:.6}, Requested total (USD): {:.6}",
                borrow_power, new_borrowed_value
            ));
        }

        let current_asset_borrowed = positions
            .get(&req.user)
            .and_then(|pos| pos.borrowed.get(&asset_name).copied())
            .unwrap_or(0);
        let total_borrowed = current_asset_borrowed.checked_add(amount)
            .ok_or("Overflow in calculation")?;

        // Pay out from escrow first; failure = no mutation.
        self.move_leg(&asset_name, &escrow_account(&asset_name), &req.user, amount)
            .await
            .map_err(|e| format!("Borrow payout failed (escrow insufficient?): {}", e))?;

        // Mutate ledger (cannot fail from here on).
        {
            let pool = pools.get_mut(&asset_name).unwrap();
            pool.total_borrowed += amount;
            self.update_pool_rates_internal(pool);
        }
        let health_factor = {
            let position = positions.get_mut(&req.user).unwrap();
            position.borrowed.insert(asset_name.clone(), total_borrowed);
            position.health_factor =
                self.calculate_health_factor_internal(position, &pools, &prices);
            position.health_factor
        };

        Ok(BorrowResponse {
            success: true,
            asset: req.asset,
            amount: amount.to_string(),
            borrow_apy,
            health_factor,
            total_borrowed: total_borrowed.to_string(),
        })
    }

    /// Deposit collateral: debits the user into the asset escrow
    /// holder before any ledger mutation; insufficient balance fails
    /// with the position unchanged.
    pub async fn deposit_collateral(&self, req: DepositCollateralRequest) -> Result<PositionResponse, String> {
        let amount = req.amount.parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let pools = self.pools.read().await;
        let mut positions = self.positions.write().await;

        // Check pool exists
        if !pools.contains_key(&req.asset) {
            return Err("Asset not supported".to_string());
        }

        let current = positions
            .get(&req.user)
            .and_then(|pos| pos.collateral.get(&req.asset).copied())
            .unwrap_or(0);
        let new_collateral = current.checked_add(amount)
            .ok_or("Overflow in calculation")?;

        self.move_leg(&req.asset, &req.user, &escrow_account(&req.asset), amount)
            .await
            .map_err(|e| format!("Collateral debit failed: {}", e))?;

        let position = positions.entry(req.user.clone()).or_insert(Position {
            user: req.user.clone(),
            supplied: HashMap::new(),
            borrowed: HashMap::new(),
            collateral: HashMap::new(),
            health_factor: 100.0,
        });
        position.collateral.insert(req.asset.clone(), new_collateral);

        // Update health factor when fresh prices exist for every
        // position asset; otherwise leave the last computed value
        // (deposit itself needs no price).
        let price_assets: Vec<String> = position
            .collateral
            .keys()
            .chain(position.borrowed.keys())
            .cloned()
            .collect();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        if let Some(prices) = &prices {
            position.health_factor =
                self.calculate_health_factor_internal(position, &pools, prices);
        }

        Ok(self.position_to_response(position, &pools, prices.as_ref()))
    }

    /// Repay borrowed asset (capped at outstanding debt): debits the
    /// user into the asset escrow holder before any ledger mutation;
    /// insufficient balance fails with debt unchanged.
    pub async fn repay(&self, req: RepayRequest) -> Result<SupplyResponse, String> {
        let amount = req.amount.parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let asset_name = req.asset.clone();

        // Validate pool + debt first.
        if !pools.contains_key(&asset_name) {
            return Err("Pool not found".to_string());
        }
        let borrowed = {
            let position = positions.get(&req.user)
                .ok_or_else(|| "User has no position".to_string())?;
            let borrowed = position.borrowed.get(&asset_name).copied().unwrap_or(0);
            if borrowed == 0 {
                return Err("No debt to repay".to_string());
            }
            borrowed
        };

        let repay_amount = std::cmp::min(amount, borrowed);
        let new_balance = borrowed - repay_amount;

        self.move_leg(&asset_name, &req.user, &escrow_account(&asset_name), repay_amount)
            .await
            .map_err(|e| format!("Repay debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let supply_apy = {
            let pool = pools.get_mut(&asset_name).unwrap();
            pool.total_borrowed = pool.total_borrowed.saturating_sub(repay_amount);
            self.update_pool_rates_internal(pool);
            pool.supply_apy
        };

        let price_assets: Vec<String> = positions
            .get(&req.user)
            .map(|pos| {
                pos.collateral
                    .keys()
                    .chain(pos.borrowed.keys())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        let position = positions.get_mut(&req.user).unwrap();
        position.borrowed.insert(asset_name.clone(), new_balance);
        if let Some(prices) = &prices {
            position.health_factor =
                self.calculate_health_factor_internal(position, &pools, prices);
        }

        Ok(SupplyResponse {
            success: true,
            asset: req.asset,
            amount: repay_amount.to_string(),
            supply_apy,
            new_balance: new_balance.to_string(),
        })
    }

    // ===== Flash Loans =====
    
    /// Flash loan (any asset, phase 5): requires `user`, moves
    /// escrow -> user `amount`, then user -> escrow `amount + fee`
    /// in the asset itself (native or ERC20). Atomic-ish: fee
    /// headroom is pre-checked, and if repayment still fails the
    /// principal is pulled back; any failure leaves pool ledger
    /// unchanged (flash loans never mutated pool totals; the fee
    /// accrues as escrow surplus, a documented gap). No callback
    /// executes between the legs yet.
    pub async fn flash_loan(&self, req: FlashLoanRequest) -> Result<FlashLoanResponse, String> {
        let amount = req.amount.parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let pools = self.pools.read().await;

        let pool = pools.get(&req.asset)
            .ok_or_else(|| "Pool not found".to_string())?;

        let available = pool.total_supplied.checked_sub(pool.total_borrowed)
            .ok_or("Pool accounting inconsistent: borrowed exceeds supplied")?;
        if available < amount {
            return Err("Insufficient liquidity for flash loan".to_string());
        }

        // Calculate fee (0.09%)
        let fee = ((amount as f64) * self.params.read().await.flash_loan_fee) as u128;
        let total_repayment = amount.checked_add(fee)
            .ok_or("Overflow in calculation")?;

        {
            let user = req.user.as_deref()
                .ok_or("Flash loan requires 'user' (borrower account)")?;
            let escrow = escrow_account(&req.asset);

            // Pre-checks so the round-trip cannot half-complete in the
            // normal case: escrow must hold the principal (no minting)
            // and the user must already hold at least the fee.
            let balance_of = |holder: &str| {
                let asset = req.asset.clone();
                let holder = holder.to_string();
                async move {
                    if is_native(&asset) {
                        self.state.get_balance(&holder).await.unwrap_or(0)
                    } else {
                        match self.tokens.resolve_erc20(&asset).await {
                            Ok(addr) => self
                                .tokens
                                .erc20_balance_amount(&addr, &holder)
                                .await
                                .unwrap_or(0),
                            Err(_) => 0,
                        }
                    }
                }
            };
            let escrow_balance = balance_of(&escrow).await;
            if escrow_balance < amount {
                return Err(format!(
                    "Insufficient escrow balance for flash loan: has {}, needs {}",
                    escrow_balance, amount
                ));
            }
            let user_balance = balance_of(user).await;
            if user_balance < fee {
                return Err(format!(
                    "Flash loan borrower must hold at least the fee: has {}, fee {}",
                    user_balance, fee
                ));
            }

            // Leg 1: escrow -> user.
            self.move_leg(&req.asset, &escrow, user, amount)
                .await
                .map_err(|e| format!("Flash loan disbursement failed: {}", e))?;

            // Leg 2: user -> escrow amount + fee. On failure pull the
            // principal back so the escrow is made whole.
            if let Err(e) = self.move_leg(&req.asset, user, &escrow, total_repayment).await {
                let rollback_note = match self.move_leg(&req.asset, user, &escrow, amount).await {
                    Ok(()) => "principal rolled back to escrow".to_string(),
                    Err(re) => format!("ROLLBACK ALSO FAILED: {}", re),
                };
                return Err(format!(
                    "Flash loan repayment failed: {} ({})",
                    e, rollback_note
                ));
            }
        }

        Ok(FlashLoanResponse {
            success: true,
            amount: amount.to_string(),
            fee: fee.to_string(),
            total_repayment: total_repayment.to_string(),
        })
    }

    // ===== Liquidations =====
    
    /// Liquidate an unhealthy position at oracle median prices
    /// (phase 6 multi-asset: fails if any position asset lacks a
    /// fresh price): health is recomputed in USD, debt in
    /// `req.asset` is cleared, and collateral worth debt-value +
    /// bonus is seized — first from collateral in the debt asset,
    /// then from other collateral assets in sorted asset order, each
    /// converted at its oracle price. Seized amounts are paid from
    /// the respective escrow holders to the liquidator (native
    /// and/or ERC20 legs) before any ledger mutation; if an escrow
    /// cannot pay, legs roll back and the position is unchanged.
    /// Note the liquidator does not repay the debt in this simplified
    /// model (pre-existing gap).
    pub async fn liquidate(&self, req: LiquidateRequest) -> Result<LiquidateResponse, String> {
        let params = *self.params.read().await;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        // Fresh prices for debt asset + every collateral/debt asset.
        let price_assets: Vec<String> = {
            let position = positions.get(&req.user)
                .ok_or_else(|| "User has no position".to_string())?;
            let mut assets = vec![req.asset.clone()];
            assets.extend(position.collateral.keys().cloned());
            assets.extend(position.borrowed.keys().cloned());
            assets
        };
        let prices = self
            .prices_for(price_assets.iter().map(|a| a.as_str()))
            .await?;

        // Validate + compute seizure legs (asset, amount) before moving.
        let (debt, seize_legs, bonus_usd) = {
            let position = positions.get(&req.user)
                .ok_or_else(|| "User has no position".to_string())?;

            let health = self.calculate_health_factor_internal(position, &pools, &prices);
            if health >= params.liquidation_threshold {
                return Err(format!(
                    "Position is healthy (health factor: {:.2}, threshold: {:.2})",
                    health, params.liquidation_threshold
                ));
            }

            let debt = position.borrowed.get(&req.asset).copied().unwrap_or(0);
            if debt == 0 {
                return Err("No debt to liquidate".to_string());
            }
            if !pools.contains_key(&req.asset) {
                return Err("Pool not found".to_string());
            }

            let debt_usd = Self::value_usd(&req.asset, debt, &prices);
            let bonus_usd = debt_usd * params.liquidation_bonus;
            let mut remaining_usd = debt_usd + bonus_usd;

            // Debt asset first, then other collateral sorted by name
            // (deterministic on every validator).
            let mut collateral_assets: Vec<&String> = position.collateral.keys().collect();
            collateral_assets.sort();
            collateral_assets.sort_by_key(|a| *a != &req.asset);
            let mut seize_legs: Vec<(String, u128)> = Vec::new();
            for asset in collateral_assets {
                if remaining_usd <= 0.0 {
                    break;
                }
                let available = position.collateral.get(asset).copied().unwrap_or(0);
                if available == 0 {
                    continue;
                }
                let seize = std::cmp::min(
                    available,
                    Self::amount_for_usd(asset, remaining_usd, &prices),
                );
                if seize > 0 {
                    remaining_usd -= Self::value_usd(asset, seize, &prices);
                    seize_legs.push((asset.clone(), seize));
                }
            }
            (debt, seize_legs, bonus_usd)
        };
        let bonus = Self::amount_for_usd(&req.asset, bonus_usd, &prices);

        // Pay seized collateral to the liquidator first; failure =
        // no mutation (completed legs rolled back).
        let mut done: Vec<(String, String, u128)> = Vec::new();
        for (asset, amount) in &seize_legs {
            let escrow = escrow_account(asset);
            if let Err(e) = self.move_leg(asset, &escrow, &req.liquidator, *amount).await {
                // Phase 7: report rollback failures instead of
                // silently leaving a partial payout.
                let mut notes = Vec::new();
                for (a, esc, amt) in done.iter().rev() {
                    match self.move_leg(a, &req.liquidator, esc, *amt).await {
                        Ok(()) => notes.push(format!("{} {} rolled back", amt, a)),
                        Err(re) => {
                            notes.push(format!("ROLLBACK FAILED {} {}: {}", amt, a, re))
                        }
                    }
                }
                return Err(format!(
                    "Liquidation payout failed (escrow insufficient?): {} ({})",
                    e,
                    notes.join("; ")
                ));
            }
            done.push((asset.clone(), escrow, *amount));
        }

        // Mutate ledger (cannot fail from here on).
        {
            let pool = pools.get_mut(&req.asset).unwrap();
            pool.total_borrowed = pool.total_borrowed.saturating_sub(debt);
            self.update_pool_rates_internal(pool);
        }
        let new_health_factor = {
            let position = positions.get_mut(&req.user).unwrap();
            position.borrowed.insert(req.asset.clone(), 0);
            for (asset, amount) in &seize_legs {
                let current = position.collateral.get(asset).copied().unwrap_or(0);
                position
                    .collateral
                    .insert(asset.clone(), current.saturating_sub(*amount));
            }
            position.health_factor =
                self.calculate_health_factor_internal(position, &pools, &prices);
            position.health_factor
        };

        Ok(LiquidateResponse {
            success: true,
            liquidator: req.liquidator,
            user: req.user,
            debt_cleared: debt.to_string(),
            bonus: bonus.to_string(),
            new_health_factor,
        })
    }

    // ===== User Position =====
    
    pub async fn get_position(&self, user: &str) -> Result<PositionResponse, String> {
        let pools = self.pools.read().await;
        let positions = self.positions.read().await;

        let position = positions.get(user)
            .ok_or_else(|| "User has no position".to_string())?;

        let price_assets: Vec<String> = position
            .collateral
            .keys()
            .chain(position.borrowed.keys())
            .cloned()
            .collect();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        Ok(self.position_to_response(position, &pools, prices.as_ref()))
    }
    
    // ===== Helper Functions =====
    
    /// Borrow power in USD at the given oracle prices (per asset).
    fn calculate_borrow_power_internal(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &Valuation,
    ) -> f64 {
        let mut total = 0.0;

        // Phase 4: sorted iteration — float addition order must be
        // identical on every validator.
        let mut collateral: Vec<(&String, &u128)> = position.collateral.iter().collect();
        collateral.sort_by(|a, b| a.0.cmp(b.0));
        for (asset, amount) in collateral {
            if let Some(pool) = pools.get(asset) {
                let value = Self::value_usd(asset, *amount, prices);
                total += value * pool.collateral_factor;
            }
        }
        
        total
    }
    
    /// Total borrowed value in USD at the given oracle prices.
    fn calculate_total_borrowed_internal(
        &self,
        position: &Position,
        prices: &Valuation,
    ) -> f64 {
        // Sorted by asset for deterministic float summation (phase 4).
        let mut borrowed: Vec<(&String, &u128)> = position.borrowed.iter().collect();
        borrowed.sort_by(|a, b| a.0.cmp(b.0));
        borrowed
            .iter()
            .map(|(asset, &v)| Self::value_usd(asset, v, prices))
            .sum()
    }
    
    fn calculate_health_factor_internal(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &Valuation,
    ) -> f64 {
        let total_borrowed = self.calculate_total_borrowed_internal(position, prices);
        
        if total_borrowed == 0.0 {
            return 100.0;
        }
        
        let borrow_power = self.calculate_borrow_power_internal(position, pools, prices);
        borrow_power / total_borrowed
    }
    
    fn update_pool_rates_internal(&self, pool: &mut PoolData) {
        if pool.total_supplied == 0 {
            return;
        }
        
        // Utilization = borrowed / supplied
        pool.utilization_rate = pool.total_borrowed as f64 / pool.total_supplied as f64;
        
        // Dynamic rates (Compound-style)
        pool.borrow_apy = 2.0 + (pool.utilization_rate * 20.0); // 2-22% APY
        pool.supply_apy = pool.borrow_apy * pool.utilization_rate * 0.95; // 95% to suppliers
    }
    
    fn pool_to_response(&self, pool: &PoolData) -> LendingPool {
        let available = pool.total_supplied.saturating_sub(pool.total_borrowed);
        
        LendingPool {
            asset: pool.asset.clone(),
            total_supplied: pool.total_supplied.to_string(),
            total_borrowed: pool.total_borrowed.to_string(),
            supply_apy: pool.supply_apy,
            borrow_apy: pool.borrow_apy,
            utilization_rate: pool.utilization_rate,
            collateral_factor: pool.collateral_factor,
            available_liquidity: available.to_string(),
        }
    }
    
    fn position_to_response(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: Option<&Valuation>,
    ) -> PositionResponse {
        let supplied: HashMap<String, String> = position.supplied.iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        
        let borrowed: HashMap<String, String> = position.borrowed.iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        
        let collateral: HashMap<String, String> = position.collateral.iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        
        // Borrow power in USD; "0" when any needed oracle price is
        // missing/stale (stored health is then the last computed one).
        let borrow_power = prices
            .map(|p| self.calculate_borrow_power_internal(position, pools, p))
            .unwrap_or(0.0);

        let risk = if position.health_factor < 1.2 {
            "critical"
        } else if position.health_factor < 1.5 {
            "warning"
        } else {
            "safe"
        };
        
        PositionResponse {
            user: position.user.clone(),
            supplied,
            borrowed,
            collateral,
            health_factor: position.health_factor,
            borrow_power: borrow_power.to_string(),
            liquidation_risk: risk.to_string(),
        }
    }
}

// Helper to parse u128 strings
fn parse_amount(s: &str) -> Result<u128, String> {
    s.parse::<u128>().map_err(|_| "Invalid amount format".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (Arc<WorldState>, LendingProtocol) {
        let state = Arc::new(WorldState::new_in_memory());
        let lending = LendingProtocol::new(state.clone());
        // Phase 5: borrow/liquidate need a fresh oracle price.
        let now = crate::core::module_log::deterministic_now_secs();
        lending
            .oracle
            .restore(json!({"v":1,"submissions":{"NUSA":{
                "nusa1oracle":{"price_usd":1.0,"timestamp":now}
            }}}))
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "NUSA".to_string(),
                collateral_factor: 0.75,
            })
            .await
            .unwrap();
        (state, lending)
    }

    #[tokio::test]
    async fn supply_collateral_borrow_repay_move_real_balances() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        state.set_balance("borrower", 100_000).await;

        // Supply 10_000 NUSA: supplier -> escrow.
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("supplier").await, Some(90_000));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(10_000));

        // Collateral 10_000 NUSA: borrower -> escrow (borrow power 7_500).
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(90_000));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(20_000));

        // Borrow 5_000: escrow -> borrower.
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: "5000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(95_000));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(15_000));

        // Repay 2_000: borrower -> escrow.
        lending
            .repay(RepayRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: "2000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(93_000));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(17_000));
        let pos = lending.get_position("borrower").await.unwrap();
        assert_eq!(pos.borrowed.get("NUSA").map(|s| s.as_str()), Some("3000"));
    }

    #[tokio::test]
    async fn insufficient_balance_and_flash_loan() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        state.set_balance("poor", 10).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        let before = lending.snapshot().await;

        // Supply beyond balance fails, state unchanged.
        assert!(lending
            .supply(SupplyRequest {
                user: "poor".to_string(),
                asset: "NUSA".to_string(),
                amount: "5000".to_string(),
            })
            .await
            .is_err());
        assert_eq!(lending.snapshot().await, before);
        assert_eq!(state.get_balance("poor").await, Some(10));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(10_000));

        // Flash loan 10_000 (fee 9): user must hold the fee; escrow nets +9.
        state.set_balance("flasher", 100).await;
        let resp = lending
            .flash_loan(FlashLoanRequest {
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: Some("flasher".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(resp.fee, "9");
        assert_eq!(state.get_balance("flasher").await, Some(91));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(10_009));

        // Flash loan without user, and with user unable to cover fee: fail clean.
        assert!(lending
            .flash_loan(FlashLoanRequest {
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: None,
            })
            .await
            .is_err());
        state.set_balance("broke", 1).await;
        assert!(lending
            .flash_loan(FlashLoanRequest {
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: Some("broke".to_string()),
            })
            .await
            .is_err());
        assert_eq!(state.get_balance("broke").await, Some(1));
        assert_eq!(state.get_balance("system:lending:NUSA").await, Some(10_009));
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: "4000".to_string(),
            })
            .await
            .unwrap();

        let snap = lending.snapshot().await;
        assert_eq!(snap["v"], 1);
        assert_eq!(snap["liquidation_threshold"], 1.2);

        let lending2 = LendingProtocol::new(state.clone());
        lending2.restore(snap.clone()).await.unwrap();
        assert_eq!(lending2.snapshot().await, snap);
        let pool = lending2.get_pool("NUSA").await.unwrap();
        assert_eq!(pool.total_supplied, "10000");
        let pos = lending2.get_position("supplier").await.unwrap();
        assert_eq!(pos.collateral.get("NUSA").map(|s| s.as_str()), Some("4000"));

        // Restore fully replaces; bad snapshot rejected, state unchanged.
        let empty = LendingProtocol::new(state.clone()).snapshot().await;
        lending2.restore(empty).await.unwrap();
        assert_eq!(lending2.list_pools().await.count, 0);
        let before = lending.snapshot().await;
        assert!(lending.restore(json!({"v": 99})).await.is_err());
        assert_eq!(lending.snapshot().await, before);
    }

    #[tokio::test]
    async fn non_native_token_legs_and_oracle_gate() {
        let (state, lending) = setup().await;
        // DEMO token: supplier holds supply, borrower holds some.
        lending
            .tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("supplier".to_string()),
                name: "Demo".to_string(),
                symbol: "DEMO".to_string(),
                total_supply: 100_000,
                token_type: "ERC20".to_string(),
                decimals: None,
            })
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "DEMO".to_string(),
                collateral_factor: 0.75,
            })
            .await
            .unwrap();
        // Supply 10_000 DEMO: supplier -> lending escrow holder.
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "DEMO".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        let escrow_bal = lending
            .tokens
            .erc20_balance_amount("0xTOKEN_DEMO", "system:lending:DEMO")
            .await
            .unwrap();
        assert_eq!(escrow_bal, 10_000);
        // Supply beyond token balance fails, ledger unchanged.
        let before = lending.snapshot().await;
        assert!(lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "DEMO".to_string(),
                amount: "999999".to_string(),
            })
            .await
            .is_err());
        assert_eq!(lending.snapshot().await, before);
        // Unknown asset is rejected, not ledger-faked.
        lending
            .create_pool(CreatePoolRequest {
                asset: "NOPE".to_string(),
                collateral_factor: 0.5,
            })
            .await
            .unwrap();
        assert!(lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NOPE".to_string(),
                amount: "1".to_string(),
            })
            .await
            .is_err());
        let _ = state;
    }

    #[tokio::test]
    async fn borrow_fails_without_fresh_oracle_price() {
        let state = Arc::new(WorldState::new_in_memory());
        let lending = LendingProtocol::new(state.clone());
        lending
            .create_pool(CreatePoolRequest {
                asset: "NUSA".to_string(),
                collateral_factor: 0.75,
            })
            .await
            .unwrap();
        state.set_balance("supplier", 100_000).await;
        state.set_balance("borrower", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        // No oracle submission: borrow must fail safely (no 1:1).
        let err = lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: "100".to_string(),
            })
            .await
            .unwrap_err();
        assert!(err.contains("oracle"), "unexpected: {}", err);
    }

    /// Phase 6: DEMO token collateral is valued at the oracle DEMO
    /// price (not the old $1/raw-unit placeholder), and a missing
    /// DEMO price fails the borrow safely.
    #[tokio::test]
    async fn token_collateral_valued_via_oracle() {
        let (state, lending) = setup().await; // NUSA pool, NUSA oracle $1
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 1_000 * whole).await;
        lending
            .tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("supplier".to_string()),
                name: "Demo".to_string(),
                symbol: "DEMO".to_string(),
                total_supply: 100 * whole,
                token_type: "ERC20".to_string(),
                decimals: None,
            })
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "DEMO".to_string(),
                collateral_factor: 0.75,
            })
            .await
            .unwrap();
        // Borrower holds 10 DEMO; supplier supplies 100 NUSA liquidity.
        lending
            .tokens
            .transfer_asset("DEMO", "supplier", "borrower", 10 * whole)
            .await
            .unwrap();
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "DEMO".to_string(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap();

        // No DEMO oracle price yet: borrow fails naming DEMO (the old
        // $1/raw placeholder would have allowed an enormous borrow).
        let err = lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap_err();
        assert!(err.contains("DEMO"), "unexpected: {}", err);

        // DEMO oracle $2: collateral 10 DEMO = $20, borrow power $15.
        let now = crate::core::module_log::deterministic_now_secs();
        lending
            .oracle
            .restore(json!({"v":1,"submissions":{
                "NUSA":{"nusa1oracle":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{"nusa1oracle":{"price_usd":2.0,"timestamp":now}}
            }}))
            .await
            .unwrap();
        // $20 borrow exceeds $15 power.
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: (20 * whole).to_string(),
            })
            .await
            .is_err());
        // $10 borrow succeeds and pays out of escrow.
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(10 * whole));
        let pos = lending.get_position("borrower").await.unwrap();
        assert_eq!(pos.borrow_power, "15");
    }

    /// Phase 7: a 6-decimal token's collateral is valued with its own
    /// decimals (10_000_000 base units = 10 whole), not assumed 12
    /// (which would value it at ~$0.00002 and block the borrow).
    #[tokio::test]
    async fn six_decimal_token_collateral_valued_correctly() {
        let (state, lending) = setup().await; // NUSA pool, NUSA oracle $1
        let whole_nusa: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 1_000 * whole_nusa).await;
        lending
            .tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("supplier".to_string()),
                name: "Six".to_string(),
                symbol: "SIX".to_string(),
                total_supply: 100_000_000, // 100 whole at 6 decimals
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "SIX".to_string(),
                collateral_factor: 0.75,
            })
            .await
            .unwrap();
        lending
            .tokens
            .transfer_asset("SIX", "supplier", "borrower", 10_000_000)
            .await
            .unwrap();
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "NUSA".to_string(),
                amount: (100 * whole_nusa).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "SIX".to_string(),
                amount: "10000000".to_string(), // 10 whole SIX
            })
            .await
            .unwrap();
        let now = crate::core::module_log::deterministic_now_secs();
        lending
            .oracle
            .restore(json!({"v":1,"submissions":{
                "NUSA":{"nusa1oracle":{"price_usd":1.0,"timestamp":now}},
                "SIX":{"nusa1oracle":{"price_usd":2.0,"timestamp":now}}
            }}))
            .await
            .unwrap();
        // Collateral $20, borrow power $15: $20 borrow rejected, $10 ok.
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: (20 * whole_nusa).to_string(),
            })
            .await
            .is_err());
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "NUSA".to_string(),
                amount: (10 * whole_nusa).to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(10 * whole_nusa));
        let pos = lending.get_position("borrower").await.unwrap();
        assert_eq!(pos.borrow_power, "15");
    }
}
