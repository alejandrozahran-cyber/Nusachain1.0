//! DEX (constant-product AMM).
//!
//! Balance effects (phase 2 native, phase 5 non-native): every leg
//! moves a real balance through the per-pool escrow holder
//! `system:dex:{pool_id}`. The native leg (token string "NUSA",
//! case-insensitive) moves native balance via
//! `WorldState::transfer_balance`; a non-native leg moves ERC20
//! balance in the shared `TokenRegistry` (asset named by symbol, e.g.
//! "DEMO", or token address "0xTOKEN_DEMO" — see
//! `TokenRegistry::resolve_erc20`). Reserves are therefore backed by
//! the escrow holder's actual balances, observable via
//! `GET /token/balance/{token_address}/system:dex:{pool_id}`.
//! Insufficient balance on any leg fails the whole operation with
//! reserves/positions unchanged (completed legs are rolled back).
//! Legacy pools whose non-native reserves were created before phase 5
//! (unbacked ledger entries) will fail payouts until the escrow
//! holder is funded with that token — honestly, not silently.
//!
//! Decimals (phase 7): reserves, swap amounts and LP shares are raw
//! base units of each token; constant-product math on raw units is
//! decimals-agnostic (amount_out base units are exact whatever each
//! token's decimals are, and price *impact* is a ratio). Only
//! whole-unit *price/rate displays* need decimals, and those read
//! each token's registry decimals (native NUSA = 12 by definition);
//! for a legacy pool token missing from the registry the display
//! falls back to the raw ratio and reports `decimals: null` instead
//! of assuming a value.

use crate::core::WorldState;
use crate::rpc::token::TokenRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::collections::HashMap;

fn is_native(token: &str) -> bool {
    token.eq_ignore_ascii_case("NUSA")
}

fn escrow_account(pool_id: &str) -> String {
    format!("system:dex:{}", pool_id)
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

fn get_u128(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<u128, String> {
    obj.get(key)
        .ok_or_else(|| format!("snapshot missing field: {}", key))
        .and_then(parse_u128_value)
}

fn get_string(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("snapshot missing string field: {}", key))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiquidityPool {
    pub token_a: String,
    pub token_b: String,
    pub reserve_a: u128,
    pub reserve_b: u128,
    pub total_shares: u128,
    pub fee: u128, // 0.3% = 30 basis points
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LPPosition {
    pub pool_id: String,
    pub shares: u128,
    pub token_a_deposited: u128,
    pub token_b_deposited: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePoolRequest {
    pub token_a: String,
    pub token_b: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddLiquidityRequest {
    pub pool_id: String,
    pub provider: String,
    pub amount_a: u128,
    pub amount_b: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveLiquidityRequest {
    pub pool_id: String,
    pub provider: String,
    pub shares: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapRequest {
    pub pool_id: String,
    pub trader: String,
    pub token_in: String,
    pub amount_in: u128,
    pub min_amount_out: u128,
}

pub struct DEX {
    state: Arc<WorldState>,
    tokens: TokenRegistry,
    pools: Arc<RwLock<HashMap<String, LiquidityPool>>>,
    positions: Arc<RwLock<HashMap<String, Vec<LPPosition>>>>, // user -> positions
}

impl Clone for DEX {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            tokens: self.tokens.clone(),
            pools: self.pools.clone(),
            positions: self.positions.clone(),
        }
    }
}

impl DEX {
    /// Standalone DEX with its own empty token registry (tests).
    /// The RPC server uses [`DEX::with_tokens`] so non-native legs
    /// share the node's real TokenRegistry.
    pub fn new(state: Arc<WorldState>) -> Self {
        Self::with_tokens(state.clone(), TokenRegistry::new(state))
    }

    pub fn with_tokens(state: Arc<WorldState>, tokens: TokenRegistry) -> Self {
        Self {
            state,
            tokens,
            pools: Arc::new(RwLock::new(HashMap::new())),
            positions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Move one leg (`asset`, `amount`) `from` -> `to`: native via
    /// WorldState, non-native via TokenRegistry. Zero is a no-op.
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

    /// Move several legs atomically-ish: on failure, completed legs
    /// are reversed (best effort; a failed reversal is reported).
    async fn move_legs(&self, legs: &[(&str, &str, &str, u128)]) -> Result<(), String> {
        let mut done: Vec<(&str, &str, &str, u128)> = Vec::new();
        for &(asset, from, to, amount) in legs {
            if let Err(e) = self.move_leg(asset, from, to, amount).await {
                let mut notes = Vec::new();
                for &(a, f, t, amt) in done.iter().rev() {
                    match self.move_leg(a, t, f, amt).await {
                        Ok(()) => notes.push(format!("{} {} rolled back", amt, a)),
                        Err(re) => notes.push(format!("ROLLBACK FAILED {} {}: {}", amt, a, re)),
                    }
                }
                return Err(format!("{} ({})", e, notes.join("; ")));
            }
            done.push((asset, from, to, amount));
        }
        Ok(())
    }

    /// Serialize ALL internal state (pools + LP positions) as versioned
    /// JSON: `{"v":1,"pools":{pool_id:{...}},"positions":{user:[...]}}`
    /// with u128 values as decimal strings. Escrow balances live in
    /// WorldState accounts and are persisted with the accounts, not here.
    pub async fn snapshot(&self) -> serde_json::Value {
        let pools = self.pools.read().await;
        let positions = self.positions.read().await;
        let pools_json: serde_json::Map<String, serde_json::Value> = pools
            .iter()
            .map(|(id, pool)| {
                (
                    id.clone(),
                    json!({
                        "token_a": pool.token_a,
                        "token_b": pool.token_b,
                        "reserve_a": pool.reserve_a.to_string(),
                        "reserve_b": pool.reserve_b.to_string(),
                        "total_shares": pool.total_shares.to_string(),
                        "fee": pool.fee.to_string(),
                    }),
                )
            })
            .collect();
        let positions_json: serde_json::Map<String, serde_json::Value> = positions
            .iter()
            .map(|(user, list)| {
                (
                    user.clone(),
                    serde_json::Value::Array(
                        list.iter()
                            .map(|pos| {
                                json!({
                                    "pool_id": pos.pool_id,
                                    "shares": pos.shares.to_string(),
                                    "token_a_deposited": pos.token_a_deposited.to_string(),
                                    "token_b_deposited": pos.token_b_deposited.to_string(),
                                })
                            })
                            .collect(),
                    ),
                )
            })
            .collect();
        json!({ "v": 1, "pools": pools_json, "positions": positions_json })
    }

    /// Replace ALL internal state from a `snapshot()` value. Parses and
    /// validates everything before touching live state, so a bad snapshot
    /// leaves the DEX unchanged.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let obj = v.as_object().ok_or("DEX snapshot must be a JSON object")?;
        if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported DEX snapshot version".to_string());
        }
        let pools_obj = obj
            .get("pools")
            .and_then(|x| x.as_object())
            .ok_or("DEX snapshot missing 'pools' object")?;
        let mut pools = HashMap::new();
        for (pool_id, pool_v) in pools_obj {
            let pool_obj = pool_v
                .as_object()
                .ok_or_else(|| format!("DEX snapshot pool {} must be an object", pool_id))?;
            pools.insert(
                pool_id.clone(),
                LiquidityPool {
                    token_a: get_string(pool_obj, "token_a")?,
                    token_b: get_string(pool_obj, "token_b")?,
                    reserve_a: get_u128(pool_obj, "reserve_a")?,
                    reserve_b: get_u128(pool_obj, "reserve_b")?,
                    total_shares: get_u128(pool_obj, "total_shares")?,
                    fee: get_u128(pool_obj, "fee")?,
                },
            );
        }
        let positions_obj = obj
            .get("positions")
            .and_then(|x| x.as_object())
            .ok_or("DEX snapshot missing 'positions' object")?;
        let mut positions: HashMap<String, Vec<LPPosition>> = HashMap::new();
        for (user, list_v) in positions_obj {
            let list = list_v
                .as_array()
                .ok_or_else(|| format!("DEX snapshot positions for {} must be an array", user))?;
            let mut parsed = Vec::new();
            for pos_v in list {
                let pos_obj = pos_v
                    .as_object()
                    .ok_or("DEX snapshot position must be an object")?;
                parsed.push(LPPosition {
                    pool_id: get_string(pos_obj, "pool_id")?,
                    shares: get_u128(pos_obj, "shares")?,
                    token_a_deposited: get_u128(pos_obj, "token_a_deposited")?,
                    token_b_deposited: get_u128(pos_obj, "token_b_deposited")?,
                });
            }
            positions.insert(user.clone(), parsed);
        }
        // Fully parsed: swap in (lock order pools -> positions, as everywhere).
        let mut live_pools = self.pools.write().await;
        let mut live_positions = self.positions.write().await;
        *live_pools = pools;
        *live_positions = positions;
        Ok(())
    }

    fn integer_sqrt(value: u128) -> u128 {
        if value <= 1 {
            return value;
        }
        let mut x0 = value;
        let mut x1 = (x0 + 1) >> 1;
        while x1 < x0 {
            x0 = x1;
            x1 = (x1 + value / x1) >> 1;
        }
        x0
    }

    /// Create new liquidity pool
    pub async fn create_pool(&self, req: CreatePoolRequest) -> Result<serde_json::Value, String> {
        let pool_id = format!("{}-{}", req.token_a, req.token_b);
        
        let mut pools = self.pools.write().await;
        
        if pools.contains_key(&pool_id) {
            return Err(format!("Pool already exists: {}", pool_id));
        }
        
        let pool = LiquidityPool {
            token_a: req.token_a.clone(),
            token_b: req.token_b.clone(),
            reserve_a: 0,
            reserve_b: 0,
            total_shares: 0,
            fee: 30, // 0.3%
        };
        
        pools.insert(pool_id.clone(), pool);
        
        Ok(json!({
            "success": true,
            "pool_id": pool_id,
            "token_a": req.token_a,
            "token_b": req.token_b,
            "fee": "0.3%",
            "message": "Liquidity pool created successfully"
        }))
    }

    /// Add liquidity to pool.
    ///
    /// Both legs are debited from the provider into the pool escrow
    /// holder (`system:dex:{pool_id}`) before any ledger mutation —
    /// native via WorldState, non-native via TokenRegistry; if any
    /// debit fails (insufficient balance / unknown token) pool and
    /// positions are unchanged.
    pub async fn add_liquidity(&self, req: AddLiquidityRequest) -> Result<serde_json::Value, String> {
        if req.amount_a == 0 || req.amount_b == 0 {
            return Err("Amounts must be > 0".to_string());
        }

        let mut pools = self.pools.write().await;
        let pool = pools.get(&req.pool_id)
            .ok_or(format!("Pool not found: {}", req.pool_id))?;

        // Calculate shares (validate/compute before moving any balance)
        let shares = if pool.total_shares == 0 {
            // First liquidity provider
            Self::integer_sqrt(req.amount_a.saturating_mul(req.amount_b))
        } else {
            if pool.reserve_a == 0 || pool.reserve_b == 0 {
                return Err("Pool reserves are empty but shares exist".to_string());
            }
            // Subsequent providers
            let shares_a = req.amount_a.checked_mul(pool.total_shares)
                .ok_or("Overflow in calculation")? / pool.reserve_a;
            let shares_b = req.amount_b.checked_mul(pool.total_shares)
                .ok_or("Overflow in calculation")? / pool.reserve_b;
            std::cmp::min(shares_a, shares_b)
        };

        if shares == 0 {
            return Err("Liquidity too small to mint shares".to_string());
        }

        let native_debit = (if is_native(&pool.token_a) { req.amount_a } else { 0 })
            .checked_add(if is_native(&pool.token_b) { req.amount_b } else { 0 })
            .ok_or("Overflow in calculation")?;
        let token_a = pool.token_a.clone();
        let token_b = pool.token_b.clone();
        let escrow = escrow_account(&req.pool_id);
        // Pre-compute post-state so nothing after the transfer can fail.
        let new_reserve_a = pool.reserve_a.checked_add(req.amount_a).ok_or("Overflow in calculation")?;
        let new_reserve_b = pool.reserve_b.checked_add(req.amount_b).ok_or("Overflow in calculation")?;
        let new_total_shares = pool.total_shares.checked_add(shares).ok_or("Overflow in calculation")?;

        // Debit both legs first; on failure nothing has mutated.
        // The pools write lock is held across the transfers so the
        // reserves the shares were computed from cannot change.
        self.move_legs(&[
            (&token_a, &req.provider, &escrow, req.amount_a),
            (&token_b, &req.provider, &escrow, req.amount_b),
        ])
        .await
        .map_err(|e| format!("Liquidity debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let pool = pools.get_mut(&req.pool_id).unwrap();
        pool.reserve_a = new_reserve_a;
        pool.reserve_b = new_reserve_b;
        pool.total_shares = new_total_shares;
        drop(pools);

        // Track position
        let position = LPPosition {
            pool_id: req.pool_id.clone(),
            shares,
            token_a_deposited: req.amount_a,
            token_b_deposited: req.amount_b,
        };

        let mut positions = self.positions.write().await;
        positions.entry(req.provider.clone())
            .or_insert_with(Vec::new)
            .push(position);

        Ok(json!({
            "success": true,
            "pool_id": req.pool_id,
            "provider": req.provider,
            "amount_a": req.amount_a.to_string(),
            "amount_b": req.amount_b.to_string(),
            "shares_minted": shares.to_string(),
            "escrow": escrow,
            "native_debited": native_debit.to_string(),
            "message": "Liquidity added successfully"
        }))
    }

    /// Remove liquidity from pool.
    ///
    /// The provider must actually hold the shares being burned (checked
    /// against LP positions). Both legs are credited from the pool
    /// escrow holder to the provider before any ledger mutation; if
    /// the escrow cannot pay either leg, pool and positions are
    /// unchanged.
    pub async fn remove_liquidity(&self, req: RemoveLiquidityRequest) -> Result<serde_json::Value, String> {
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let pool = pools.get(&req.pool_id)
            .ok_or(format!("Pool not found: {}", req.pool_id))?;

        if req.shares == 0 || req.shares > pool.total_shares {
            return Err("Invalid shares amount".to_string());
        }

        // Provider must own these shares in this pool.
        let owned_shares: u128 = positions
            .get(&req.provider)
            .map(|list| {
                list.iter()
                    .filter(|pos| pos.pool_id == req.pool_id)
                    .map(|pos| pos.shares)
                    .sum()
            })
            .unwrap_or(0);
        if owned_shares < req.shares {
            return Err(format!(
                "Provider holds {} shares in this pool, cannot burn {}",
                owned_shares, req.shares
            ));
        }

        // Calculate amounts to return
        let amount_a = req.shares.checked_mul(pool.reserve_a)
            .ok_or("Overflow in calculation")? / pool.total_shares;
        let amount_b = req.shares.checked_mul(pool.reserve_b)
            .ok_or("Overflow in calculation")? / pool.total_shares;

        let native_credit = (if is_native(&pool.token_a) { amount_a } else { 0 })
            .checked_add(if is_native(&pool.token_b) { amount_b } else { 0 })
            .ok_or("Overflow in calculation")?;
        let token_a = pool.token_a.clone();
        let token_b = pool.token_b.clone();
        let escrow = escrow_account(&req.pool_id);

        // Pay both legs from escrow first; on failure nothing mutated.
        self.move_legs(&[
            (&token_a, &escrow, &req.provider, amount_a),
            (&token_b, &escrow, &req.provider, amount_b),
        ])
        .await
        .map_err(|e| format!("Liquidity payout failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let pool = pools.get_mut(&req.pool_id).unwrap();
        pool.reserve_a -= amount_a;
        pool.reserve_b -= amount_b;
        pool.total_shares -= req.shares;

        // Burn shares from the provider's positions (FIFO across entries),
        // reducing recorded deposits by the amounts returned.
        let mut remaining = req.shares;
        let mut remaining_a = amount_a;
        let mut remaining_b = amount_b;
        if let Some(list) = positions.get_mut(&req.provider) {
            for pos in list.iter_mut().filter(|pos| pos.pool_id == req.pool_id) {
                if remaining == 0 {
                    break;
                }
                let burn = std::cmp::min(pos.shares, remaining);
                pos.shares -= burn;
                remaining -= burn;
                let dec_a = std::cmp::min(pos.token_a_deposited, remaining_a);
                pos.token_a_deposited -= dec_a;
                remaining_a -= dec_a;
                let dec_b = std::cmp::min(pos.token_b_deposited, remaining_b);
                pos.token_b_deposited -= dec_b;
                remaining_b -= dec_b;
            }
            list.retain(|pos| pos.shares > 0);
        }

        Ok(json!({
            "success": true,
            "pool_id": req.pool_id,
            "provider": req.provider,
            "shares_burned": req.shares.to_string(),
            "amount_a_returned": amount_a.to_string(),
            "amount_b_returned": amount_b.to_string(),
            "escrow": escrow,
            "native_credited": native_credit.to_string(),
            "message": "Liquidity removed successfully"
        }))
    }

    /// Swap tokens.
    ///
    /// The trader is debited `amount_in` of `token_in` into the pool
    /// escrow holder and paid `amount_out` of `token_out` from it —
    /// native legs via WorldState, token legs via TokenRegistry.
    /// Both transfers happen before reserves mutate, and a failed
    /// payout refunds the debit, so a failed swap leaves balances and
    /// reserves unchanged (modulo a refund itself failing, reported).
    pub async fn swap(&self, req: SwapRequest) -> Result<serde_json::Value, String> {
        if req.amount_in == 0 {
            return Err("Amount in must be > 0".to_string());
        }

        let mut pools = self.pools.write().await;
        let pool = pools.get(&req.pool_id)
            .ok_or(format!("Pool not found: {}", req.pool_id))?;

        // Validate token (native identifier is case-insensitive)
        let token_in_is_a = if req.token_in == pool.token_a
            || (is_native(&req.token_in) && is_native(&pool.token_a))
        {
            true
        } else if req.token_in == pool.token_b
            || (is_native(&req.token_in) && is_native(&pool.token_b))
        {
            false
        } else {
            return Err(format!("Invalid token: {}", req.token_in));
        };

        let token_out = if token_in_is_a {
            pool.token_b.clone()
        } else {
            pool.token_a.clone()
        };

        let (reserve_in, reserve_out) = if token_in_is_a {
            (pool.reserve_a, pool.reserve_b)
        } else {
            (pool.reserve_b, pool.reserve_a)
        };

        if reserve_in == 0 || reserve_out == 0 {
            return Err("Pool has no liquidity".to_string());
        }

        // Apply fee (0.3%)
        let amount_in_with_fee = req.amount_in.checked_mul(10000 - pool.fee)
            .ok_or("Overflow in calculation")? / 10000;

        // Calculate output using constant product formula: x * y = k
        let numerator = reserve_out.checked_mul(amount_in_with_fee)
            .ok_or("Overflow in calculation")?;
        let denominator = reserve_in.checked_add(amount_in_with_fee)
            .ok_or("Overflow in calculation")?;

        let amount_out = numerator / denominator;

        if amount_out == 0 {
            return Err("Swap output is zero".to_string());
        }
        if amount_out >= reserve_out {
            return Err("Insufficient pool liquidity for swap".to_string());
        }

        // Check slippage protection
        if amount_out < req.min_amount_out {
            return Err(format!("Slippage too high. Expected: {}, Got: {}",
                req.min_amount_out, amount_out));
        }

        // Calculate price impact
        let price_before = reserve_out as f64 / reserve_in as f64;
        let price_after = (reserve_out - amount_out) as f64 / (reserve_in + req.amount_in) as f64;
        let price_impact = ((price_before - price_after) / price_before * 100.0).abs();

        // Pre-compute post-swap reserves so nothing after the transfers can fail.
        let (new_reserve_a, new_reserve_b) = if token_in_is_a {
            (
                pool.reserve_a.checked_add(req.amount_in).ok_or("Overflow in calculation")?,
                pool.reserve_b - amount_out,
            )
        } else {
            (
                pool.reserve_a - amount_out,
                pool.reserve_b.checked_add(req.amount_in).ok_or("Overflow in calculation")?,
            )
        };

        let escrow = escrow_account(&req.pool_id);
        let native_debit = if is_native(&req.token_in) { req.amount_in } else { 0 };
        let native_credit = if is_native(&token_out) { amount_out } else { 0 };

        // Move both legs first (pools lock held throughout, so the
        // reserves quoted above cannot change under us). move_legs
        // refunds the debit if the payout leg fails.
        self.move_legs(&[
            (&req.token_in, &req.trader, &escrow, req.amount_in),
            (&token_out, &escrow, &req.trader, amount_out),
        ])
        .await
        .map_err(|e| format!("Swap transfer failed: {}", e))?;

        // Mutate reserves (cannot fail from here on).
        let pool = pools.get_mut(&req.pool_id).unwrap();
        pool.reserve_a = new_reserve_a;
        pool.reserve_b = new_reserve_b;

        Ok(json!({
            "success": true,
            "pool_id": req.pool_id,
            "trader": req.trader,
            "token_in": req.token_in,
            "token_out": token_out,
            "amount_in": req.amount_in.to_string(),
            "amount_out": amount_out.to_string(),
            "price_impact": format!("{:.2}%", price_impact),
            "fee_paid": (req.amount_in - amount_in_with_fee).to_string(),
            "escrow": escrow,
            "native_debited": native_debit.to_string(),
            "native_credited": native_credit.to_string(),
            "token_debited": if is_native(&req.token_in) { "0".to_string() } else { req.amount_in.to_string() },
            "token_credited": if is_native(&token_out) { "0".to_string() } else { amount_out.to_string() },
            "message": "Swap executed successfully"
        }))
    }

    /// Get pool info
    pub async fn get_pool(&self, pool_id: String) -> Result<serde_json::Value, String> {
        let pools = self.pools.read().await;
        
        let pool = pools.get(&pool_id)
            .ok_or(format!("Pool not found: {}", pool_id))?;
        
        // Phase 7: whole-unit prices using each token's own decimals
        // (raw reserve ratio would be off by 10^(dec_a-dec_b)).
        let decimals_a = self.tokens.asset_decimals(&pool.token_a).await.ok();
        let decimals_b = self.tokens.asset_decimals(&pool.token_b).await.ok();
        let whole = |reserve: u128, decimals: Option<u8>| -> f64 {
            match decimals {
                Some(d) => reserve as f64 / crate::rpc::token::base_units_per_whole(d),
                None => reserve as f64,
            }
        };
        let whole_a = whole(pool.reserve_a, decimals_a);
        let whole_b = whole(pool.reserve_b, decimals_b);
        let price_a_to_b = if whole_a > 0.0 { whole_b / whole_a } else { 0.0 };
        let price_b_to_a = if whole_b > 0.0 { whole_a / whole_b } else { 0.0 };

        Ok(json!({
            "pool_id": pool_id,
            "token_a": pool.token_a,
            "token_b": pool.token_b,
            "token_a_decimals": decimals_a,
            "token_b_decimals": decimals_b,
            "reserve_a": pool.reserve_a.to_string(),
            "reserve_b": pool.reserve_b.to_string(),
            "total_shares": pool.total_shares.to_string(),
            "fee": "0.3%",
            "prices": {
                "token_a_to_b": price_a_to_b,
                "token_b_to_a": price_b_to_a
            }
        }))
    }

    /// List all pools
    pub async fn list_pools(&self) -> Result<serde_json::Value, String> {
        let pools = self.pools.read().await;
        
        let pool_list: Vec<serde_json::Value> = pools.iter().map(|(pool_id, pool)| {
            json!({
                "pool_id": pool_id,
                "token_a": pool.token_a,
                "token_b": pool.token_b,
                "reserve_a": pool.reserve_a.to_string(),
                "reserve_b": pool.reserve_b.to_string(),
                "total_shares": pool.total_shares.to_string()
            })
        }).collect();
        
        Ok(json!({
            "pools": pool_list,
            "count": pool_list.len()
        }))
    }

    /// Get user LP positions
    pub async fn get_positions(&self, user: String) -> Result<serde_json::Value, String> {
        let positions = self.positions.read().await;
        
        let user_positions = positions.get(&user)
            .map(|pos| {
                pos.iter().map(|p| json!({
                    "pool_id": p.pool_id,
                    "shares": p.shares.to_string(),
                    "token_a_deposited": p.token_a_deposited.to_string(),
                    "token_b_deposited": p.token_b_deposited.to_string()
                })).collect::<Vec<_>>()
            })
            .unwrap_or_default();
        
        Ok(json!({
            "user": user,
            "positions": user_positions,
            "count": user_positions.len()
        }))
    }

    /// Calculate swap output (preview, no execution)
    pub async fn quote_swap(&self, pool_id: String, token_in: String, amount_in: u128) -> Result<serde_json::Value, String> {
        let pools = self.pools.read().await;
        
        let pool = pools.get(&pool_id)
            .ok_or(format!("Pool not found: {}", pool_id))?;
        
        let (reserve_in, reserve_out, token_out) = if token_in == pool.token_a {
            (pool.reserve_a, pool.reserve_b, pool.token_b.clone())
        } else if token_in == pool.token_b {
            (pool.reserve_b, pool.reserve_a, pool.token_a.clone())
        } else {
            return Err("Invalid token".to_string());
        };
        
        let amount_in_with_fee = amount_in.checked_mul(10000 - pool.fee)
            .ok_or("Overflow in calculation")? / 10000;
        let numerator = reserve_out.checked_mul(amount_in_with_fee)
            .ok_or("Overflow in calculation")?;
        let denominator = reserve_in.checked_add(amount_in_with_fee)
            .ok_or("Overflow in calculation")?;
        if denominator == 0 {
            return Err("Pool has no liquidity".to_string());
        }
        let amount_out = numerator / denominator;
        
        let price_impact = if reserve_in > 0 {
            (amount_in as f64 / reserve_in as f64) * 100.0
        } else {
            0.0
        };
        
        Ok(json!({
            "pool_id": pool_id,
            "token_in": token_in,
            "token_out": token_out,
            "amount_in": amount_in.to_string(),
            "amount_out": amount_out.to_string(),
            "price_impact": format!("{:.2}%", price_impact),
            "fee": (amount_in - amount_in_with_fee).to_string(),
            // Whole units out per whole unit in (phase 7 decimals);
            // raw ratio only when a token is missing from the registry.
            "rate": ({
                let dec_in = self.tokens.asset_decimals(&token_in).await.ok();
                let dec_out = self.tokens.asset_decimals(&token_out).await.ok();
                match (dec_in, dec_out) {
                    (Some(di), Some(do_)) if amount_in > 0 => {
                        (amount_out as f64
                            / crate::rpc::token::base_units_per_whole(do_))
                            / (amount_in as f64
                                / crate::rpc::token::base_units_per_whole(di))
                    }
                    _ if amount_in > 0 => amount_out as f64 / amount_in as f64,
                    _ => 0.0,
                }
            })
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (Arc<WorldState>, DEX) {
        let state = Arc::new(WorldState::new_in_memory());
        let dex = DEX::new(state.clone());
        // Phase 5: non-native leg is a real token; provider/trader
        // need actual TOK balances.
        dex.tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("provider".to_string()),
                name: "Tok".to_string(),
                symbol: "TOK".to_string(),
                total_supply: 1_000_000,
                token_type: "ERC20".to_string(),
                decimals: None,
            })
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("TOK", "provider", "trader", 10_000)
            .await
            .unwrap();
        dex.create_pool(CreatePoolRequest {
            token_a: "NUSA".to_string(),
            token_b: "TOK".to_string(),
        })
        .await
        .unwrap();
        (state, dex)
    }

    #[tokio::test]
    async fn native_swap_moves_real_balances() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 10_000).await;
        state.set_balance("trader", 1_000).await;

        // Add 1000 NUSA / 1000 TOK: provider debited 1000 native into escrow.
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "NUSA-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 1_000,
            amount_b: 1_000,
        })
        .await
        .unwrap();
        assert_eq!(state.get_balance("provider").await, Some(9_000));
        assert_eq!(state.get_balance("system:dex:NUSA-TOK").await, Some(1_000));

        // Swap 100 NUSA -> TOK: trader debited, escrow grows.
        let out = dex
            .swap(SwapRequest {
                pool_id: "NUSA-TOK".to_string(),
                trader: "trader".to_string(),
                token_in: "nusa".to_string(), // native id is case-insensitive
                amount_in: 100,
                min_amount_out: 1,
            })
            .await
            .unwrap();
        assert_eq!(out["native_debited"], "100");
        assert_eq!(state.get_balance("trader").await, Some(900));
        assert_eq!(state.get_balance("system:dex:NUSA-TOK").await, Some(1_100));

        // Swap TOK -> NUSA: escrow pays trader the native leg.
        let back = dex
            .swap(SwapRequest {
                pool_id: "NUSA-TOK".to_string(),
                trader: "trader".to_string(),
                token_in: "TOK".to_string(),
                amount_in: 50,
                min_amount_out: 1,
            })
            .await
            .unwrap();
        let credited: u128 = back["native_credited"].as_str().unwrap().parse().unwrap();
        assert!(credited > 0);
        assert_eq!(state.get_balance("trader").await, Some(900 + credited));
        assert_eq!(
            state.get_balance("system:dex:NUSA-TOK").await,
            Some(1_100 - credited)
        );

        // Remove all liquidity: provider gets the remaining native leg.
        let pool = dex.get_pool("NUSA-TOK".to_string()).await.unwrap();
        let total_shares: u128 = pool["total_shares"].as_str().unwrap().parse().unwrap();
        let escrow_before = state.get_balance("system:dex:NUSA-TOK").await.unwrap();
        let removed = dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "NUSA-TOK".to_string(),
                provider: "provider".to_string(),
                shares: total_shares,
            })
            .await
            .unwrap();
        let paid: u128 = removed["native_credited"].as_str().unwrap().parse().unwrap();
        assert_eq!(paid, escrow_before);
        assert_eq!(state.get_balance("provider").await, Some(9_000 + paid));
        assert_eq!(state.get_balance("system:dex:NUSA-TOK").await, Some(0));
    }

    #[tokio::test]
    async fn insufficient_native_balance_leaves_state_unchanged() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 10_000).await;
        state.set_balance("poor", 10).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "NUSA-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 1_000,
            amount_b: 1_000,
        })
        .await
        .unwrap();
        let before = dex.snapshot().await;

        // Swap more NUSA than the trader has.
        let err = dex
            .swap(SwapRequest {
                pool_id: "NUSA-TOK".to_string(),
                trader: "poor".to_string(),
                token_in: "NUSA".to_string(),
                amount_in: 500,
                min_amount_out: 1,
            })
            .await
            .unwrap_err();
        assert!(err.contains("Insufficient"), "unexpected error: {}", err);

        // Add liquidity beyond balance.
        assert!(dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "NUSA-TOK".to_string(),
                provider: "poor".to_string(),
                amount_a: 500,
                amount_b: 500,
            })
            .await
            .is_err());

        // Removing shares you do not own must not drain the escrow.
        assert!(dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "NUSA-TOK".to_string(),
                provider: "poor".to_string(),
                shares: 1,
            })
            .await
            .is_err());

        assert_eq!(dex.snapshot().await, before);
        assert_eq!(state.get_balance("poor").await, Some(10));
        assert_eq!(state.get_balance("system:dex:NUSA-TOK").await, Some(1_000));
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 10_000).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "NUSA-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 1_000,
            amount_b: 2_000,
        })
        .await
        .unwrap();

        let snap = dex.snapshot().await;
        assert_eq!(snap["v"], 1);

        // Restore into a fresh DEX (sharing the same WorldState/escrow).
        let dex2 = DEX::new(state.clone());
        dex2.restore(snap.clone()).await.unwrap();
        assert_eq!(dex2.snapshot().await, snap);
        let pool = dex2.get_pool("NUSA-TOK".to_string()).await.unwrap();
        assert_eq!(pool["reserve_a"], "1000");
        assert_eq!(pool["reserve_b"], "2000");
        let positions = dex2.get_positions("provider".to_string()).await.unwrap();
        assert_eq!(positions["count"], 1);

        // Restore fully replaces: restoring an empty snapshot clears state.
        let empty = DEX::new(state.clone()).snapshot().await;
        dex2.restore(empty).await.unwrap();
        assert_eq!(dex2.list_pools().await.unwrap()["count"], 0);

        // Bad snapshot is rejected and leaves state unchanged.
        let before = dex.snapshot().await;
        assert!(dex.restore(json!({"v": 99})).await.is_err());
        assert_eq!(dex.snapshot().await, before);
    }

    /// Phase 7: pool of 12-decimal NUSA vs 6-decimal SIX. Whole-unit
    /// price must be 2 SIX per NUSA (raw reserve ratio would read
    /// 2e-6), and a swap of 10 whole NUSA pays ~19.9 whole SIX in
    /// raw base units.
    #[tokio::test]
    async fn six_decimal_pool_price_and_swap() {
        let state = Arc::new(WorldState::new_in_memory());
        let dex = DEX::new(state.clone());
        dex.tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("provider".to_string()),
                name: "Six".to_string(),
                symbol: "SIX".to_string(),
                total_supply: 10_000_000_000, // 10_000 whole at 6 decimals
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        dex.create_pool(CreatePoolRequest {
            token_a: "NUSA".to_string(),
            token_b: "SIX".to_string(),
        })
        .await
        .unwrap();
        state.set_balance("provider", 2_000_000_000_000_000).await;
        state.set_balance("trader", 100_000_000_000_000).await;
        // 1000 whole NUSA / 2000 whole SIX.
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "NUSA-SIX".to_string(),
            provider: "provider".to_string(),
            amount_a: 1_000_000_000_000_000,
            amount_b: 2_000_000_000,
        })
        .await
        .unwrap();
        let pool = dex.get_pool("NUSA-SIX".to_string()).await.unwrap();
        assert_eq!(pool["token_a_decimals"], 12);
        assert_eq!(pool["token_b_decimals"], 6);
        let price = pool["prices"]["token_a_to_b"].as_f64().unwrap();
        assert!((price - 2.0).abs() < 1e-12, "price {}", price);

        // Swap 10 whole NUSA -> SIX base units (~19.87 whole).
        let out = dex
            .swap(SwapRequest {
                pool_id: "NUSA-SIX".to_string(),
                trader: "trader".to_string(),
                token_in: "NUSA".to_string(),
                amount_in: 10_000_000_000_000,
                min_amount_out: 1,
            })
            .await
            .unwrap();
        let amount_out: u128 = out["amount_out"].as_str().unwrap().parse().unwrap();
        assert!(
            (19_000_000..20_000_000).contains(&amount_out),
            "amount_out {} base units",
            amount_out
        );
        assert_eq!(
            dex.tokens
                .erc20_balance_amount("0xTOKEN_SIX", "trader")
                .await
                .unwrap(),
            amount_out
        );
        // Quote rate is whole-unit (~1.98 SIX per NUSA), not raw.
        let quote = dex
            .quote_swap(
                "NUSA-SIX".to_string(),
                "NUSA".to_string(),
                10_000_000_000_000,
            )
            .await
            .unwrap();
        let rate = quote["rate"].as_f64().unwrap();
        assert!((1.9..2.0).contains(&rate), "rate {}", rate);
    }
}
