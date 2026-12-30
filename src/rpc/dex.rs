//! DEX (constant-product AMM).
//!
//! Balance effects (phase 2 native, phase 5 non-native): every leg
//! moves a real balance through the per-pool escrow holder
//! `system:dex:{pool_id}`. The native leg (token string "ZRAX",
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

use crate::core::WorldState;
use crate::rpc::token::TokenRegistry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

pub const MINIMUM_LIQUIDITY: u128 = 1_000;
pub const DEX_BURN_ADDRESS: &str = "system:dex:burn";
/// Default swap fee: 0.30% (30 bps).
pub const DEFAULT_FEE_BPS: u128 = 30;
/// Swap fee for stablecoin/stablecoin pairs (ZRAXD/USDC): 0.05% (5 bps).
pub const STABLE_PAIR_FEE_BPS: u128 = 5;

/// Bare upper-case symbol of an asset string (`0xTOKEN_USDC` -> `USDC`).
fn base_symbol(asset: &str) -> String {
    let a = asset.trim();
    a.strip_prefix("0xTOKEN_").unwrap_or(a).to_ascii_uppercase()
}

fn is_stable_symbol(sym: &str) -> bool {
    matches!(sym, "ZRAXD" | "USDC" | "USDT")
}

/// Fee (bps) for a pair: 0.05% when both legs are stablecoins
/// (ZRAXD/USDC), otherwise 0.30% (e.g. ZRAX/USDC).
pub fn pool_fee_bps(token_a: &str, token_b: &str) -> u128 {
    if is_stable_symbol(&base_symbol(token_a)) && is_stable_symbol(&base_symbol(token_b)) {
        STABLE_PAIR_FEE_BPS
    } else {
        DEFAULT_FEE_BPS
    }
}

/// Batch 33: canonical ordering for ALL pairs (was global
/// pairs only), so `B-A` and `A-B` can never split liquidity
/// into two pools. Global pairs keep their established order
/// (ZRAX-USDC, ZRAXD-USDC — existing pool ids unchanged);
/// every other pair sorts by base symbol. Asset strings are
/// normalized to base symbols (`0xTOKEN_USDC` -> `USDC`),
/// which the token registry resolves identically.
fn canonical_pair(token_a: &str, token_b: &str) -> (String, String) {
    let (a, b) = (base_symbol(token_a), base_symbol(token_b));
    let _is = |x: &str, y: &str| (a == x && b == y) || (a == y && b == x);
    // Batch 75: native/stable legs first (ZRAX-TOK, not
    // TOK-ZRAX) so pool ids keep the established shape after
    // the ZRAX rebrand changed alphabetical order.
    if a == "ZRAX" || b == "ZRAX" {
        let other = if a == "ZRAX" { b } else { a };
        ("ZRAX".to_string(), other)
    } else if a == "ZRAXD" || b == "ZRAXD" {
        let other = if a == "ZRAXD" { b } else { a };
        ("ZRAXD".to_string(), other)
    } else if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Batch 33: optional execution deadline (epoch seconds).
/// Compared against the deterministic execution clock, so
/// every validator accepts/rejects identically; an op that
/// sat in the mempool past its deadline fails instead of
/// executing at a stale price. `None` = no deadline (legacy).
fn check_deadline(deadline: Option<i64>) -> Result<(), String> {
    if let Some(d) = deadline {
        let now = crate::core::module_log::deterministic_now_secs();
        if now > d {
            return Err(format!(
                "Transaction deadline expired (deadline {}, now {})",
                d, now
            ));
        }
    }
    Ok(())
}

/// Human-readable percent for a fee in bps (30 -> "0.3%", 5 -> "0.05%").
/// Batch 45: integer formatting — the f64 form lost exactness
/// for a restored snapshot fee above 2^53 bps.
fn fee_percent_string(fee_bps: u128) -> String {
    let whole = fee_bps / 100;
    let frac = fee_bps % 100;
    if frac == 0 {
        format!("{}%", whole)
    } else if frac.is_multiple_of(10) {
        format!("{}.{}%", whole, frac / 10)
    } else {
        format!("{}.{:02}%", whole, frac)
    }
}

/// Batch 45: percent string from exact basis points
/// (1234 -> "12.34%"), same 2-decimal shape as before.
fn bps_percent_string(bps: u128) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

/// Global liquidity pairs bootstrapped by the operator.
pub const GLOBAL_POOL_PAIRS: [(&str, &str); 2] = [("ZRAX", "USDC"), ("ZRAXD", "USDC")];

fn is_native(token: &str) -> bool {
    token.eq_ignore_ascii_case("ZRAX")
}

fn escrow_account(pool_id: &str) -> String {
    format!("system:dex:{}", pool_id)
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

fn get_u128(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<u128, String> {
    obj.get(key)
        .ok_or_else(|| format!("snapshot missing field: {}", key))
        .and_then(parse_u128_value)
}

fn get_string(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<String, String> {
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
    /// Slippage guard (batch 54): reject if minted shares would
    /// be below this (pool ratio moved since the quote). 0 = none.
    #[serde(default)]
    pub min_shares: u128,
    #[serde(default)]
    pub deadline: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveLiquidityRequest {
    pub pool_id: String,
    pub provider: String,
    pub shares: u128,
    /// Slippage guards (batch 54): reject if either leg would
    /// return below its minimum. 0 = none.
    #[serde(default)]
    pub min_amount_a: u128,
    #[serde(default)]
    pub min_amount_b: u128,
    #[serde(default)]
    pub deadline: Option<i64>,
}

/// Batch 33: transfer LP shares between accounts (LP position
/// was previously locked to the provider forever).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferSharesRequest {
    pub pool_id: String,
    pub from: String,
    pub to: String,
    pub shares: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapRequest {
    pub pool_id: String,
    pub trader: String,
    pub token_in: String,
    pub amount_in: u128,
    pub min_amount_out: u128,
    #[serde(default)]
    pub deadline: Option<i64>,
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
        // Batch 59 restore invariants, validated before any
        // live state changes: a corrupt snapshot must not
        // create shares from nothing (position shares above
        // pool total_shares would drain escrow on remove),
        // point positions at nonexistent pools, or install
        // a same-token / >100%-fee pool.
        for (pool_id, pool) in &pools {
            if pool.token_a.is_empty()
                || pool.token_b.is_empty()
                || pool.token_a.eq_ignore_ascii_case(&pool.token_b)
                // Batch 65: alias forms of one asset ("TOK" vs
                // "0xTOKEN_TOK") are the same leg; create_pool
                // rejects them via base_symbol, and a restored
                // alias pair would double-count one escrow
                // balance against two reserves.
                || base_symbol(&pool.token_a) == base_symbol(&pool.token_b)
            {
                return Err(format!(
                    "DEX snapshot pool {} has invalid token pair {}/{}",
                    pool_id, pool.token_a, pool.token_b
                ));
            }
            if pool.fee > 10_000 {
                return Err(format!(
                    "DEX snapshot pool {} fee {} bps exceeds 100%",
                    pool_id, pool.fee
                ));
            }
        }
        let mut shares_by_pool: HashMap<&str, u128> = HashMap::new();
        for (user, list) in &positions {
            for pos in list {
                if !pools.contains_key(&pos.pool_id) {
                    return Err(format!(
                        "DEX snapshot position for {} references unknown pool {}",
                        user, pos.pool_id
                    ));
                }
                let entry = shares_by_pool.entry(pos.pool_id.as_str()).or_insert(0);
                *entry = entry
                    .checked_add(pos.shares)
                    .ok_or("DEX snapshot position shares overflow")?;
            }
        }
        for (pool_id, total) in &shares_by_pool {
            if *total > pools[*pool_id].total_shares {
                return Err(format!(
                    "DEX snapshot pool {} position shares {} exceed total_shares {}",
                    pool_id, total, pools[*pool_id].total_shares
                ));
            }
        }
        // Batch 65 escrow-vs-ledger coverage, checked here in
        // the public restore() before live state is touched.
        // Every production restore path (boot load_module_states,
        // speculative rollback restore_module_states_from_snapshots,
        // state-sync import via that same hook) restores the token
        // registry first and account balances are final or already
        // rolled back, exactly as batch 64 established for
        // bridge/stablecoin/lending. Unlike lending there is no
        // internal DEX restore path with a different order (no
        // flash-loan-style revert), so no restore_inner split is
        // needed. Obligation per pool leg is the reserve itself:
        // add/swap debit the full leg into `system:dex:{pool_id}`
        // before reserves move, remove/swap pay out of it before
        // reserves move, and the locked MINIMUM_LIQUIDITY shares
        // and every LP position are claims ON the reserves, not
        // obligations beyond them. No rounding tolerance: every
        // live leg moves the exact reserve delta, so escrow >=
        // reserve holds exactly (stray transfers into escrow only
        // raise the balance). A zero reserve needs no token to
        // exist yet (empty bootstrapped pool); a nonzero reserve
        // in an unknown token is phantom and fails closed.
        for (pool_id, pool) in &pools {
            let escrow = escrow_account(pool_id);
            for (asset, reserve) in [
                (pool.token_a.as_str(), pool.reserve_a),
                (pool.token_b.as_str(), pool.reserve_b),
            ] {
                if reserve == 0 {
                    continue;
                }
                let balance = if is_native(asset) {
                    self.state
                        .try_get_balance(&escrow)
                        .await
                        .map_err(|e| {
                            format!("DEX snapshot pool {} escrow unavailable: {}", pool_id, e)
                        })?
                        .unwrap_or(0)
                } else {
                    let addr = self.tokens.resolve_erc20(asset).await.map_err(|e| {
                        format!(
                            "DEX snapshot pool {} reserve asset {} escrow unavailable: {}",
                            pool_id, asset, e
                        )
                    })?;
                    self.tokens
                        .erc20_balance_amount(&addr, &escrow)
                        .await
                        .map_err(|e| {
                            format!(
                                "DEX snapshot pool {} reserve asset {} escrow unavailable: {}",
                                pool_id, asset, e
                            )
                        })?
                };
                if balance < reserve {
                    return Err(format!(
                        "DEX snapshot pool {} {} reserve {} exceeds escrow {} balance {} (phantom reserve rejected)",
                        pool_id, asset, reserve, escrow, balance
                    ));
                }
            }
        }
        // Fully parsed: swap in (lock order pools -> positions, as everywhere).
        let mut live_pools = self.pools.write().await;
        let mut live_positions = self.positions.write().await;
        *live_pools = pools;
        *live_positions = positions;
        Ok(())
    }

    #[inline]
    fn mul_u128_to_u256(a: u128, b: u128) -> (u128, u128) {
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
        (hi, lo)
    }

    fn mul_div_u128(a: u128, b: u128, denom: u128) -> Result<u128, String> {
        if denom == 0 {
            return Err("Division by zero in DEX calculation".to_string());
        }
        if a == 0 || b == 0 {
            return Ok(0);
        }
        if let Some(prod) = a.checked_mul(b) {
            return Ok(prod / denom);
        }
        let (hi, lo) = Self::mul_u128_to_u256(a, b);
        if hi >= denom {
            return Err("Overflow in 256-bit DEX calculation".to_string());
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

    fn integer_sqrt_u256(hi: u128, lo: u128) -> u128 {
        if hi == 0 && lo == 0 {
            return 0;
        }
        let mut low: u128 = 1;
        let mut high: u128 = if hi == 0 {
            lo.min(1u128 << 64)
        } else {
            u128::MAX
        };
        let mut ans: u128 = 1;
        while low <= high {
            let mid = low + ((high - low) >> 1);
            let (sq_hi, sq_lo) = Self::mul_u128_to_u256(mid, mid);
            match sq_hi.cmp(&hi).then_with(|| sq_lo.cmp(&lo)) {
                std::cmp::Ordering::Less | std::cmp::Ordering::Equal => {
                    ans = mid;
                    if mid == u128::MAX {
                        break;
                    }
                    low = mid + 1;
                }
                std::cmp::Ordering::Greater => {
                    high = mid - 1;
                }
            }
        }
        ans
    }

    fn swap_amount_out(
        amount_in: u128,
        reserve_in: u128,
        reserve_out: u128,
        fee_bps: u128,
    ) -> Result<(u128, u128), String> {
        let amount_in_with_fee =
            Self::mul_div_u128(amount_in, 10_000u128.saturating_sub(fee_bps), 10_000)?;
        let denominator = reserve_in
            .checked_add(amount_in_with_fee)
            .ok_or("Overflow in DEX swap denominator")?;
        if denominator == 0 {
            return Err("Pool has no liquidity".to_string());
        }
        let amount_out = Self::mul_div_u128(reserve_out, amount_in_with_fee, denominator)?;
        Ok((amount_out, amount_in_with_fee))
    }

    /// Batch 45: exact price impact in basis points,
    /// `1 - ((reserve_out-amount_out)/(reserve_in+amount_in))
    ///      / (reserve_out/reserve_in)`, computed with exact
    /// bounded integer arithmetic at any reserve magnitude. The old
    /// f64 form lost precision above 2^53 base units, and the
    /// quote path used a DIFFERENT formula
    /// (`amount_in/reserve_in`) than the swap path, so a quote
    /// could promise a materially different impact than the
    /// executed swap reported. Both paths now call this.
    fn price_impact_bps(
        reserve_in: u128,
        reserve_out: u128,
        amount_in: u128,
        amount_out: u128,
    ) -> u128 {
        if reserve_in == 0 || reserve_out == 0 || amount_out >= reserve_out {
            return 10_000;
        }
        let new_reserve_in = match reserve_in.checked_add(amount_in) {
            Some(v) => v,
            None => return 10_000,
        };
        // Multiplying two u128s and scaling by 10,000 requires up to
        // 270 bits. BigUint is bounded here by those fixed-width inputs;
        // avoid lossy carry handling at the u256 boundary.
        use num_bigint::BigUint;
        use num_traits::ToPrimitive;
        let numerator = BigUint::from(reserve_out - amount_out)
            * BigUint::from(reserve_in)
            * BigUint::from(10_000u32);
        let denominator = BigUint::from(new_reserve_in) * BigUint::from(reserve_out);
        let ratio_bps = (numerator / denominator).to_u128().unwrap_or(0);
        10_000u128.saturating_sub(ratio_bps.min(10_000))
    }

    /// Create new liquidity pool
    pub async fn create_pool(&self, req: CreatePoolRequest) -> Result<serde_json::Value, String> {
        let (token_a, token_b) = canonical_pair(&req.token_a, &req.token_b);
        // Restore already rejects an empty leg. Refuse that invalid
        // state before creation so a successful pool can be restored.
        if token_a.is_empty() || token_b.is_empty() {
            return Err("Pool token must not be empty".to_string());
        }
        if base_symbol(&token_a) == base_symbol(&token_b) {
            return Err("Pool tokens must differ".to_string());
        }
        let pool_id = format!("{}-{}", token_a, token_b);

        let mut pools = self.pools.write().await;

        if pools.contains_key(&pool_id) {
            return Err(format!("Pool already exists: {}", pool_id));
        }
        // Batch 33: a pre-canonicalization reversed pool from a
        // restored snapshot must not get a canonical twin.
        let reversed_id = format!("{}-{}", token_b, token_a);
        if pools.contains_key(&reversed_id) {
            return Err(format!(
                "Pool already exists as {} (legacy order); use that pool_id",
                reversed_id
            ));
        }

        let fee = pool_fee_bps(&token_a, &token_b);
        let pool = LiquidityPool {
            token_a: token_a.clone(),
            token_b: token_b.clone(),
            reserve_a: 0,
            reserve_b: 0,
            total_shares: 0,
            fee,
        };

        pools.insert(pool_id.clone(), pool);

        Ok(json!({
            "success": true,
            "pool_id": pool_id,
            "token_a": token_a,
            "token_b": token_b,
            "fee": fee_percent_string(fee),
            "fee_bps": fee.to_string(),
            "message": "Liquidity pool created successfully"
        }))
    }

    /// Operator-only: create the global liquidity pools `ZRAX-USDC`
    /// (0.30%) and `ZRAXD-USDC` (0.05%) if absent. Idempotent and
    /// liquidity-free: providers seed them via `add_liquidity`.
    pub async fn bootstrap_global_pools(
        &self,
        operator: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        crate::core::auth::require_operator(operator)?;
        let mut created = Vec::new();
        let mut existing = Vec::new();
        for (a, b) in GLOBAL_POOL_PAIRS {
            let pool_id = format!("{}-{}", a, b);
            let exists = self.pools.read().await.contains_key(&pool_id);
            if exists {
                existing.push(pool_id);
                continue;
            }
            self.create_pool(CreatePoolRequest {
                token_a: a.to_string(),
                token_b: b.to_string(),
            })
            .await?;
            created.push(pool_id);
        }
        Ok(json!({
            "success": true,
            "created": created,
            "existing": existing,
        }))
    }

    /// Add liquidity to pool.
    ///
    /// Both legs are debited from the provider into the pool escrow
    /// holder (`system:dex:{pool_id}`) before any ledger mutation —
    /// native via WorldState, non-native via TokenRegistry; if any
    /// debit fails (insufficient balance / unknown token) pool and
    /// positions are unchanged.
    pub async fn add_liquidity(
        &self,
        req: AddLiquidityRequest,
    ) -> Result<serde_json::Value, String> {
        check_deadline(req.deadline)?;
        if req.amount_a == 0 || req.amount_b == 0 {
            return Err("Amounts must be > 0".to_string());
        }

        let mut pools = self.pools.write().await;
        let pool = pools
            .get(&req.pool_id)
            .ok_or(format!("Pool not found: {}", req.pool_id))?;

        // Calculate shares and optimal deposit amounts using 256-bit math
        let is_first = pool.total_shares == 0;
        let (shares, used_a, used_b, locked_burn_shares) = if is_first {
            let (hi, lo) = Self::mul_u128_to_u256(req.amount_a, req.amount_b);
            let raw_shares = Self::integer_sqrt_u256(hi, lo);
            if raw_shares <= MINIMUM_LIQUIDITY {
                return Err(format!(
                    "Initial liquidity too small: must exceed MINIMUM_LIQUIDITY ({})",
                    MINIMUM_LIQUIDITY
                ));
            }
            (
                raw_shares - MINIMUM_LIQUIDITY,
                req.amount_a,
                req.amount_b,
                MINIMUM_LIQUIDITY,
            )
        } else {
            if pool.reserve_a == 0 || pool.reserve_b == 0 {
                return Err("Pool reserves are empty but shares exist".to_string());
            }
            // Optimal amounts matching current reserve ratio so callers are not
            // charged uncredited excess tokens.
            let b_optimal = Self::mul_div_u128(req.amount_a, pool.reserve_b, pool.reserve_a)?;
            let (opt_a, opt_b) = if b_optimal <= req.amount_b {
                if b_optimal == 0 {
                    return Err("Liquidity too small for current pool ratio".to_string());
                }
                (req.amount_a, b_optimal)
            } else {
                let a_optimal = Self::mul_div_u128(req.amount_b, pool.reserve_a, pool.reserve_b)?;
                if a_optimal == 0 || a_optimal > req.amount_a {
                    return Err("Liquidity too small for current pool ratio".to_string());
                }
                (a_optimal, req.amount_b)
            };
            let shares_a = Self::mul_div_u128(opt_a, pool.total_shares, pool.reserve_a)?;
            let shares_b = Self::mul_div_u128(opt_b, pool.total_shares, pool.reserve_b)?;
            (std::cmp::min(shares_a, shares_b), opt_a, opt_b, 0)
        };

        if shares == 0 {
            return Err("Liquidity too small to mint shares".to_string());
        }
        if shares < req.min_shares {
            return Err(format!(
                "Slippage too high: would mint {} shares, minimum {}",
                shares, req.min_shares
            ));
        }

        let native_debit = (if is_native(&pool.token_a) { used_a } else { 0 })
            .checked_add(if is_native(&pool.token_b) { used_b } else { 0 })
            .ok_or("Overflow in calculation")?;
        let token_a = pool.token_a.clone();
        let token_b = pool.token_b.clone();
        let escrow = escrow_account(&req.pool_id);
        // Pre-compute post-state so nothing after the transfer can fail.
        let new_reserve_a = pool
            .reserve_a
            .checked_add(used_a)
            .ok_or("Overflow in calculation")?;
        let new_reserve_b = pool
            .reserve_b
            .checked_add(used_b)
            .ok_or("Overflow in calculation")?;
        let added_total_shares = shares
            .checked_add(locked_burn_shares)
            .ok_or("Overflow in calculation")?;
        let new_total_shares = pool
            .total_shares
            .checked_add(added_total_shares)
            .ok_or("Overflow in calculation")?;

        // Pre-validate the merged position BEFORE debiting, so
        // nothing after the transfer can fail (batch 54). Lock
        // order pools -> positions, as in remove_liquidity.
        let mut positions = self.positions.write().await;
        if let Some(existing) = positions
            .get(&req.provider)
            .and_then(|list| list.iter().find(|pos| pos.pool_id == req.pool_id))
        {
            existing
                .shares
                .checked_add(shares)
                .ok_or("Overflow in calculation")?;
            existing
                .token_a_deposited
                .checked_add(used_a)
                .ok_or("Overflow in calculation")?;
            existing
                .token_b_deposited
                .checked_add(used_b)
                .ok_or("Overflow in calculation")?;
        }

        // Debit both legs (only optimal amounts) first; on failure nothing has mutated.
        self.move_legs(&[
            (&token_a, &req.provider, &escrow, used_a),
            (&token_b, &req.provider, &escrow, used_b),
        ])
        .await
        .map_err(|e| format!("Liquidity debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let pool = pools.get_mut(&req.pool_id).unwrap();
        pool.reserve_a = new_reserve_a;
        pool.reserve_b = new_reserve_b;
        pool.total_shares = new_total_shares;
        drop(pools);

        // Track position (and locked MINIMUM_LIQUIDITY on first deposit)
        let position = LPPosition {
            pool_id: req.pool_id.clone(),
            shares,
            token_a_deposited: used_a,
            token_b_deposited: used_b,
        };

        if locked_burn_shares > 0 {
            positions
                .entry(DEX_BURN_ADDRESS.to_string())
                .or_insert_with(Vec::new)
                .push(LPPosition {
                    pool_id: req.pool_id.clone(),
                    shares: locked_burn_shares,
                    token_a_deposited: 0,
                    token_b_deposited: 0,
                });
        }
        // Merge into the provider's existing position in this
        // pool (batch 54): one entry per (provider, pool) instead
        // of an unbounded Vec push per deposit.
        let list = positions
            .entry(req.provider.clone())
            .or_insert_with(Vec::new);
        if let Some(existing) = list.iter_mut().find(|pos| pos.pool_id == position.pool_id) {
            existing.shares = existing
                .shares
                .checked_add(position.shares)
                .ok_or("Overflow in calculation")?;
            existing.token_a_deposited = existing
                .token_a_deposited
                .checked_add(position.token_a_deposited)
                .ok_or("Overflow in calculation")?;
            existing.token_b_deposited = existing
                .token_b_deposited
                .checked_add(position.token_b_deposited)
                .ok_or("Overflow in calculation")?;
        } else {
            list.push(position);
        }

        Ok(json!({
            "success": true,
            "pool_id": req.pool_id,
            "provider": req.provider,
            "amount_a": used_a.to_string(),
            "amount_b": used_b.to_string(),
            "shares_minted": shares.to_string(),
            "minimum_liquidity_locked": locked_burn_shares.to_string(),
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
    pub async fn remove_liquidity(
        &self,
        req: RemoveLiquidityRequest,
    ) -> Result<serde_json::Value, String> {
        check_deadline(req.deadline)?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let pool = pools
            .get(&req.pool_id)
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
                    .try_fold(0u128, |acc, pos| acc.checked_add(pos.shares))
            })
            .unwrap_or(Some(0))
            .ok_or("Overflow in calculation")?;
        if owned_shares < req.shares {
            return Err(format!(
                "Provider holds {} shares in this pool, cannot burn {}",
                owned_shares, req.shares
            ));
        }

        // Calculate amounts to return via 256-bit math
        let amount_a = Self::mul_div_u128(req.shares, pool.reserve_a, pool.total_shares)?;
        let amount_b = Self::mul_div_u128(req.shares, pool.reserve_b, pool.total_shares)?;
        if amount_a < req.min_amount_a || amount_b < req.min_amount_b {
            return Err(format!(
                "Slippage too high: would return {}/{} , minimum {}/{}",
                amount_a, amount_b, req.min_amount_a, req.min_amount_b
            ));
        }
        if amount_a == 0 && amount_b == 0 {
            return Err("Shares too small to return any liquidity".to_string());
        }

        let native_credit = (if is_native(&pool.token_a) {
            amount_a
        } else {
            0
        })
        .checked_add(if is_native(&pool.token_b) {
            amount_b
        } else {
            0
        })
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

    /// Batch 33: transfer LP shares to another account.
    /// Shares move FIFO across the sender's positions in this
    /// pool; recorded deposits move proportionally per entry
    /// so the recipient's position accounting stays sane.
    /// The burn address's locked MINIMUM_LIQUIDITY can never
    /// be transferred (it is not a real account and no signer
    /// can act for it — actor binding ties `from` to signer).
    pub async fn transfer_shares(
        &self,
        req: TransferSharesRequest,
    ) -> Result<serde_json::Value, String> {
        if req.shares == 0 {
            return Err("Shares must be > 0".to_string());
        }
        if req.from == req.to {
            return Err("Cannot transfer shares to self".to_string());
        }
        if req.from == DEX_BURN_ADDRESS || req.to == DEX_BURN_ADDRESS {
            return Err("Locked minimum liquidity cannot be transferred".to_string());
        }
        let pools = self.pools.read().await;
        if !pools.contains_key(&req.pool_id) {
            return Err(format!("Pool not found: {}", req.pool_id));
        }
        drop(pools);
        let mut positions = self.positions.write().await;
        let owned: u128 = positions
            .get(&req.from)
            .map(|list| {
                list.iter()
                    .filter(|pos| pos.pool_id == req.pool_id)
                    .try_fold(0u128, |acc, pos| acc.checked_add(pos.shares))
            })
            .unwrap_or(Some(0))
            .ok_or("Overflow in calculation")?;
        if owned < req.shares {
            return Err(format!(
                "Account holds {} shares in this pool, cannot transfer {}",
                owned, req.shares
            ));
        }
        let mut remaining = req.shares;
        let mut moved: Vec<LPPosition> = Vec::new();
        if let Some(list) = positions.get_mut(&req.from) {
            for pos in list.iter_mut().filter(|pos| pos.pool_id == req.pool_id) {
                if remaining == 0 {
                    break;
                }
                let take = std::cmp::min(pos.shares, remaining);
                // Proportional deposit accounting (floor; the
                // remainder stays with the sender entry).
                // 256-bit mul_div (batch 54): the plain
                // `deposited * take` overflows u128 for large
                // positions (panic in debug, wrap in release).
                let dep_a = if pos.shares > 0 {
                    Self::mul_div_u128(pos.token_a_deposited, take, pos.shares)?
                } else {
                    0
                };
                let dep_b = if pos.shares > 0 {
                    Self::mul_div_u128(pos.token_b_deposited, take, pos.shares)?
                } else {
                    0
                };
                pos.shares -= take;
                pos.token_a_deposited -= dep_a;
                pos.token_b_deposited -= dep_b;
                remaining -= take;
                moved.push(LPPosition {
                    pool_id: req.pool_id.clone(),
                    shares: take,
                    token_a_deposited: dep_a,
                    token_b_deposited: dep_b,
                });
            }
            list.retain(|pos| pos.shares > 0);
        }
        positions
            .entry(req.to.clone())
            .or_insert_with(Vec::new)
            .extend(moved);
        Ok(json!({
            "success": true,
            "pool_id": req.pool_id,
            "from": req.from,
            "to": req.to,
            "shares": req.shares.to_string(),
            "message": "LP shares transferred"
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
        check_deadline(req.deadline)?;
        if req.amount_in == 0 {
            return Err("Amount in must be > 0".to_string());
        }

        let mut pools = self.pools.write().await;
        let pool = pools
            .get(&req.pool_id)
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

        // Apply fee (0.3%) and compute constant-product output in 256-bit precision
        let (amount_out, amount_in_with_fee) =
            Self::swap_amount_out(req.amount_in, reserve_in, reserve_out, pool.fee)?;

        if amount_out == 0 {
            return Err("Swap output is zero".to_string());
        }
        if amount_out >= reserve_out {
            return Err("Insufficient pool liquidity for swap".to_string());
        }

        // Check slippage protection
        if amount_out < req.min_amount_out {
            return Err(format!(
                "Slippage too high. Expected: {}, Got: {}",
                req.min_amount_out, amount_out
            ));
        }

        // Pre-compute post-swap reserves first so unchecked addition cannot panic.
        let (new_reserve_a, new_reserve_b) = if token_in_is_a {
            (
                pool.reserve_a
                    .checked_add(req.amount_in)
                    .ok_or("Overflow in calculation")?,
                pool.reserve_b - amount_out,
            )
        } else {
            (
                pool.reserve_a - amount_out,
                pool.reserve_b
                    .checked_add(req.amount_in)
                    .ok_or("Overflow in calculation")?,
            )
        };

        // Batch 45: exact integer price impact (bps), shared
        // with the quote path so quote == execution report.
        let price_impact_bps =
            Self::price_impact_bps(reserve_in, reserve_out, req.amount_in, amount_out);

        let escrow = escrow_account(&req.pool_id);
        let native_debit = if is_native(&req.token_in) {
            req.amount_in
        } else {
            0
        };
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
            "price_impact": bps_percent_string(price_impact_bps),
            "price_impact_bps": price_impact_bps.to_string(),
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

        let pool = pools
            .get(&pool_id)
            .ok_or(format!("Pool not found: {}", pool_id))?;

        let dec_a = self.tokens.asset_decimals_or_default(&pool.token_a).await;
        let dec_b = self.tokens.asset_decimals_or_default(&pool.token_b).await;
        let whole_a = pool.reserve_a as f64 / TokenRegistry::scale_factor(dec_a);
        let whole_b = pool.reserve_b as f64 / TokenRegistry::scale_factor(dec_b);

        let price_a_to_b = if whole_a > 0.0 {
            whole_b / whole_a
        } else {
            0.0
        };

        let price_b_to_a = if whole_b > 0.0 {
            whole_a / whole_b
        } else {
            0.0
        };

        Ok(json!({
            "pool_id": pool_id,
            "token_a": pool.token_a,
            "token_b": pool.token_b,
            "decimals_a": dec_a,
            "decimals_b": dec_b,
            "reserve_a": pool.reserve_a.to_string(),
            "reserve_b": pool.reserve_b.to_string(),
            "total_shares": pool.total_shares.to_string(),
            "fee": fee_percent_string(pool.fee),
            "fee_bps": pool.fee.to_string(),
            "prices": {
                "token_a_to_b": price_a_to_b,
                "token_b_to_a": price_b_to_a
            }
        }))
    }

    /// List all pools
    pub async fn list_pools(&self) -> Result<serde_json::Value, String> {
        let pools = self.pools.read().await;

        let pool_list: Vec<serde_json::Value> = pools
            .iter()
            .map(|(pool_id, pool)| {
                json!({
                    "pool_id": pool_id,
                    "token_a": pool.token_a,
                    "token_b": pool.token_b,
                    "reserve_a": pool.reserve_a.to_string(),
                    "reserve_b": pool.reserve_b.to_string(),
                    "total_shares": pool.total_shares.to_string()
                })
            })
            .collect();

        Ok(json!({
            "pools": pool_list,
            "count": pool_list.len()
        }))
    }

    /// Get user LP positions
    pub async fn get_positions(&self, user: String) -> Result<serde_json::Value, String> {
        let positions = self.positions.read().await;

        let user_positions = positions
            .get(&user)
            .map(|pos| {
                pos.iter()
                    .map(|p| {
                        json!({
                            "pool_id": p.pool_id,
                            "shares": p.shares.to_string(),
                            "token_a_deposited": p.token_a_deposited.to_string(),
                            "token_b_deposited": p.token_b_deposited.to_string()
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Ok(json!({
            "user": user,
            "positions": user_positions,
            "count": user_positions.len()
        }))
    }

    /// Calculate swap output (preview, no execution)
    pub async fn quote_swap(
        &self,
        pool_id: String,
        token_in: String,
        amount_in: u128,
    ) -> Result<serde_json::Value, String> {
        let pools = self.pools.read().await;

        let pool = pools
            .get(&pool_id)
            .ok_or(format!("Pool not found: {}", pool_id))?;

        let (reserve_in, reserve_out, token_out) = if token_in == pool.token_a {
            (pool.reserve_a, pool.reserve_b, pool.token_b.clone())
        } else if token_in == pool.token_b {
            (pool.reserve_b, pool.reserve_a, pool.token_a.clone())
        } else {
            return Err("Invalid token".to_string());
        };

        let (amount_out, amount_in_with_fee) =
            Self::swap_amount_out(amount_in, reserve_in, reserve_out, pool.fee)?;

        // Batch 45: same exact formula as execution (was
        // amount_in/reserve_in, a different and larger number).
        let price_impact_bps =
            Self::price_impact_bps(reserve_in, reserve_out, amount_in, amount_out);

        let dec_in = self.tokens.asset_decimals_or_default(&token_in).await;
        let dec_out = self.tokens.asset_decimals_or_default(&token_out).await;
        let whole_in = amount_in as f64 / TokenRegistry::scale_factor(dec_in);
        let whole_out = amount_out as f64 / TokenRegistry::scale_factor(dec_out);

        Ok(json!({
            "pool_id": pool_id,
            "token_in": token_in,
            "token_out": token_out,
            "decimals_in": dec_in,
            "decimals_out": dec_out,
            "amount_in": amount_in.to_string(),
            "amount_out": amount_out.to_string(),
            "price_impact": bps_percent_string(price_impact_bps),
            "price_impact_bps": price_impact_bps.to_string(),
            "fee": (amount_in - amount_in_with_fee).to_string(),
            "rate": if whole_in > 0.0 { whole_out / whole_in } else { 0.0 }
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
            token_a: "ZRAX".to_string(),
            token_b: "TOK".to_string(),
        })
        .await
        .unwrap();
        (state, dex)
    }

    #[tokio::test]
    async fn empty_normalized_pool_legs_are_refused_without_mutation() {
        let (state, dex) = setup().await;
        let before = dex.snapshot().await;
        for empty in ["", "  ", "0xTOKEN_", " 0xTOKEN_ "] {
            for (a, b) in [(empty, "TOK"), ("TOK", empty)] {
                let error = dex
                    .create_pool(CreatePoolRequest {
                        token_a: a.into(),
                        token_b: b.into(),
                    })
                    .await
                    .unwrap_err();
                assert!(error.contains("Pool token must not be empty"), "{error}");
                assert_eq!(dex.snapshot().await, before);
            }
        }
        let restored = DEX::with_tokens(state, dex.tokens.clone());
        restored.restore(before.clone()).await.unwrap();
        assert_eq!(restored.snapshot().await, before);
    }

    #[tokio::test]
    async fn native_swap_moves_real_balances() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 20_000).await;
        state.set_balance("trader", 1_000).await;

        // Add 10_000 ZRAX / 10_000 TOK: provider debited 10_000 native into escrow
        // (1_000 shares locked as MINIMUM_LIQUIDITY, 9_000 minted to provider).
        let added = dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                amount_a: 10_000,
                amount_b: 10_000,
                deadline: None,
                min_shares: 0,
            })
            .await
            .unwrap();
        let provider_shares: u128 = added["shares_minted"].as_str().unwrap().parse().unwrap();
        assert_eq!(provider_shares, 9_000);
        assert_eq!(state.get_balance("provider").await, Some(10_000));
        assert_eq!(state.get_balance("system:dex:ZRAX-TOK").await, Some(10_000));

        // Swap 100 ZRAX -> TOK: trader debited, escrow grows.
        let out = dex
            .swap(SwapRequest {
                pool_id: "ZRAX-TOK".to_string(),
                trader: "trader".to_string(),
                token_in: "zrax".to_string(), // native id is case-insensitive
                amount_in: 100,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(out["native_debited"], "100");
        assert_eq!(state.get_balance("trader").await, Some(900));
        assert_eq!(state.get_balance("system:dex:ZRAX-TOK").await, Some(10_100));

        // Swap TOK -> ZRAX: escrow pays trader the native leg.
        let back = dex
            .swap(SwapRequest {
                pool_id: "ZRAX-TOK".to_string(),
                trader: "trader".to_string(),
                token_in: "TOK".to_string(),
                amount_in: 50,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap();
        let credited: u128 = back["native_credited"].as_str().unwrap().parse().unwrap();
        assert!(credited > 0);
        assert_eq!(state.get_balance("trader").await, Some(900 + credited));
        assert_eq!(
            state.get_balance("system:dex:ZRAX-TOK").await,
            Some(10_100 - credited)
        );

        // Remove all provider shares: provider receives their proportional share
        // while MINIMUM_LIQUIDITY (10% of pool) stays permanently locked in escrow.
        let escrow_before = state.get_balance("system:dex:ZRAX-TOK").await.unwrap();
        let removed = dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                shares: provider_shares,
                deadline: None,
                min_amount_a: 0,
                min_amount_b: 0,
            })
            .await
            .unwrap();
        let paid: u128 = removed["native_credited"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(paid, escrow_before * 9 / 10);
        assert_eq!(state.get_balance("provider").await, Some(10_000 + paid));
        assert_eq!(
            state.get_balance("system:dex:ZRAX-TOK").await,
            Some(escrow_before - paid)
        );
    }

    #[tokio::test]
    async fn insufficient_native_balance_leaves_state_unchanged() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 20_000).await;
        state.set_balance("poor", 10).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAX-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 10_000,
            amount_b: 10_000,
            deadline: None,
            min_shares: 0,
        })
        .await
        .unwrap();
        let before = dex.snapshot().await;

        // Swap more ZRAX than the trader has.
        let err = dex
            .swap(SwapRequest {
                pool_id: "ZRAX-TOK".to_string(),
                trader: "poor".to_string(),
                token_in: "ZRAX".to_string(),
                amount_in: 500,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap_err();
        assert!(err.contains("Insufficient"), "unexpected error: {}", err);

        // Add liquidity beyond balance.
        assert!(dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "poor".to_string(),
                amount_a: 500,
                amount_b: 500,
                deadline: None,
                min_shares: 0,
            })
            .await
            .is_err());

        // Removing shares you do not own must not drain the escrow.
        assert!(dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "poor".to_string(),
                shares: 1,
                deadline: None,
                min_amount_a: 0,
                min_amount_b: 0,
            })
            .await
            .is_err());

        assert_eq!(dex.snapshot().await, before);
        assert_eq!(state.get_balance("poor").await, Some(10));
        assert_eq!(state.get_balance("system:dex:ZRAX-TOK").await, Some(10_000));
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 10_000).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAX-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 1_000,
            amount_b: 2_000,
            deadline: None,
            min_shares: 0,
        })
        .await
        .unwrap();

        let snap = dex.snapshot().await;
        assert_eq!(snap["v"], 1);

        // Restore into a fresh DEX sharing the same WorldState
        // AND token registry (batch 65: escrow coverage is
        // checked against the real ledger, so a fresh registry
        // without the TOK escrow balance is a phantom restore).
        let dex2 = DEX::with_tokens(state.clone(), dex.tokens.clone());
        dex2.restore(snap.clone()).await.unwrap();
        assert_eq!(dex2.snapshot().await, snap);
        let pool = dex2.get_pool("ZRAX-TOK".to_string()).await.unwrap();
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

    #[tokio::test]
    async fn dex_pool_respects_dynamic_token_decimals() {
        let state = Arc::new(WorldState::new_in_memory());
        let dex = DEX::new(state);
        let usdc_whole = TokenRegistry::unit_scale_u128(6);
        let weth_whole = TokenRegistry::unit_scale_u128(18);

        dex.tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp".to_string()),
                name: "USD Coin".to_string(),
                symbol: "USDC".to_string(),
                total_supply: 100_000 * usdc_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        dex.tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp".to_string()),
                name: "Wrapped Ether".to_string(),
                symbol: "WETH".to_string(),
                total_supply: 50 * weth_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(18),
            })
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("USDC", "lp", "trader", 2_000 * usdc_whole)
            .await
            .unwrap();

        dex.create_pool(CreatePoolRequest {
            token_a: "WETH".to_string(),
            token_b: "USDC".to_string(),
        })
        .await
        .unwrap();

        // Pool: 10 WETH (18 dec) / 20,000 USDC (6 dec) -> 1 WETH = 2000 USDC.
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "USDC-WETH".to_string(),
            provider: "lp".to_string(),
            amount_a: 20_000 * usdc_whole,
            amount_b: 10 * weth_whole,
            deadline: None,
            min_shares: 0,
        })
        .await
        .unwrap();

        let pool = dex.get_pool("USDC-WETH".to_string()).await.unwrap();
        assert_eq!(pool["decimals_a"], json!(6));
        assert_eq!(pool["decimals_b"], json!(18));
        let p_a_to_b = pool["prices"]["token_a_to_b"].as_f64().unwrap();
        assert!((p_a_to_b - 0.0005).abs() < 1e-9);

        // Quote swapping 2000 USDC -> WETH (~0.9066 WETH after fee + price impact).
        let quote = dex
            .quote_swap(
                "USDC-WETH".to_string(),
                "USDC".to_string(),
                2_000 * usdc_whole,
            )
            .await
            .unwrap();
        assert_eq!(quote["decimals_in"], json!(6));
        assert_eq!(quote["decimals_out"], json!(18));
        let out_raw: u128 = quote["amount_out"].as_str().unwrap().parse().unwrap();
        assert!(out_raw > 900_000_000_000_000_000 && out_raw < weth_whole);

        // Execute swap and verify real base-unit balances.
        dex.swap(SwapRequest {
            pool_id: "USDC-WETH".to_string(),
            trader: "trader".to_string(),
            token_in: "USDC".to_string(),
            amount_in: 2_000 * usdc_whole,
            min_amount_out: 1,
            deadline: None,
        })
        .await
        .unwrap();
        assert_eq!(
            dex.tokens
                .erc20_balance_amount("0xTOKEN_WETH", "trader")
                .await
                .unwrap(),
            out_raw
        );
        assert_eq!(
            dex.tokens
                .erc20_balance_amount("0xTOKEN_USDC", "trader")
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn c3_8_and_c3_9_minimum_liquidity_optimal_deposit_and_256bit_math() {
        let state = Arc::new(WorldState::new_in_memory());
        let dex = DEX::new(state);
        let weth_whole = TokenRegistry::unit_scale_u128(18);
        let dai_whole = TokenRegistry::unit_scale_u128(18);

        // 100_000 WETH and 100_000 DAI (products exceed u128::MAX: 10^23 * 10^23 = 10^46).
        dex.tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp1".to_string()),
                name: "Wrapped Ether".to_string(),
                symbol: "WETH".to_string(),
                total_supply: 200_000 * weth_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(18),
            })
            .await
            .unwrap();
        dex.tokens
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp1".to_string()),
                name: "Dai".to_string(),
                symbol: "DAI".to_string(),
                total_supply: 200_000 * dai_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(18),
            })
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("WETH", "lp1", "lp2", 20_000 * weth_whole)
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("DAI", "lp1", "lp2", 50_000 * dai_whole)
            .await
            .unwrap();

        dex.create_pool(CreatePoolRequest {
            token_a: "WETH".to_string(),
            token_b: "DAI".to_string(),
        })
        .await
        .unwrap();

        // Tiny 1_000/1_000 initial deposit rejected (<= MINIMUM_LIQUIDITY).
        assert!(dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "DAI-WETH".to_string(),
                provider: "lp2".to_string(),
                amount_a: 1_000,
                amount_b: 1_000,
                deadline: None,
                min_shares: 0,
            })
            .await
            .is_err());

        // Large 18-decimal initial deposit (product 10^46 > u128::MAX): exact 256-bit sqrt.
        let added1 = dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "DAI-WETH".to_string(),
                provider: "lp1".to_string(),
                amount_a: 100_000 * weth_whole,
                amount_b: 100_000 * dai_whole,
                deadline: None,
                min_shares: 0,
            })
            .await
            .unwrap();
        assert_eq!(
            added1["shares_minted"],
            (100_000 * weth_whole - MINIMUM_LIQUIDITY).to_string()
        );
        assert_eq!(
            added1["minimum_liquidity_locked"],
            MINIMUM_LIQUIDITY.to_string()
        );

        // Subsequent imbalanced deposit (10_000 WETH, 50_000 DAI in 1:1 pool) only debits
        // optimal 10_000 WETH and 10_000 DAI, keeping 40_000 DAI untouched in lp2's wallet.
        let added2 = dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "DAI-WETH".to_string(),
                provider: "lp2".to_string(),
                amount_a: 50_000 * dai_whole,
                amount_b: 10_000 * weth_whole,
                deadline: None,
                min_shares: 0,
            })
            .await
            .unwrap();
        assert_eq!(added2["amount_a"], (10_000 * dai_whole).to_string());
        assert_eq!(added2["amount_b"], (10_000 * weth_whole).to_string());
        assert_eq!(
            dex.tokens
                .erc20_balance_amount("0xTOKEN_DAI", "lp2")
                .await
                .unwrap(),
            40_000 * dai_whole
        );

        // Huge swap on 18-decimal pool succeeds without u128 overflow.
        let sw = dex
            .swap(SwapRequest {
                pool_id: "DAI-WETH".to_string(),
                trader: "lp2".to_string(),
                token_in: "DAI".to_string(),
                amount_in: 5_000 * dai_whole,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap();
        let out_weth: u128 = sw["amount_out"].as_str().unwrap().parse().unwrap();
        assert!(out_weth > 4_700 * weth_whole && out_weth < 5_000 * weth_whole);
    }

    #[tokio::test]
    async fn global_pools_nusa_usdc_and_nusd_usdc_fees_and_swaps() {
        use ed25519_dalek::SigningKey;
        let op_key = SigningKey::from_bytes(&[11u8; 32]);
        let op_addr =
            crate::core::NusaTxV1::address_from_pubkey(&op_key.verifying_key().to_bytes());
        let op2 = crate::core::NusaTxV1::address_from_pubkey(
            &SigningKey::from_bytes(&[12u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", op_addr, op2));

        let (state, dex) = setup().await;
        let usdc_whole: u128 = 1_000_000; // 6 dec
        let nusa_whole: u128 = 1_000_000_000_000; // 12 dec
        let nusd_whole: u128 = 1_000_000_000_000; // 12 dec

        state.set_balance("lp", 1_000_000 * nusa_whole).await;
        state.set_balance("trader", 10_000 * nusa_whole).await;
        dex.tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp".to_string()),
                name: "USD Coin".to_string(),
                symbol: "USDC".to_string(),
                total_supply: 2_000_000 * usdc_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        dex.tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("lp".to_string()),
                name: "Zarax USD".to_string(),
                symbol: "ZRAXD".to_string(),
                total_supply: 2_000_000 * nusd_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(12),
            })
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("USDC", "lp", "trader", 10_000 * usdc_whole)
            .await
            .unwrap();
        dex.tokens
            .transfer_asset("ZRAXD", "lp", "trader", 10_000 * nusd_whole)
            .await
            .unwrap();

        // Non-operator bootstrap rejected; operator bootstrap creates ZRAX-USDC & ZRAXD-USDC idempotently.
        assert!(dex
            .bootstrap_global_pools(Some("nusa1nobody"))
            .await
            .is_err());
        let boot = dex.bootstrap_global_pools(Some(&op_addr)).await.unwrap();
        assert_eq!(
            boot["created"],
            serde_json::json!(["ZRAX-USDC", "ZRAXD-USDC"])
        );
        let boot2 = dex.bootstrap_global_pools(Some(&op_addr)).await.unwrap();
        assert_eq!(boot2["created"], serde_json::json!([]));
        assert_eq!(
            boot2["existing"],
            serde_json::json!(["ZRAX-USDC", "ZRAXD-USDC"])
        );

        // Reverse order is canonicalized onto existing global pools (no liquidity fragmentation).
        assert!(dex
            .create_pool(CreatePoolRequest {
                token_a: "USDC".to_string(),
                token_b: "ZRAX".to_string(),
            })
            .await
            .is_err());
        assert!(dex
            .create_pool(CreatePoolRequest {
                token_a: "USDC".to_string(),
                token_b: "ZRAXD".to_string(),
            })
            .await
            .is_err());

        // Fee tiers: ZRAX-USDC = 30 bps (0.3%), ZRAXD-USDC = 5 bps (0.05%).
        let nusa_usdc_info = dex.get_pool("ZRAX-USDC".to_string()).await.unwrap();
        assert_eq!(nusa_usdc_info["fee_bps"], "30");
        assert_eq!(nusa_usdc_info["fee"], "0.3%");
        let nusd_usdc_info = dex.get_pool("ZRAXD-USDC".to_string()).await.unwrap();
        assert_eq!(nusd_usdc_info["fee_bps"], "5");
        assert_eq!(nusd_usdc_info["fee"], "0.05%");

        // Seed 100,000 ZRAX / 100,000 USDC and 100,000 ZRAXD / 100,000 USDC.
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAX-USDC".to_string(),
            provider: "lp".to_string(),
            amount_a: 100_000 * nusa_whole,
            amount_b: 100_000 * usdc_whole,
            deadline: None,
            min_shares: 0,
        })
        .await
        .unwrap();
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAXD-USDC".to_string(),
            provider: "lp".to_string(),
            amount_a: 100_000 * nusd_whole,
            amount_b: 100_000 * usdc_whole,
            deadline: None,
            min_shares: 0,
        })
        .await
        .unwrap();

        // Swap 1,000 USDC -> ZRAX (0.30% fee => 3 USDC fee) vs 1,000 USDC -> ZRAXD (0.05% fee => 0.5 USDC fee).
        let sw_nusa = dex
            .swap(SwapRequest {
                pool_id: "ZRAX-USDC".to_string(),
                trader: "trader".to_string(),
                token_in: "USDC".to_string(),
                amount_in: 1_000 * usdc_whole,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(sw_nusa["fee_paid"], (3 * usdc_whole).to_string());

        let sw_nusd = dex
            .swap(SwapRequest {
                pool_id: "ZRAXD-USDC".to_string(),
                trader: "trader".to_string(),
                token_in: "USDC".to_string(),
                amount_in: 1_000 * usdc_whole,
                min_amount_out: 1,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(sw_nusd["fee_paid"], (500_000u128).to_string()); // 0.50 USDC
        let out_nusa: u128 = sw_nusa["amount_out"].as_str().unwrap().parse().unwrap();
        let out_nusd: u128 = sw_nusd["amount_out"].as_str().unwrap().parse().unwrap();
        assert!(out_nusd > out_nusa); // stablecoin pair pays less fee so returns more output

        // Snapshot/restore preserves fee tiers accurately.
        // Batch 65: restore against the same ledger (escrow
        // balances live in this state/registry).
        let snap = dex.snapshot().await;
        let dex2 = DEX::with_tokens(state.clone(), dex.tokens.clone());
        dex2.restore(snap).await.unwrap();
        assert_eq!(
            dex2.get_pool("ZRAXD-USDC".to_string()).await.unwrap()["fee_bps"],
            "5"
        );
        assert_eq!(
            dex2.get_pool("ZRAX-USDC".to_string()).await.unwrap()["fee_bps"],
            "30"
        );
    }

    #[tokio::test]
    async fn batch33_canonical_pair_deadline_and_lp_transfer() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 100_000).await;
        state.set_balance("trader", 10_000).await;
        // setup() already created canonical ZRAX-TOK; reversed
        // creation must collide with it, not split liquidity.
        assert!(dex
            .create_pool(CreatePoolRequest {
                token_a: "TOK".to_string(),
                token_b: "ZRAX".to_string(),
            })
            .await
            .is_err());
        // A fresh reversed pair canonicalizes to sorted order.
        let created = dex
            .create_pool(CreatePoolRequest {
                token_a: "ZZZ".to_string(),
                token_b: "AAA".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(created["pool_id"], "AAA-ZZZ");
        let added = dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                amount_a: 10_000,
                amount_b: 10_000,
                deadline: None,
                min_shares: 0,
            })
            .await
            .unwrap();
        let shares: u128 = added["shares_minted"].as_str().unwrap().parse().unwrap();
        // Expired deadline: swap rejected, balances untouched.
        let err = dex
            .swap(SwapRequest {
                pool_id: "ZRAX-TOK".to_string(),
                trader: "trader".to_string(),
                token_in: "ZRAX".to_string(),
                amount_in: 100,
                min_amount_out: 1,
                deadline: Some(1),
            })
            .await
            .unwrap_err();
        assert!(err.contains("deadline expired"), "{err}");
        assert_eq!(state.get_balance("trader").await, Some(10_000));
        // LP transfer: half the shares to trader; over-transfer
        // and burn-address transfer rejected.
        assert!(dex
            .transfer_shares(TransferSharesRequest {
                pool_id: "ZRAX-TOK".to_string(),
                from: "provider".to_string(),
                to: "trader".to_string(),
                shares: shares + 1,
            })
            .await
            .is_err());
        assert!(dex
            .transfer_shares(TransferSharesRequest {
                pool_id: "ZRAX-TOK".to_string(),
                from: DEX_BURN_ADDRESS.to_string(),
                to: "trader".to_string(),
                shares: 1,
            })
            .await
            .is_err());
        dex.transfer_shares(TransferSharesRequest {
            pool_id: "ZRAX-TOK".to_string(),
            from: "provider".to_string(),
            to: "trader".to_string(),
            shares: shares / 2,
        })
        .await
        .unwrap();
        // Recipient can remove the transferred liquidity.
        let removed = dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "trader".to_string(),
                shares: shares / 2,
                deadline: None,
                min_amount_a: 0,
                min_amount_b: 0,
            })
            .await
            .unwrap();
        let paid: u128 = removed["native_credited"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(paid > 0);
        assert_eq!(state.get_balance("trader").await, Some(10_000 + paid));
    }

    #[tokio::test]
    async fn batch54_min_shares_min_amounts_and_position_merge() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 100_000).await;
        // min_shares above what the deposit mints: rejected, no debit.
        let err = dex
            .add_liquidity(AddLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                amount_a: 10_000,
                amount_b: 10_000,
                min_shares: 9_001,
                deadline: None,
            })
            .await
            .unwrap_err();
        assert!(err.contains("Slippage"), "unexpected: {err}");
        assert_eq!(state.get_balance("provider").await, Some(100_000));
        // Exact min_shares passes; second deposit merges position.
        for _ in 0..2 {
            dex.add_liquidity(AddLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                amount_a: 10_000,
                amount_b: 10_000,
                min_shares: 9_000,
                deadline: None,
            })
            .await
            .unwrap();
        }
        let positions = dex.get_positions("provider".to_string()).await.unwrap();
        let list = positions["positions"].as_array().unwrap();
        assert_eq!(list.len(), 1, "deposits must merge into one position");
        // min_amount guard on remove.
        let err = dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                shares: 1_000,
                min_amount_a: u128::MAX,
                min_amount_b: 0,
                deadline: None,
            })
            .await
            .unwrap_err();
        assert!(err.contains("Slippage"), "unexpected: {err}");
    }

    #[test]
    fn batch45_price_impact_exact_bps_quote_equals_swap_formula() {
        // 10k/10k pool, 1000 in (30bps fee) -> 906 out.
        // Exact impact 17.33%; the old quote formula
        // (amount_in/reserve_in) reported 10.00%.
        let (amount_out, _) = DEX::swap_amount_out(1_000, 10_000, 10_000, 30).unwrap();
        assert_eq!(amount_out, 906);
        assert_eq!(
            DEX::price_impact_bps(10_000, 10_000, 1_000, amount_out),
            1_733
        );
        assert_eq!(bps_percent_string(1_733), "17.33%");
        // Exact at magnitudes where f64 has no integer precision.
        let r = 1u128 << 100;
        let (out, _) = DEX::swap_amount_out(1u128 << 90, r, r, 30).unwrap();
        assert_eq!(DEX::price_impact_bps(r, r, 1u128 << 90, out), 20);
        // Degenerate pools fail closed at 100% impact.
        assert_eq!(DEX::price_impact_bps(0, 10_000, 1, 0), 10_000);
        assert_eq!(DEX::price_impact_bps(10_000, 10_000, 1, 10_000), 10_000);
        assert_eq!(fee_percent_string(30), "0.3%");
        assert_eq!(fee_percent_string(5), "0.05%");
        assert_eq!(fee_percent_string(250), "2.5%");
    }

    #[test]
    fn price_impact_handles_full_width_fixed_point_products() {
        // Products near the u256 boundary need extra bits after scaling
        // by 10,000; neither quote nor swap may silently truncate carries.
        let reserve = 1u128 << 127;
        let amount = 1u128 << 126;
        let (out, _) = DEX::swap_amount_out(amount, reserve, reserve, 30).unwrap();
        assert_eq!(DEX::price_impact_bps(reserve, reserve, amount, out), 5552);
        for (ri, ro, ai, ao) in [
            (1, 1, 0, 0),
            (u128::MAX - 1, u128::MAX, 1, 1),
            (1u128 << 127, u128::MAX, 1_000_000, 1),
            (10_000, 10_000, 1_000, 906),
        ] {
            use num_bigint::BigUint;
            use num_traits::ToPrimitive;
            let ratio = ((BigUint::from(ro - ao) * BigUint::from(ri) * BigUint::from(10_000u32))
                / (BigUint::from(ri + ai) * BigUint::from(ro)))
            .to_u128()
            .unwrap();
            assert_eq!(DEX::price_impact_bps(ri, ro, ai, ao), 10_000 - ratio);
        }
        assert_eq!(DEX::price_impact_bps(u128::MAX, 1, 1, 0), 10_000);
    }

    #[tokio::test]
    async fn batch59_restore_rejects_phantom_shares() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 100_000).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAX-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 10_000,
            amount_b: 10_000,
            min_shares: 0,
            deadline: None,
        })
        .await
        .unwrap();
        let snap = dex.snapshot().await;
        // Inflate position shares beyond total_shares.
        let mut bad = snap.clone();
        bad["positions"]["provider"][0]["shares"] = json!("999999999");
        assert!(dex.restore(bad).await.is_err());
        assert_eq!(dex.snapshot().await, snap, "live state untouched");
        // Position in unknown pool.
        let mut bad = snap.clone();
        bad["positions"]["provider"][0]["pool_id"] = json!("NOPE-TOK");
        assert!(dex.restore(bad).await.is_err());
        // Fee above 100%.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX-TOK"]["fee"] = json!("10001");
        assert!(dex.restore(bad).await.is_err());
        assert_eq!(dex.snapshot().await, snap);
        // Clean snapshot restores fine.
        dex.restore(snap).await.unwrap();
    }

    #[tokio::test]
    async fn batch65_restore_rejects_phantom_escrow_reserves() {
        let (state, dex) = setup().await;
        state.set_balance("provider", 100_000).await;
        dex.add_liquidity(AddLiquidityRequest {
            pool_id: "ZRAX-TOK".to_string(),
            provider: "provider".to_string(),
            amount_a: 10_000,
            amount_b: 10_000,
            min_shares: 0,
            deadline: None,
        })
        .await
        .unwrap();
        let snap = dex.snapshot().await;
        // Phantom native reserve above escrow balance.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX-TOK"]["reserve_a"] = json!("10001");
        let err = dex.restore(bad).await.unwrap_err();
        assert!(err.contains("phantom reserve"), "unexpected: {err}");
        assert_eq!(dex.snapshot().await, snap, "live state untouched");
        // Phantom token reserve above escrow token balance.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX-TOK"]["reserve_b"] = json!("999999999");
        assert!(dex.restore(bad).await.is_err());
        assert_eq!(dex.snapshot().await, snap);
        // Nonzero reserve in a token that does not exist.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX-NOPE"] = json!({
            "token_a": "ZRAX", "token_b": "NOPE",
            "reserve_a": "0", "reserve_b": "1",
            "total_shares": "0", "fee": "30"
        });
        assert!(dex.restore(bad).await.is_err());
        assert_eq!(dex.snapshot().await, snap);
        // Alias pair (same asset, two spellings) rejected:
        // it would double-count one escrow balance.
        let mut bad = snap.clone();
        bad["pools"]["TOK-0xTOKEN_TOK"] = json!({
            "token_a": "TOK", "token_b": "0xTOKEN_TOK",
            "reserve_a": "0", "reserve_b": "0",
            "total_shares": "0", "fee": "30"
        });
        assert!(dex.restore(bad).await.is_err());
        assert_eq!(dex.snapshot().await, snap);
        // Same snapshot into a fresh registry (no TOK escrow
        // balance) is a phantom restore and is rejected...
        let fresh = DEX::new(state.clone());
        assert!(fresh.restore(snap.clone()).await.is_err());
        // ...while the valid snapshot restores against the
        // real ledger, and liquidity is still removable.
        dex.restore(snap).await.unwrap();
        let removed = dex
            .remove_liquidity(RemoveLiquidityRequest {
                pool_id: "ZRAX-TOK".to_string(),
                provider: "provider".to_string(),
                shares: 9_000,
                min_amount_a: 0,
                min_amount_b: 0,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(removed["amount_a_returned"], "9000");
        assert_eq!(removed["amount_b_returned"], "9000");
    }
}
