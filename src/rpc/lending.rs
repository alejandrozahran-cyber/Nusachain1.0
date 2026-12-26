// ZRAX Lending Protocol RPC Wrapper
// REST API for borrowing, lending, flash loans, liquidations
//
// Balance effects (phase 2 native, phase 5 non-native + oracle):
// every asset moves a real balance through the per-asset escrow
// holder `system:lending:{asset}` (native normalized to
// `system:lending:ZRAX`). Native legs use
// `WorldState::transfer_balance`; non-native legs move ERC20 balance
// in the shared TokenRegistry (asset = token symbol or
// `0xTOKEN_{symbol}` address; unknown assets are rejected).
// Supply/collateral debit user -> escrow; borrows and liquidation
// payouts credit escrow -> user and fail if escrow cannot pay (no
// minting); repays debit back. Escrow token balances are observable
// via GET /token/balance/{token_address}/system:lending:{asset}.
//
// Valuation (phase 5 oracle, phase 6 multi-asset, phase 7 dynamic
// decimals + auto-interest accrual): positions are valued in USD as
// `amount / 10^decimals * oracle_median_price_usd` for EVERY asset,
// reading `decimals` dynamically from `TokenRegistry` (12 for native
// ZRAX and default 12 if unspecified). Interest accrues on
// elapsed chain time (batch 57; pinned block timestamp during
// execution, else latest block ts — never wall clock)
// automatically via pool supply/borrow indices before every
// state mutation and on position/pool queries.
//
// Batch 25: liquidation is PARTIAL (close factor 50% of the debt
// asset, seize proportional collateral worth repaid + 5% bonus;
// full close only when total collateral value < total debt value).
// When collateral is exhausted with debt remaining, the remainder
// is written off into per-pool `bad_debt` (snapshot-persisted,
// exposed on pool responses) instead of lingering as phantom
// borrowed. Health decisions use fixed-point bps
// (`health_bps_internal`); f64 health_factor is display-only.
// Operator pause (`/lending/pause`) blocks supply/borrow/
// deposit-collateral/flash-loan/create-pool only — repay, withdraw,
// withdraw-collateral and liquidation (exit/risk-reducing) stay
// open while paused.
//
// Flash loans: the borrower may register an in-process callback hook
// (`register_flash_loan_callback`, keyed by borrower account). When
// registered, the loan is disbursed escrow -> borrower, the callback
// is invoked with the funds in the borrower's account (it can move
// them via `FlashLoanContext::transfer`, which journals every leg),
// and only then does the protocol pull `amount + fee` back. If the
// callback errors or the borrower cannot cover `amount + fee`
// afterwards (under-/no-repay), the whole loan reverts: journal legs
// are reversed, lending/token snapshots are restored, and — when no
// ambient block transaction is already open — the disbursement runs
// inside an ambient transaction that is rolled back, so native
// balance effects of the callback revert too. A reentrancy guard
// rejects nested flash loans and other lending mutations while a
// flash loan is active. The fee is distributed to suppliers through
// the pool supply index. `callback_data` without a registered
// callback is rejected (it used to be silently ignored); with no
// callback and no `callback_data` the legacy immediate-repay path
// still runs.
//
// External borrower contracts: `register_flash_loan_wasm_callback`
// registers WASM bytecode exporting `on_flash_loan() -> i32` with
// `nusa.*` host imports (balance/transfer/loan/fee/repay amounts,
// callback_data; see `vm::wasm`). The contract runs on a blocking
// thread against a borrower-balance snapshot taken after
// disbursement: host `transfer` calls validate against and deduct
// from the snapshot (so `balance()` reflects earlier legs) and
// journal intended legs, which are applied for real — and added to
// the same revert journal — only after the callback returns 0,
// before the repayment-invariant check. A trap/nonzero return
// applies no legs at all; a leg that fails at apply time (e.g. the
// borrower was drained concurrently outside lending) fails the
// outcome and the whole loan reverts through the existing
// journal/snapshot/ambient path. Nested `nusa.flash_loan` imports
// always return an error status. Neither registry (in-process
// closures, WASM bytecode) is replicated/persisted, and there is no
// HTTP registration endpoint for either.

#![allow(dead_code)]

use crate::core::WorldState;
use crate::rpc::oracle::OracleService;
use crate::rpc::token::TokenRegistry;
use crate::vm::wasm::{
    execute_flash_loan_callback, validate_flash_loan_module, FlashLoanHost, DEFAULT_WASM_FUEL,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Fixed-point 1e18 scale for supply/borrow interest indices.
const INDEX_SCALE: u128 = 1_000_000_000_000_000_000;
/// Batch 57: interest accrues on elapsed chain TIME, not
/// block count. The old per-block factor hard-coded an
/// assumed 0.5s block time, so the effective APY silently
/// depended on a block-time parameter the Founder has not
/// decided. Seconds per 365-day year:
const SECONDS_PER_YEAR: u128 = 31_536_000;

/// Exact overflow-safe `(a * b) / denom` and remainder in 256-bit intermediate precision.
fn mul_div_rem_u128(a: u128, b: u128, denom: u128) -> Result<(u128, u128), String> {
    if denom == 0 {
        return Err("Division by zero in interest calculation".to_string());
    }
    if a == 0 || b == 0 {
        return Ok((0, 0));
    }
    if let Some(prod) = a.checked_mul(b) {
        return Ok((prod / denom, prod % denom));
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
        return Err("Overflow in interest calculation".to_string());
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
    Ok((quot, rem))
}

/// Exact overflow-safe `(a * b) / denom` in 256-bit intermediate precision.
fn mul_div_u128(a: u128, b: u128, denom: u128) -> Result<u128, String> {
    mul_div_rem_u128(a, b, denom).map(|(q, _)| q)
}

pub const MAX_COLLATERAL_FACTOR: f64 = 0.90;
/// Batch 25 liquidation close factor (50% of debt asset per call).
pub const CLOSE_FACTOR_BPS: u128 = 5_000;
const RESERVE_FACTOR_BPS: u128 = 500; // 5% reserve factor -> suppliers earn 95% of borrow interest

fn mul_div_u128_ceil(a: u128, b: u128, denom: u128) -> Result<u128, String> {
    let (q, rem) = mul_div_rem_u128(a, b, denom)?;
    if rem > 0 {
        q.checked_add(1)
            .ok_or_else(|| "Overflow in lending ceiling calculation".to_string())
    } else {
        Ok(q)
    }
}

fn is_native(asset: &str) -> bool {
    asset.eq_ignore_ascii_case("ZRAX")
}

fn canonical_asset(asset: &str) -> Result<String, String> {
    crate::rpc::oracle::normalize_asset(asset)
}

pub fn pool_escrow_account(asset: &str) -> String {
    format!("system:lending:pool:{}", LendingProtocol::price_key(asset))
}

pub fn collateral_escrow_account(asset: &str) -> String {
    format!(
        "system:lending:collateral:{}",
        LendingProtocol::price_key(asset)
    )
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

fn amount_map_json(map: &HashMap<String, u128>) -> serde_json::Value {
    serde_json::Value::Object(
        map.iter()
            .map(|(k, v)| (k.clone(), json!(v.to_string())))
            .collect(),
    )
}

fn parse_amount_map(v: &serde_json::Value) -> Result<HashMap<String, u128>, String> {
    let obj = v
        .as_object()
        .ok_or("snapshot amount map must be an object")?;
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
    pub total_supplied: String, // u128 as string
    pub total_borrowed: String, // u128 as string
    pub supply_apy: f64,
    pub borrow_apy: f64,
    pub utilization_rate: f64,
    pub collateral_factor: f64, // 0.75 = 75% LTV
    pub available_liquidity: String,
    pub last_accrual_block: u64,
    pub supply_index: String,
    pub borrow_index: String,
    /// Batch 25: cumulative bad debt written off in this pool.
    pub bad_debt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPosition {
    pub user: String,
    pub supplied: HashMap<String, String>,   // asset -> amount
    pub borrowed: HashMap<String, String>,   // asset -> amount
    pub collateral: HashMap<String, String>, // asset -> amount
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
    pub collateral_factor: f64, // 0.0 < cf <= 0.90
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SupplyRequest {
    pub user: String,
    pub asset: String,
    pub amount: String, // u128 as string
}

#[derive(Debug, Deserialize)]
pub struct WithdrawRequest {
    pub user: String,
    pub asset: String,
    pub amount: String, // u128 as string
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
pub struct WithdrawCollateralRequest {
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
    /// Opaque data handed to the borrower's registered flash-loan
    /// callback. Non-empty `callback_data` with no callback
    /// registered for `user` is rejected rather than ignored.
    #[serde(default)]
    pub callback_data: Option<String>,
    /// Borrower account (required for every asset): the loan is
    /// disbursed to this account, its registered callback (if any)
    /// runs, then `amount + fee` is pulled back from it.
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
pub struct WithdrawResponse {
    pub success: bool,
    pub asset: String,
    pub amount: String,
    pub supply_apy: f64,
    pub remaining_balance: String,
    pub accrued_interest: String,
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
    /// True when a registered borrower callback was invoked between
    /// disbursement and repayment.
    pub callback_invoked: bool,
}

#[derive(Debug, Serialize)]
pub struct LiquidateResponse {
    pub success: bool,
    pub liquidator: String,
    pub user: String,
    pub debt_cleared: String,
    pub bonus: String,
    pub new_health_factor: f64,
    /// Batch 25: amount actually repaid by the liquidator.
    pub debt_repaid: String,
    /// Batch 25: debt of this asset remaining after liquidation.
    pub debt_remaining: String,
    /// Batch 25: bad debt recorded by this liquidation (all assets).
    pub bad_debt_recorded: String,
    pub partial: bool,
    pub health_bps_before: String,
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
    pub liquidation_risk: String, // "safe", "warning", "critical"
    pub accrued_supply_interest: HashMap<String, String>,
    pub accrued_borrow_interest: HashMap<String, String>,
    pub last_accrual_block: u64,
}

// ===== Internal Pool Structure =====

#[derive(Debug, Clone)]
struct PoolData {
    asset: String,
    total_supplied: u128,
    total_borrowed: u128,
    total_supply_shares: u128,
    total_borrow_shares: u128,
    supply_apy: f64,
    borrow_apy: f64,
    utilization_rate: f64,
    collateral_factor: f64,
    last_accrual_block: u64,
    /// Batch 57 accrual clock (chain time, unix secs).
    /// -1 = uninitialized (pre-batch-57 snapshot or pool
    /// created before the first block): first accrual with a
    /// real chain time initializes it without charging
    /// interest for the unknown interval.
    last_accrual_time: i64,
    supply_index: u128,
    borrow_index: u128,
    /// Batch 25: cumulative written-off bad debt in this pool.
    bad_debt: u128,
}

#[derive(Debug, Clone)]
struct Position {
    user: String,
    supplied: HashMap<String, u128>,
    borrowed: HashMap<String, u128>,
    collateral: HashMap<String, u128>,
    supply_shares: HashMap<String, u128>,
    borrow_shares: HashMap<String, u128>,
    health_factor: f64,
    supply_index: HashMap<String, u128>,
    borrow_index: HashMap<String, u128>,
    accrued_supply_interest: HashMap<String, u128>,
    accrued_borrow_interest: HashMap<String, u128>,
    last_accrual_block: u64,
}

// ===== Flash-loan callback hook =====

/// One journaled balance leg made by a flash-loan callback:
/// (asset, from, to, amount). Reversed in reverse order on revert.
type FlashJournalLeg = (String, String, String, u128);

/// Context handed to a borrower's flash-loan callback after the loan
/// has been disbursed into the borrower's account and before the
/// protocol pulls `total_repayment` back. Balance moves made through
/// [`FlashLoanContext::transfer`] are journaled so an under-/no-repay
/// (or a callback error) reverts them together with the loan.
pub struct FlashLoanContext {
    pub asset: String,
    pub amount: u128,
    pub fee: u128,
    pub total_repayment: u128,
    pub user: String,
    pub callback_data: Option<String>,
    lending: LendingProtocol,
    journal: Arc<tokio::sync::Mutex<Vec<FlashJournalLeg>>>,
}

impl FlashLoanContext {
    /// The lending protocol (read queries work; lending mutations and
    /// nested flash loans are rejected by the reentrancy guard while
    /// the callback runs).
    pub fn lending(&self) -> &LendingProtocol {
        &self.lending
    }

    /// Borrower's current balance in the loan asset.
    pub async fn balance(&self) -> Result<u128, String> {
        self.lending.asset_balance(&self.asset, &self.user).await
    }

    /// Move `amount` of the loan asset from the borrower to `to`
    /// (e.g. paying a counterparty mid-arbitrage). Journaled for
    /// revert. Repayment itself is pulled by the protocol, so the
    /// pool escrow cannot be paid directly here.
    pub async fn transfer(&self, to: &str, amount: u128) -> Result<(), String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if to.is_empty() || to == self.user {
            return Err("Invalid flash-loan callback transfer recipient".to_string());
        }
        if to == pool_escrow_account(&self.asset) {
            return Err(
                "flash-loan repayment is pulled by the protocol; do not pay the pool escrow from the callback"
                    .to_string(),
            );
        }
        if to.starts_with("system:") || to == "0x0000000000000000000000000000000000000000" {
            return Err("Callback recipient must not be a protocol-held account".to_string());
        }
        self.lending
            .move_leg(&self.asset, &self.user, to, amount)
            .await?;
        self.journal.lock().await.push((
            self.asset.clone(),
            self.user.clone(),
            to.to_string(),
            amount,
        ));
        Ok(())
    }
}

/// A registered borrower flash-loan callback: trusted in-process
/// module code invoked with the loan funds in the borrower's
/// account. Returning `Err`, or leaving the borrower unable to cover
/// `amount + fee`, reverts the whole loan.
pub type FlashLoanCallback = Arc<
    dyn Fn(FlashLoanContext) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// RAII reset for the flash-loan reentrancy guard.
struct FlashLoanGuard(Arc<AtomicBool>);

impl Drop for FlashLoanGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

// ===== Main Lending Protocol =====

#[derive(Debug, Clone, Copy)]
struct LendingParams {
    liquidation_threshold: f64, // 1.2 = 120%
    liquidation_bonus: f64,     // 0.05 = 5%
    flash_loan_fee: f64,        // 0.0009 = 0.09%
    /// Batch 25 emergency pause (risk-increasing ops only).
    paused: bool,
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
    /// Registered borrower flash-loan callbacks, keyed by account.
    /// In-process only: closures cannot be snapshotted/replicated.
    flash_callbacks: Arc<RwLock<HashMap<String, FlashLoanCallback>>>,
    /// Registered external borrower contracts (WASM bytecode), keyed
    /// by account. Registering one kind of callback replaces the
    /// other for that account, so at most one runs per loan.
    flash_wasm_callbacks: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// Reentrancy guard: true while a flash loan (incl. its
    /// callback) is executing.
    flash_active: Arc<AtomicBool>,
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

    pub fn with_deps(state: Arc<WorldState>, tokens: TokenRegistry, oracle: OracleService) -> Self {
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
                paused: false,
            })),
            flash_callbacks: Arc::new(RwLock::new(HashMap::new())),
            flash_wasm_callbacks: Arc::new(RwLock::new(HashMap::new())),
            flash_active: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Register (or replace) the in-process flash-loan callback for
    /// borrower account `user`, replacing any WASM borrower contract
    /// registered for the same account. In-process module API: there
    /// is deliberately no HTTP registration endpoint.
    pub async fn register_flash_loan_callback(
        &self,
        user: &str,
        callback: FlashLoanCallback,
    ) -> Result<(), String> {
        if user.is_empty() || user.starts_with("system:") {
            return Err("Invalid flash-loan callback borrower account".to_string());
        }
        self.flash_wasm_callbacks.write().await.remove(user);
        self.flash_callbacks
            .write()
            .await
            .insert(user.to_string(), callback);
        Ok(())
    }

    /// Register (or replace) an external WASM borrower contract for
    /// account `user`, replacing any in-process callback registered
    /// for the same account. The bytecode is validated up front
    /// (compiles, only `nusa.*` host imports with exact signatures,
    /// `on_flash_loan() -> i32` export, exported memory when needed;
    /// see `vm::wasm`), so an invalid contract is rejected here
    /// rather than mid-loan. In-process module API only: no HTTP
    /// registration endpoint, and the registry is not
    /// replicated/persisted.
    pub async fn register_flash_loan_wasm_callback(
        &self,
        user: &str,
        bytecode: Vec<u8>,
    ) -> Result<(), String> {
        if user.is_empty() || user.starts_with("system:") {
            return Err("Invalid flash-loan callback borrower account".to_string());
        }
        validate_flash_loan_module(&bytecode)
            .map_err(|e| format!("invalid flash-loan wasm callback: {}", e))?;
        self.flash_callbacks.write().await.remove(user);
        self.flash_wasm_callbacks
            .write()
            .await
            .insert(user.to_string(), bytecode);
        Ok(())
    }

    /// Remove a borrower's flash-loan callback (either kind), if any.
    pub async fn unregister_flash_loan_callback(&self, user: &str) -> bool {
        let in_process = self.flash_callbacks.write().await.remove(user).is_some();
        let wasm = self
            .flash_wasm_callbacks
            .write()
            .await
            .remove(user)
            .is_some();
        in_process || wasm
    }

    /// Whether `user` has a registered flash-loan callback (either
    /// in-process or WASM).
    pub async fn has_flash_loan_callback(&self, user: &str) -> bool {
        self.flash_callbacks.read().await.contains_key(user)
            || self.flash_wasm_callbacks.read().await.contains_key(user)
    }

    /// Run a WASM borrower contract after disbursement and apply its
    /// journaled transfer legs. The contract executes on a blocking
    /// thread against a snapshot of the borrower's post-disbursement
    /// balance: host transfers validate (recipient nonempty, not the
    /// borrower, not `system:`/pool escrow, amount > 0 and covered
    /// by the snapshot) and deduct from the snapshot, so the
    /// contract's `balance()` reflects its earlier legs, but no real
    /// balance moves until the contract returns 0. Legs are then
    /// applied in order and journaled for revert; any failure
    /// (trap, nonzero return, leg failing at apply time) errors the
    /// loan outcome, which reverts atomically in `flash_loan_inner`.
    #[allow(clippy::too_many_arguments)]
    async fn run_flash_loan_wasm_callback(
        &self,
        asset: &str,
        user: &str,
        amount: u128,
        fee: u128,
        total_repayment: u128,
        callback_data: Option<String>,
        bytecode: Vec<u8>,
        journal: &Arc<tokio::sync::Mutex<Vec<FlashJournalLeg>>>,
    ) -> Result<(), String> {
        // Snapshot the borrower balance the contract will see and
        // spend against (loan already disbursed).
        let snapshot_balance = self.asset_balance(asset, user).await?;
        let escrow = pool_escrow_account(asset);
        let snapshot = Arc::new(std::sync::Mutex::new((
            snapshot_balance,
            Vec::<(String, u128)>::new(),
        )));

        let balance_snapshot = snapshot.clone();
        let transfer_snapshot = snapshot.clone();
        let transfer_user = user.to_string();
        let host = FlashLoanHost {
            loan_amount: amount,
            fee_amount: fee,
            repay_amount: total_repayment,
            callback_data: callback_data.unwrap_or_default().into_bytes(),
            balance_fn: Box::new(move || balance_snapshot.lock().map(|state| state.0).unwrap_or(0)),
            transfer_fn: Box::new(move |recipient: &str, leg_amount: u128| {
                if leg_amount == 0 {
                    return Err("Amount must be greater than zero".to_string());
                }
                if recipient.is_empty() || recipient == transfer_user {
                    return Err("Invalid flash-loan callback transfer recipient".to_string());
                }
                if recipient == escrow {
                    return Err(
                        "flash-loan repayment is pulled by the protocol; do not pay the pool escrow from the callback"
                            .to_string(),
                    );
                }
                if recipient.starts_with("system:") {
                    return Err(
                        "flash-loan callback cannot transfer to a system account".to_string()
                    );
                }
                let mut state = transfer_snapshot
                    .lock()
                    .map_err(|_| "flash-loan snapshot lock poisoned".to_string())?;
                if leg_amount > state.0 {
                    return Err(format!(
                        "insufficient borrower balance for flash-loan callback transfer: has {}, needs {}",
                        state.0, leg_amount
                    ));
                }
                state.0 -= leg_amount;
                state.1.push((recipient.to_string(), leg_amount));
                Ok(())
            }),
        };

        tokio::task::spawn_blocking(move || {
            execute_flash_loan_callback(&bytecode, host, DEFAULT_WASM_FUEL)
        })
        .await
        .map_err(|e| format!("flash loan wasm callback task failed: {}", e))?
        .map_err(|e| format!("flash loan callback failed: {}", e))?;

        // Callback returned 0: apply the journaled legs for real,
        // in order, before the repayment-invariant check. Each
        // applied leg joins the revert journal.
        let legs = snapshot
            .lock()
            .map_err(|_| "flash-loan snapshot lock poisoned".to_string())?
            .1
            .clone();
        for (recipient, leg_amount) in legs {
            self.move_leg(asset, user, &recipient, leg_amount)
                .await
                .map_err(|e| {
                    format!(
                        "flash loan wasm callback transfer {} -> {} failed at apply time: {}",
                        leg_amount, recipient, e
                    )
                })?;
            journal
                .lock()
                .await
                .push((asset.to_string(), user.to_string(), recipient, leg_amount));
        }
        Ok(())
    }

    /// Reject lending mutations while a flash loan callback is
    /// running (reentrancy guard; nested flash loans are rejected in
    /// `flash_loan` itself).
    /// Batch 25 operator pause. Blocks risk-increasing ops only;
    /// repay/withdraw/withdraw-collateral/liquidate stay open.
    pub async fn pause(&self, operator: Option<&str>) -> Result<serde_json::Value, String> {
        crate::core::auth::require_operator(operator)?;
        self.params.write().await.paused = true;
        Ok(json!({"success": true, "paused": true,
            "message": "Lending PAUSED - supply/borrow/deposit/flash-loan disabled; repay/withdraw/liquidate remain open"}))
    }

    pub async fn unpause(&self, operator: Option<&str>) -> Result<serde_json::Value, String> {
        crate::core::auth::require_operator(operator)?;
        self.params.write().await.paused = false;
        Ok(json!({"success": true, "paused": false}))
    }

    pub async fn is_paused(&self) -> bool {
        self.params.read().await.paused
    }

    async fn ensure_not_paused(&self, op: &str) -> Result<(), String> {
        if self.is_paused().await {
            return Err(format!(
                "Lending is PAUSED: {} disabled (repay/withdraw/liquidate remain open)",
                op
            ));
        }
        Ok(())
    }

    fn ensure_no_flash_loan_active(&self, op: &str) -> Result<(), String> {
        if self.flash_active.load(Ordering::SeqCst) {
            return Err(format!(
                "reentrant lending {} rejected while a flash loan is active",
                op
            ));
        }
        Ok(())
    }

    /// Balance of `holder` in `asset` (native via WorldState,
    /// non-native via TokenRegistry; unknown token assets error).
    async fn asset_balance(&self, asset: &str, holder: &str) -> Result<u128, String> {
        if is_native(asset) {
            Ok(self.state.try_get_balance(holder).await?.unwrap_or(0))
        } else {
            let addr = self.tokens.resolve_erc20(asset).await?;
            self.tokens.erc20_balance_amount(&addr, holder).await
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
                        "total_supply_shares": pool.total_supply_shares.to_string(),
                        "total_borrow_shares": pool.total_borrow_shares.to_string(),
                        "supply_apy": pool.supply_apy,
                        "borrow_apy": pool.borrow_apy,
                        "utilization_rate": pool.utilization_rate,
                        "collateral_factor": pool.collateral_factor,
                        "last_accrual_block": pool.last_accrual_block,
                        "last_accrual_time": pool.last_accrual_time,
                        "supply_index": pool.supply_index.to_string(),
                        "borrow_index": pool.borrow_index.to_string(),
                        "bad_debt": pool.bad_debt.to_string(),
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
                        "supply_shares": amount_map_json(&pos.supply_shares),
                        "borrow_shares": amount_map_json(&pos.borrow_shares),
                        "health_factor": pos.health_factor,
                        "supply_index": amount_map_json(&pos.supply_index),
                        "borrow_index": amount_map_json(&pos.borrow_index),
                        "accrued_supply_interest": amount_map_json(&pos.accrued_supply_interest),
                        "accrued_borrow_interest": amount_map_json(&pos.accrued_borrow_interest),
                        "last_accrual_block": pos.last_accrual_block,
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
            "paused": params.paused,
        })
    }

    /// Replace ALL internal state from a `snapshot()` value. Everything is
    /// parsed/validated before live state is touched, so a bad snapshot
    /// leaves the protocol unchanged. Protocol params
    /// (threshold/bonus/flash fee) are restored when present.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        self.ensure_no_flash_loan_active("restore")?;
        let parsed = Self::parse_snapshot(v)?;
        // Batch 64 cross-ledger escrow checks, only on this
        // production restore path (boot / rollback / state-sync:
        // token registry restored first, account balances final
        // or rolled back). The flash-loan revert path uses
        // `restore_inner` directly because token escrow balances
        // are restored from their own snapshot AFTER lending
        // there, so they are legitimately mid-revert at that
        // point and must not gate the revert.
        self.validate_escrow_coverage(&parsed.0, &parsed.1).await?;
        self.swap_snapshot(parsed).await
    }

    /// `restore` without the flash-loan reentrancy check and
    /// without cross-ledger escrow checks, for the flash-loan
    /// revert path itself (see `restore`). Internal snapshot
    /// invariants still apply.
    async fn restore_inner(&self, v: serde_json::Value) -> Result<(), String> {
        let parsed = Self::parse_snapshot(v)?;
        self.swap_snapshot(parsed).await
    }

    /// Escrow-vs-ledger coverage for a parsed snapshot:
    /// collateral escrow per asset must cover total position
    /// collateral, and pool escrow must cover available
    /// liquidity net of written-off bad debt (interest accrual
    /// moves the ledger diff and cash together except for the
    /// reserve-factor cut, which only lowers the diff, and bad
    /// debt write-off, which raises the diff without cash —
    /// hence `escrow + bad_debt >= supplied - borrowed`, with
    /// 2 units of share/index floor-rounding tolerance).
    async fn validate_escrow_coverage(
        &self,
        pools: &HashMap<String, PoolData>,
        positions: &HashMap<String, Position>,
    ) -> Result<(), String> {
        for (asset, pool) in pools {
            let collateral_total: u128 = positions
                .values()
                .map(|pos| pos.collateral.get(asset).copied().unwrap_or(0))
                .try_fold(0u128, |acc, amt| acc.checked_add(amt))
                .ok_or("lending snapshot collateral overflow")?;
            if collateral_total > 0 {
                let balance = self
                    .asset_balance(asset, &collateral_escrow_account(asset))
                    .await
                    .map_err(|e| {
                        format!(
                            "lending snapshot collateral asset {} escrow unavailable: {}",
                            asset, e
                        )
                    })?;
                if balance < collateral_total {
                    return Err(format!(
                        "lending snapshot {} collateral {} exceeds collateral escrow {} (phantom collateral rejected)",
                        asset, collateral_total, balance
                    ));
                }
            }
            let available = pool.total_supplied.saturating_sub(pool.total_borrowed);
            let obligation = available.saturating_sub(pool.bad_debt).saturating_sub(2);
            if obligation > 0 {
                let balance = self
                    .asset_balance(asset, &pool_escrow_account(asset))
                    .await
                    .map_err(|e| {
                        format!(
                            "lending snapshot pool asset {} escrow unavailable: {}",
                            asset, e
                        )
                    })?;
                if balance < obligation {
                    return Err(format!(
                        "lending snapshot {} pool liquidity obligation {} exceeds pool escrow {} (phantom supply rejected)",
                        asset, obligation, balance
                    ));
                }
            }
        }
        Ok(())
    }

    async fn swap_snapshot(
        &self,
        parsed: (
            HashMap<String, PoolData>,
            HashMap<String, Position>,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            Option<bool>,
        ),
    ) -> Result<(), String> {
        let (pools, positions, liquidation_threshold, liquidation_bonus, flash_loan_fee, paused) =
            parsed;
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
        if let Some(paused) = paused {
            live_params.paused = paused;
        }
        Ok(())
    }

    /// Parse + internally validate a snapshot (batch 64
    /// invariants) without touching live state. Returns
    /// (pools, positions, liquidation_threshold,
    /// liquidation_bonus, flash_loan_fee, paused).
    fn parse_snapshot(
        v: serde_json::Value,
    ) -> Result<
        (
            HashMap<String, PoolData>,
            HashMap<String, Position>,
            Option<f64>,
            Option<f64>,
            Option<f64>,
            Option<bool>,
        ),
        String,
    > {
        let obj = v
            .as_object()
            .ok_or("lending snapshot must be a JSON object")?;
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
            let supply_index = match p.get("supply_index") {
                Some(val) => parse_u128_value(val)?,
                None => INDEX_SCALE,
            };
            let borrow_index = match p.get("borrow_index") {
                Some(val) => parse_u128_value(val)?,
                None => INDEX_SCALE,
            };
            if supply_index == 0 || borrow_index == 0 {
                return Err(format!(
                    "lending snapshot pool {} has zero interest index",
                    asset
                ));
            }
            let last_accrual_block = match p.get("last_accrual_block") {
                Some(val) => val.as_u64().ok_or_else(|| {
                    format!("lending snapshot pool {} invalid last_accrual_block", asset)
                })?,
                None => 0,
            };
            let total_supplied = get_u128("total_supplied")?;
            let total_borrowed = get_u128("total_borrowed")?;
            let total_supply_shares = match p.get("total_supply_shares") {
                Some(val) => parse_u128_value(val)?,
                None => mul_div_u128(total_supplied, INDEX_SCALE, supply_index)?,
            };
            let total_borrow_shares = match p.get("total_borrow_shares") {
                Some(val) => parse_u128_value(val)?,
                None => mul_div_u128(total_borrowed, INDEX_SCALE, borrow_index)?,
            };
            // Batch 64: pool keys are canonical asset symbols in
            // every live path; a non-canonical key (or one whose
            // embedded asset disagrees) would silently collide /
            // shadow another pool on insert. Rates/factors must
            // stay in the ranges create_pool + update_pool_rates
            // maintain (collateral factor <= MAX, APYs <= 22%:
            // borrow = 2 + utilization*20, supply <= borrow) — a
            // phantom APY would accrue interest from nothing.
            if canonical_asset(asset).map(|c| c != *asset).unwrap_or(true) {
                return Err(format!(
                    "lending snapshot pool key {:?} is not a canonical asset",
                    asset
                ));
            }
            if let Some(embedded) = p.get("asset").and_then(|x| x.as_str()) {
                if embedded != asset.as_str() {
                    return Err(format!(
                        "lending snapshot pool {} embedded asset {:?} mismatch",
                        asset, embedded
                    ));
                }
            }
            let supply_apy = get_f64("supply_apy")?;
            let borrow_apy = get_f64("borrow_apy")?;
            let utilization_rate = get_f64("utilization_rate")?;
            let collateral_factor = get_f64("collateral_factor")?;
            if !supply_apy.is_finite()
                || !(0.0..=22.0).contains(&supply_apy)
                || !borrow_apy.is_finite()
                || !(0.0..=22.0).contains(&borrow_apy)
                || !utilization_rate.is_finite()
                || !(0.0..=1.0).contains(&utilization_rate)
                || !collateral_factor.is_finite()
                || collateral_factor <= 0.0
                || collateral_factor > MAX_COLLATERAL_FACTOR
            {
                return Err(format!(
                    "lending snapshot pool {} rate/factor out of range",
                    asset
                ));
            }
            let last_accrual_time = match p.get("last_accrual_time") {
                Some(val) => val.as_i64().ok_or_else(|| {
                    format!("lending snapshot pool {} invalid last_accrual_time", asset)
                })?,
                None => -1,
            };
            if last_accrual_time < -1 {
                return Err(format!(
                    "lending snapshot pool {} last_accrual_time {} invalid",
                    asset, last_accrual_time
                ));
            }
            pools.insert(
                asset.clone(),
                PoolData {
                    asset: asset.clone(),
                    total_supplied,
                    total_borrowed,
                    total_supply_shares,
                    total_borrow_shares,
                    supply_apy,
                    borrow_apy,
                    utilization_rate,
                    collateral_factor,
                    last_accrual_block,
                    last_accrual_time,
                    supply_index,
                    borrow_index,
                    bad_debt: match p.get("bad_debt") {
                        Some(val) => parse_u128_value(val)?,
                        None => 0,
                    },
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
            let get_opt_map = |key: &str| -> Result<HashMap<String, u128>, String> {
                match p.get(key) {
                    Some(val) => parse_amount_map(val),
                    None => Ok(HashMap::new()),
                }
            };
            let supplied = get_map("supplied")?;
            let borrowed = get_map("borrowed")?;
            let supply_index = get_opt_map("supply_index")?;
            let borrow_index = get_opt_map("borrow_index")?;
            if supply_index.values().any(|&v| v == 0) || borrow_index.values().any(|&v| v == 0) {
                return Err(format!(
                    "lending snapshot position {} has zero interest index",
                    user
                ));
            }
            let supply_shares = match p.get("supply_shares") {
                Some(val) => parse_amount_map(val)?,
                None => {
                    let mut out = HashMap::new();
                    for (a, &amt) in &supplied {
                        let idx = supply_index.get(a).copied().unwrap_or(INDEX_SCALE).max(1);
                        out.insert(a.clone(), mul_div_u128(amt, INDEX_SCALE, idx)?);
                    }
                    out
                }
            };
            let borrow_shares = match p.get("borrow_shares") {
                Some(val) => parse_amount_map(val)?,
                None => {
                    let mut out = HashMap::new();
                    for (a, &amt) in &borrowed {
                        let idx = borrow_index.get(a).copied().unwrap_or(INDEX_SCALE).max(1);
                        out.insert(a.clone(), mul_div_u128(amt, INDEX_SCALE, idx)?);
                    }
                    out
                }
            };
            let last_accrual_block = match p.get("last_accrual_block") {
                Some(val) => val.as_u64().ok_or_else(|| {
                    format!(
                        "lending snapshot position {} invalid last_accrual_block",
                        user
                    )
                })?,
                None => 0,
            };
            positions.insert(
                user.clone(),
                Position {
                    user: p
                        .get("user")
                        .and_then(|x| x.as_str())
                        .unwrap_or(user.as_str())
                        .to_string(),
                    supplied,
                    borrowed,
                    collateral: get_map("collateral")?,
                    supply_shares,
                    borrow_shares,
                    health_factor: p
                        .get("health_factor")
                        .and_then(|x| x.as_f64())
                        .ok_or("lending snapshot position missing health_factor")?,
                    supply_index,
                    borrow_index,
                    accrued_supply_interest: get_opt_map("accrued_supply_interest")?,
                    accrued_borrow_interest: get_opt_map("accrued_borrow_interest")?,
                    last_accrual_block,
                },
            );
        }
        // Batch 64 aggregate invariants: every position asset
        // entry must reference an existing pool (phantom
        // collateral/supply in a nonexistent pool would inflate
        // borrow power / withdraw claims), position users are
        // real accounts, and per-pool position sums cannot
        // exceed pool totals — supplied/borrowed amounts move
        // together with pool totals on every leg and accrual
        // only raises pool totals to share value, while shares
        // are minted/burned in lockstep with pool share totals
        // (1 share of floor-rounding tolerance per holder, for
        // legacy snapshots whose shares are derived here).
        for (user, pos) in &positions {
            if pos.user != *user || user.trim().is_empty() || user.starts_with("system:") {
                return Err(format!(
                    "lending snapshot position {} user mismatch/system",
                    user
                ));
            }
            if !pos.health_factor.is_finite() || pos.health_factor < 0.0 {
                return Err(format!(
                    "lending snapshot position {} health_factor invalid",
                    user
                ));
            }
            for map in [
                &pos.supplied,
                &pos.borrowed,
                &pos.collateral,
                &pos.supply_shares,
                &pos.borrow_shares,
                &pos.supply_index,
                &pos.borrow_index,
                &pos.accrued_supply_interest,
                &pos.accrued_borrow_interest,
            ] {
                for asset in map.keys() {
                    if !pools.contains_key(asset) {
                        return Err(format!(
                            "lending snapshot position {} references unknown pool {}",
                            user, asset
                        ));
                    }
                }
            }
        }
        for (asset, pool) in &pools {
            let mut sum_supplied: u128 = 0;
            let mut sum_borrowed: u128 = 0;
            let mut sum_supply_shares: u128 = 0;
            let mut sum_borrow_shares: u128 = 0;
            let mut holders: u128 = 0;
            for pos in positions.values() {
                let supplied = pos.supplied.get(asset).copied().unwrap_or(0);
                let borrowed = pos.borrowed.get(asset).copied().unwrap_or(0);
                let s_shares = pos.supply_shares.get(asset).copied().unwrap_or(0);
                let b_shares = pos.borrow_shares.get(asset).copied().unwrap_or(0);
                if supplied > 0 || borrowed > 0 || s_shares > 0 || b_shares > 0 {
                    holders += 1;
                }
                sum_supplied = sum_supplied
                    .checked_add(supplied)
                    .ok_or("lending snapshot supplied overflow")?;
                sum_borrowed = sum_borrowed
                    .checked_add(borrowed)
                    .ok_or("lending snapshot borrowed overflow")?;
                sum_supply_shares = sum_supply_shares
                    .checked_add(s_shares)
                    .ok_or("lending snapshot supply shares overflow")?;
                sum_borrow_shares = sum_borrow_shares
                    .checked_add(b_shares)
                    .ok_or("lending snapshot borrow shares overflow")?;
            }
            if sum_supplied > pool.total_supplied
                || sum_borrowed > pool.total_borrowed
                || sum_supply_shares > pool.total_supply_shares.saturating_add(holders)
                || sum_borrow_shares > pool.total_borrow_shares.saturating_add(holders)
            {
                return Err(format!(
                    "lending snapshot pool {} position sums exceed pool totals (phantom shares/claims rejected)",
                    asset
                ));
            }
        }

        let liquidation_threshold = obj.get("liquidation_threshold").and_then(|x| x.as_f64());
        let liquidation_bonus = obj.get("liquidation_bonus").and_then(|x| x.as_f64());
        let flash_loan_fee = obj.get("flash_loan_fee").and_then(|x| x.as_f64());
        // Params have no live setter (defaults 1.2 / 0.05 /
        // 0.0009); restore-only values outside sane ranges are
        // corrupt (e.g. threshold <= 1 liquidates healthy
        // positions, fee > 100% breaks flash-loan repayment).
        if let Some(x) = liquidation_threshold {
            if !x.is_finite() || x <= 1.0 || x > 2.0 {
                return Err("lending snapshot liquidation_threshold is invalid".to_string());
            }
        }
        for (name, val) in [
            ("liquidation_bonus", liquidation_bonus),
            ("flash_loan_fee", flash_loan_fee),
        ] {
            if let Some(x) = val {
                if !x.is_finite() || !(0.0..=1.0).contains(&x) {
                    return Err(format!("lending snapshot {} is invalid", name));
                }
            }
        }
        let paused = obj.get("paused").and_then(|x| x.as_bool());
        Ok((
            pools,
            positions,
            liquidation_threshold,
            liquidation_bonus,
            flash_loan_fee,
            paused,
        ))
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
        crate::rpc::oracle::normalize_asset(asset).unwrap_or_else(|_| asset.trim().to_uppercase())
    }

    /// Fetch fresh oracle prices for every asset in `assets`
    /// (deduplicated by symbol, sorted for deterministic errors).
    /// Any missing/stale price fails the whole fetch — price-dependent
    /// ops must not value a position with a substituted price.
    async fn prices_for<'a>(
        &self,
        assets: impl IntoIterator<Item = &'a str>,
    ) -> Result<HashMap<String, f64>, String> {
        let mut keys: Vec<String> = assets.into_iter().map(Self::price_key).collect();
        keys.sort();
        keys.dedup();
        let mut prices = HashMap::new();
        for key in keys {
            let (price, _source) = self.oracle.asset_price_usd(&key).await?;
            prices.insert(key, price);
        }
        Ok(prices)
    }

    /// Like [`Self::prices_for`] but `None` when any price is
    /// missing/stale (health recomputation on non-price-dependent ops).
    async fn maybe_prices_for<'a>(
        &self,
        assets: impl IntoIterator<Item = &'a str>,
    ) -> Option<HashMap<String, f64>> {
        self.prices_for(assets).await.ok()
    }

    /// Resolve token decimals (keyed by `Self::price_key(asset)`) from
    /// `TokenRegistry`, falling back to 12 for ZRAX or unregistered tokens.
    async fn decimals_for(&self, assets: &[String]) -> HashMap<String, u8> {
        let mut out = HashMap::new();
        for asset in assets {
            let key = Self::price_key(asset);
            if !out.contains_key(&key) {
                let dec = self.tokens.asset_decimals_or_default(asset).await;
                out.insert(key, dec);
            }
        }
        out
    }

    /// Risk decisions require actual registered asset metadata. A display
    /// fallback may be useful for legacy views but must never value debt or
    /// collateral used to authorize a balance-moving operation.
    async fn decimals_for_risk(&self, assets: &[String]) -> Result<HashMap<String, u8>, String> {
        let mut out = HashMap::new();
        let mut ordered = assets.to_vec();
        ordered.sort();
        ordered.dedup();
        for asset in &ordered {
            let dec = self.tokens.asset_decimals(asset).await?;
            if dec > crate::rpc::token::MAX_DECIMALS {
                return Err("Invalid asset decimal scale".to_string());
            }
            let key = Self::price_key(asset);
            if let Some(old) = out.insert(key, dec) {
                if old != dec {
                    return Err("Inconsistent asset decimal metadata".to_string());
                }
            }
        }
        Ok(out)
    }

    /// USD value of `amount` base units of `asset` at oracle prices:
    /// `amount / 10^decimals * price_usd` for every asset. A missing
    /// price values at 0 — callers on price-dependent paths fetch via
    /// `prices_for` first, which errors instead.
    fn value_usd(
        asset: &str,
        amount: u128,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> f64 {
        let key = Self::price_key(asset);
        match prices.get(&key) {
            Some(price) => {
                let dec = decimals
                    .get(&key)
                    .copied()
                    .unwrap_or(crate::rpc::token::DEFAULT_DECIMALS);
                amount as f64 / TokenRegistry::scale_factor(dec) * price
            }
            None => 0.0,
        }
    }

    /// Inverse of `value_usd`: base-unit amount of `asset` worth `usd`.
    fn amount_for_usd(
        asset: &str,
        usd: f64,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> u128 {
        if usd <= 0.0 {
            return 0;
        }
        let key = Self::price_key(asset);
        let Some(price) = prices.get(&key) else {
            return 0;
        };
        if *price <= 0.0 {
            return 0;
        }
        let dec = decimals
            .get(&key)
            .copied()
            .unwrap_or(crate::rpc::token::DEFAULT_DECIMALS);
        let raw = usd / price * TokenRegistry::scale_factor(dec);
        if raw >= u128::MAX as f64 {
            u128::MAX
        } else {
            raw as u128
        }
    }

    /// Batch 25 fixed-point USD value scaled by 1e9:
    /// amount / 10^decimals * price_e9, integer arithmetic (f64
    /// oracle median converted once). Missing price = 0 (callers on
    /// price-dependent paths fetch via `prices_for` first).
    fn value_usd_e9(
        asset: &str,
        amount: u128,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> u128 {
        let key = Self::price_key(asset);
        let Some(price) = prices.get(&key) else {
            return 0;
        };
        if !price.is_finite() || *price <= 0.0 {
            return 0;
        }
        let price_e9 = (price * 1_000_000_000.0).round() as u128;
        let dec = decimals
            .get(&key)
            .copied()
            .unwrap_or(crate::rpc::token::DEFAULT_DECIMALS);
        mul_div_u128(amount, price_e9, 10u128.pow(dec as u32)).unwrap_or(u128::MAX)
    }

    /// Inverse of `value_usd_e9`: base units worth `usd_e9`.
    fn amount_for_usd_e9(
        asset: &str,
        usd_e9: u128,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> u128 {
        let key = Self::price_key(asset);
        let Some(price) = prices.get(&key) else {
            return 0;
        };
        if !price.is_finite() || *price <= 0.0 || usd_e9 == 0 {
            return 0;
        }
        let price_e9 = (price * 1_000_000_000.0).round() as u128;
        if price_e9 == 0 {
            return 0;
        }
        let dec = decimals
            .get(&key)
            .copied()
            .unwrap_or(crate::rpc::token::DEFAULT_DECIMALS);
        // amount = usd_e9 * 10^dec / price_e9 (mul_div 256-bit).
        mul_div_u128(usd_e9, 10u128.pow(dec as u32), price_e9).unwrap_or(u128::MAX)
    }

    /// Current deterministic block height (pinned during replicated
    /// module execution, else latest stored block height).
    /// Batch 41: fallible — a corrupt tip row errors instead
    /// of reading as genesis height 0 (interest accrual
    /// against a fake height 0 would under-accrue silently).
    /// Empty chain still reads 0.
    async fn current_block(&self) -> Result<u64, String> {
        if let Some(h) = crate::core::module_log::deterministic_block_height() {
            Ok(h)
        } else {
            Ok(self
                .state
                .try_latest_block()
                .await?
                .map(|b| u64::try_from(b.height).unwrap_or(u64::MAX))
                .unwrap_or(0))
        }
    }

    /// Accrual clock (batch 57): pinned block timestamp
    /// during replicated execution, else latest block ts,
    /// else 0 (empty chain). Never wall clock, so local and
    /// replayed execution accrue identically for a given
    /// chain state and APY is independent of block time.
    async fn current_accrual_time(&self) -> Result<i64, String> {
        if let Some(t) = crate::core::module_log::deterministic_execution_time() {
            return Ok(t);
        }
        Ok(self
            .state
            .try_latest_block()
            .await?
            .map(|b| b.ts)
            .unwrap_or(0))
    }

    fn update_pool_rates_static(pool: &mut PoolData) {
        if pool.total_supplied == 0 {
            pool.utilization_rate = 0.0;
            pool.borrow_apy = 2.0;
            pool.supply_apy = 0.0;
            return;
        }
        pool.utilization_rate =
            (pool.total_borrowed as f64 / pool.total_supplied as f64).clamp(0.0, 1.0);
        pool.borrow_apy = 2.0 + (pool.utilization_rate * 20.0);
        let reserve_keep = (10_000 - RESERVE_FACTOR_BPS) as f64 / 10_000.0;
        pool.supply_apy =
            (pool.borrow_apy * pool.utilization_rate * reserve_keep).min(pool.borrow_apy);
    }

    /// Accrue pool borrow & supply interest indices over
    /// elapsed chain time `pool.last_accrual_time..now_secs`
    /// (batch 57). `current_block` is bookkeeping only.
    /// Supply interest is derived strictly from
    /// `borrow_interest * (1 - reserve_factor)` using
    /// normalized shares. An uninitialized `last_accrual_time`
    /// (-1) initializes the clock without
    /// charging for the unknown interval; a non-advancing
    /// clock accrues nothing (never negative interest).
    fn accrue_pool_at(
        pool: &mut PoolData,
        current_block: u64,
        now_secs: i64,
    ) -> Result<(), String> {
        if pool.last_accrual_time < 0 {
            pool.last_accrual_time = now_secs;
            if current_block > pool.last_accrual_block {
                pool.last_accrual_block = current_block;
            }
            Self::update_pool_rates_static(pool);
            return Ok(());
        }
        if now_secs <= pool.last_accrual_time {
            return Ok(());
        }
        let delta_secs = (now_secs - pool.last_accrual_time) as u128;
        let mut borrow_interest = 0u128;
        if pool.total_borrowed > 0 && pool.borrow_apy > 0.0 {
            let borrow_rate_annual =
                ((pool.borrow_apy / 100.0) * INDEX_SCALE as f64).round() as u128;
            let borrow_factor = mul_div_u128(borrow_rate_annual, delta_secs, SECONDS_PER_YEAR)?;
            borrow_interest = mul_div_u128(pool.total_borrowed, borrow_factor, INDEX_SCALE)?;
            let borrow_idx_delta = mul_div_u128(pool.borrow_index, borrow_factor, INDEX_SCALE)?;
            pool.borrow_index = pool
                .borrow_index
                .checked_add(borrow_idx_delta)
                .ok_or("Overflow updating borrow index")?;
            if pool.total_borrow_shares > 0 {
                pool.total_borrowed =
                    mul_div_u128(pool.total_borrow_shares, pool.borrow_index, INDEX_SCALE)?;
            } else {
                pool.total_borrowed = pool
                    .total_borrowed
                    .checked_add(borrow_interest)
                    .ok_or("Overflow accruing borrow interest")?;
            }
        }
        if pool.total_supplied > 0 && borrow_interest > 0 {
            let supply_interest =
                mul_div_u128(borrow_interest, 10_000 - RESERVE_FACTOR_BPS, 10_000)?;
            if supply_interest > 0 {
                let supply_idx_delta =
                    mul_div_u128(pool.supply_index, supply_interest, pool.total_supplied)?;
                pool.supply_index = pool
                    .supply_index
                    .checked_add(supply_idx_delta)
                    .ok_or("Overflow updating supply index")?;
                if pool.total_supply_shares > 0 {
                    pool.total_supplied =
                        mul_div_u128(pool.total_supply_shares, pool.supply_index, INDEX_SCALE)?;
                } else {
                    pool.total_supplied = pool
                        .total_supplied
                        .checked_add(supply_interest)
                        .ok_or("Overflow accruing supply interest")?;
                }
            }
        }
        pool.last_accrual_block = current_block;
        pool.last_accrual_time = now_secs;
        Self::update_pool_rates_static(pool);
        Ok(())
    }

    /// Apply pool supply/borrow index growth to a single user position via normalized shares.
    fn accrue_position_at(
        position: &mut Position,
        pools: &HashMap<String, PoolData>,
        current_block: u64,
    ) -> Result<(), String> {
        let mut supplied_assets: Vec<String> = position.supplied.keys().cloned().collect();
        supplied_assets.sort();
        for asset in supplied_assets {
            if let Some(pool) = pools.get(&asset) {
                let prev_amt = position.supplied.get(&asset).copied().unwrap_or(0);
                let shares = position
                    .supply_shares
                    .get(&asset)
                    .copied()
                    .unwrap_or_else(|| {
                        let user_idx = position
                            .supply_index
                            .get(&asset)
                            .copied()
                            .unwrap_or(INDEX_SCALE)
                            .max(1);
                        mul_div_u128(prev_amt, INDEX_SCALE, user_idx).unwrap_or(prev_amt)
                    });
                position.supply_shares.insert(asset.clone(), shares);
                let new_amt = mul_div_u128(shares, pool.supply_index, INDEX_SCALE)?;
                if new_amt > prev_amt {
                    let delta = new_amt - prev_amt;
                    position.supplied.insert(asset.clone(), new_amt);
                    let prev_accrued = position
                        .accrued_supply_interest
                        .get(&asset)
                        .copied()
                        .unwrap_or(0);
                    position
                        .accrued_supply_interest
                        .insert(asset.clone(), prev_accrued.saturating_add(delta));
                }
                position.supply_index.insert(asset, pool.supply_index);
            }
        }

        let mut borrowed_assets: Vec<String> = position.borrowed.keys().cloned().collect();
        borrowed_assets.sort();
        for asset in borrowed_assets {
            if let Some(pool) = pools.get(&asset) {
                let prev_amt = position.borrowed.get(&asset).copied().unwrap_or(0);
                let shares = position
                    .borrow_shares
                    .get(&asset)
                    .copied()
                    .unwrap_or_else(|| {
                        let user_idx = position
                            .borrow_index
                            .get(&asset)
                            .copied()
                            .unwrap_or(INDEX_SCALE)
                            .max(1);
                        mul_div_u128(prev_amt, INDEX_SCALE, user_idx).unwrap_or(prev_amt)
                    });
                position.borrow_shares.insert(asset.clone(), shares);
                let new_amt = mul_div_u128(shares, pool.borrow_index, INDEX_SCALE)?;
                if new_amt > prev_amt {
                    let delta = new_amt - prev_amt;
                    position.borrowed.insert(asset.clone(), new_amt);
                    let prev_accrued = position
                        .accrued_borrow_interest
                        .get(&asset)
                        .copied()
                        .unwrap_or(0);
                    position
                        .accrued_borrow_interest
                        .insert(asset.clone(), prev_accrued.saturating_add(delta));
                }
                position.borrow_index.insert(asset, pool.borrow_index);
            }
        }

        if current_block > position.last_accrual_block {
            position.last_accrual_block = current_block;
        }
        Ok(())
    }

    /// Accrue cloned pools + position up to `current_block` without
    /// mutating live state (used before move_leg and for read queries).
    fn accrue_cloned_for_position(
        pools: &HashMap<String, PoolData>,
        position: &Position,
        extra_assets: &[&str],
        current_block: u64,
        now_secs: i64,
    ) -> Result<(HashMap<String, PoolData>, Position), String> {
        let mut accrued_pools = pools.clone();
        let mut assets: Vec<String> = position
            .supplied
            .keys()
            .chain(position.borrowed.keys())
            .cloned()
            .collect();
        for &a in extra_assets {
            assets.push(a.to_string());
        }
        assets.sort();
        assets.dedup();
        for asset in &assets {
            if let Some(pool) = accrued_pools.get_mut(asset) {
                Self::accrue_pool_at(pool, current_block, now_secs)?;
            }
        }
        let mut accrued_pos = position.clone();
        Self::accrue_position_at(&mut accrued_pos, &accrued_pools, current_block)?;
        Ok((accrued_pools, accrued_pos))
    }

    /// Explicitly accrue interest on `asset` pool and all positions holding
    /// supply/debt in `asset` up to the current block height.
    pub async fn accrue_interest(&self, asset: &str) -> Result<(), String> {
        self.ensure_no_flash_loan_active("accrue_interest")?;
        let asset = canonical_asset(asset)?;
        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;
        let pool = pools
            .get_mut(&asset)
            .ok_or_else(|| "Pool not found".to_string())?;
        Self::accrue_pool_at(pool, current_block, now_secs)?;
        for pos in positions.values_mut() {
            if pos.supplied.contains_key(&asset) || pos.borrowed.contains_key(&asset) {
                Self::accrue_position_at(pos, &pools, current_block)?;
            }
        }
        Ok(())
    }

    // ===== Pool Management =====

    pub async fn create_pool(&self, req: CreatePoolRequest) -> Result<LendingPool, String> {
        self.ensure_no_flash_loan_active("create_pool")?;
        self.ensure_not_paused("create_pool").await?;
        crate::core::auth::require_operator(req.operator.as_deref())?;
        let asset = canonical_asset(&req.asset)?;
        if !req.collateral_factor.is_finite()
            || req.collateral_factor <= 0.0
            || req.collateral_factor > MAX_COLLATERAL_FACTOR
        {
            return Err(format!(
                "Collateral factor must be between 0 and {:.2}",
                MAX_COLLATERAL_FACTOR
            ));
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;

        // Validation
        if pools.contains_key(&asset) {
            return Err("Pool already exists".to_string());
        }

        let pool = PoolData {
            asset: asset.clone(),
            total_supplied: 0,
            total_borrowed: 0,
            total_supply_shares: 0,
            total_borrow_shares: 0,
            supply_apy: 0.0,
            borrow_apy: 2.0,
            utilization_rate: 0.0,
            collateral_factor: req.collateral_factor,
            last_accrual_block: current_block,
            last_accrual_time: if now_secs > 0 { now_secs } else { -1 },
            supply_index: INDEX_SCALE,
            borrow_index: INDEX_SCALE,
            bad_debt: 0,
        };

        pools.insert(asset, pool.clone());

        Ok(self.pool_to_response(&pool))
    }

    pub async fn get_pool(&self, asset: &str) -> Result<LendingPool, String> {
        let asset = canonical_asset(asset)?;
        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let pools = self.pools.read().await;
        let mut pool = pools
            .get(&asset)
            .cloned()
            .ok_or_else(|| "Pool not found".to_string())?;
        Self::accrue_pool_at(&mut pool, current_block, now_secs)?;
        Ok(self.pool_to_response(&pool))
    }

    pub async fn list_pools(&self) -> Result<PoolListResponse, String> {
        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let pools = self.pools.read().await;

        let pool_list: Vec<LendingPool> = pools
            .values()
            .map(|p| {
                let mut cloned = p.clone();
                let _ = Self::accrue_pool_at(&mut cloned, current_block, now_secs);
                self.pool_to_response(&cloned)
            })
            .collect();

        Ok(PoolListResponse {
            count: pool_list.len(),
            pools: pool_list,
        })
    }

    // ===== Supply & Borrow =====

    /// Supply asset to a pool: accrues interest up to the current block,
    /// then debits the user into the pool escrow holder before any ledger
    /// mutation; insufficient balance (or unknown token) fails with
    /// pool/position unchanged.
    pub async fn supply(&self, req: SupplyRequest) -> Result<SupplyResponse, String> {
        self.ensure_no_flash_loan_active("supply")?;
        self.ensure_not_paused("supply").await?;
        let asset = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        // Validate and accrue on clones before moving balance so failed
        // transfers leave live state untouched.
        let mut pool = pools
            .get(&asset)
            .cloned()
            .ok_or_else(|| "Pool not found".to_string())?;
        Self::accrue_pool_at(&mut pool, current_block, now_secs)?;

        let mut accrued_pools = pools.clone();
        accrued_pools.insert(asset.clone(), pool.clone());

        let mut pos = positions
            .get(&req.user)
            .cloned()
            .unwrap_or_else(|| Position {
                user: req.user.clone(),
                supplied: HashMap::new(),
                borrowed: HashMap::new(),
                collateral: HashMap::new(),
                supply_shares: HashMap::new(),
                borrow_shares: HashMap::new(),
                health_factor: 100.0,
                supply_index: HashMap::new(),
                borrow_index: HashMap::new(),
                accrued_supply_interest: HashMap::new(),
                accrued_borrow_interest: HashMap::new(),
                last_accrual_block: current_block,
            });
        // Accrue any pools referenced by this position.
        let mut pos_assets: Vec<String> = pos
            .supplied
            .keys()
            .chain(pos.borrowed.keys())
            .cloned()
            .collect();
        pos_assets.sort();
        pos_assets.dedup();
        for a in &pos_assets {
            if a != &asset {
                if let Some(p) = accrued_pools.get_mut(a) {
                    Self::accrue_pool_at(p, current_block, now_secs)?;
                }
            }
        }
        Self::accrue_position_at(&mut pos, &accrued_pools, current_block)?;

        let minted_shares = mul_div_u128(amount, INDEX_SCALE, pool.supply_index)?;
        if minted_shares == 0 {
            return Err("Supply amount too small to mint shares".to_string());
        }
        let new_pool_shares = pool
            .total_supply_shares
            .checked_add(minted_shares)
            .ok_or("Overflow in supply shares")?;
        let new_pool_supplied = pool
            .total_supplied
            .checked_add(amount)
            .ok_or("Overflow in calculation")?;
        let current_supplied = pos.supplied.get(&asset).copied().unwrap_or(0);
        let new_balance = current_supplied
            .checked_add(amount)
            .ok_or("Overflow in calculation")?;
        let current_shares = pos.supply_shares.get(&asset).copied().unwrap_or(0);
        let new_user_shares = current_shares
            .checked_add(minted_shares)
            .ok_or("Overflow in user supply shares")?;

        // Move the leg into isolated pool escrow (locks held, so validated state cannot shift).
        self.move_leg(&asset, &req.user, &pool_escrow_account(&asset), amount)
            .await
            .map_err(|e| format!("Supply debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        pool.total_supplied = new_pool_supplied;
        pool.total_supply_shares = new_pool_shares;
        Self::update_pool_rates_static(&mut pool);
        let supply_apy = pool.supply_apy;
        let supply_index = pool.supply_index;
        accrued_pools.insert(asset.clone(), pool);
        *pools = accrued_pools;

        pos.supplied.insert(asset.clone(), new_balance);
        pos.supply_shares.insert(asset.clone(), new_user_shares);
        pos.supply_index.insert(asset.clone(), supply_index);
        pos.last_accrual_block = current_block;
        positions.insert(req.user.clone(), pos);

        Ok(SupplyResponse {
            success: true,
            asset,
            amount: amount.to_string(),
            supply_apy,
            new_balance: new_balance.to_string(),
        })
    }

    /// Withdraw supplied asset (including accrued interest) from a pool:
    /// accrues interest to the current block, checks supplied balance and
    /// pool liquidity, pays out from pool escrow before mutating ledger.
    pub async fn withdraw(&self, req: WithdrawRequest) -> Result<WithdrawResponse, String> {
        self.ensure_no_flash_loan_active("withdraw")?;
        let asset = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        if !pools.contains_key(&asset) {
            return Err("Pool not found".to_string());
        }
        let orig_pos = positions
            .get(&req.user)
            .ok_or_else(|| "User has no position".to_string())?;

        let (mut accrued_pools, mut pos) = Self::accrue_cloned_for_position(
            &pools,
            orig_pos,
            &[asset.as_str()],
            current_block,
            now_secs,
        )?;

        let user_supplied = pos.supplied.get(&asset).copied().unwrap_or(0);
        if user_supplied < amount {
            return Err(format!(
                "Insufficient supplied balance: has {}, requested {}",
                user_supplied, amount
            ));
        }

        let (available, supply_index) = {
            let pool = accrued_pools.get(&asset).unwrap();
            let avail = pool
                .total_supplied
                .checked_sub(pool.total_borrowed)
                .ok_or("Pool accounting inconsistent: borrowed exceeds supplied")?;
            (avail, pool.supply_index)
        };
        if available < amount {
            return Err("Insufficient liquidity in pool".to_string());
        }

        self.move_leg(&asset, &pool_escrow_account(&asset), &req.user, amount)
            .await
            .map_err(|e| format!("Withdraw payout failed (escrow insufficient?): {}", e))?;

        let remaining_balance = user_supplied - amount;
        let cur_shares = pos.supply_shares.get(&asset).copied().unwrap_or(0);
        let burn_shares = if remaining_balance == 0 {
            cur_shares
        } else {
            std::cmp::min(
                cur_shares,
                mul_div_u128_ceil(amount, INDEX_SCALE, supply_index)?,
            )
        };
        let accrued_interest = pos
            .accrued_supply_interest
            .get(&asset)
            .copied()
            .unwrap_or(0);

        let supply_apy = {
            let pool = accrued_pools.get_mut(&asset).unwrap();
            pool.total_supplied = pool.total_supplied.saturating_sub(amount);
            pool.total_supply_shares = pool.total_supply_shares.saturating_sub(burn_shares);
            Self::update_pool_rates_static(pool);
            pool.supply_apy
        };
        *pools = accrued_pools;

        pos.supplied.insert(asset.clone(), remaining_balance);
        pos.supply_shares
            .insert(asset.clone(), cur_shares.saturating_sub(burn_shares));
        positions.insert(req.user.clone(), pos);

        Ok(WithdrawResponse {
            success: true,
            asset,
            amount: amount.to_string(),
            supply_apy,
            remaining_balance: remaining_balance.to_string(),
            accrued_interest: accrued_interest.to_string(),
        })
    }

    /// Borrow asset against deposited collateral, valued in USD at
    /// the oracle median price (fails without a fresh price). Accrues
    /// interest up to current block first; enforces post-borrow health
    /// factor >= liquidation_threshold; paid out of pool escrow.
    pub async fn borrow(&self, req: BorrowRequest) -> Result<BorrowResponse, String> {
        self.ensure_no_flash_loan_active("borrow")?;
        self.ensure_not_paused("borrow").await?;
        let asset_name = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let min_hf = self.params.read().await.liquidation_threshold;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        if !pools.contains_key(&asset_name) {
            return Err("Pool not found".to_string());
        }
        let orig_pos = positions
            .get(&req.user)
            .ok_or_else(|| "User has no collateral deposited".to_string())?;

        let (mut accrued_pools, mut pos) = Self::accrue_cloned_for_position(
            &pools,
            orig_pos,
            &[asset_name.as_str()],
            current_block,
            now_secs,
        )?;

        // Check pool and liquidity after accrual
        let (borrow_apy, borrow_index) = {
            let pool = accrued_pools.get(&asset_name).unwrap();
            let available = pool
                .total_supplied
                .checked_sub(pool.total_borrowed)
                .ok_or("Pool accounting inconsistent: borrowed exceeds supplied")?;
            if available < amount {
                return Err("Insufficient liquidity in pool".to_string());
            }
            (pool.borrow_apy, pool.borrow_index)
        };

        // Price-dependent (phase 6 multi-asset): require a fresh
        // oracle median for the requested asset AND every collateral
        // / existing-debt asset in the position. Any missing/stale
        // price fails safely — no $1/1:1 substitution.
        let mut price_assets = vec![asset_name.clone()];
        price_assets.extend(pos.collateral.keys().cloned());
        price_assets.extend(pos.borrowed.keys().cloned());
        let prices = self
            .prices_for(price_assets.iter().map(|a| a.as_str()))
            .await?;
        let decimals = self.decimals_for_risk(&price_assets).await?;

        // Use the exact projected post-borrow ratio for the risk decision
        // rather than a floating-point estimate of total collateral/debt.
        let current_asset_borrowed = pos.borrowed.get(&asset_name).copied().unwrap_or(0);
        let total_borrowed = current_asset_borrowed
            .checked_add(amount)
            .ok_or("Overflow in calculation")?;
        let added_shares = mul_div_u128_ceil(amount, INDEX_SCALE, borrow_index)?;

        let mut projected_pos = pos.clone();
        projected_pos
            .borrowed
            .insert(asset_name.clone(), total_borrowed);
        let projected_bps =
            self.health_bps_checked(&projected_pos, &accrued_pools, &prices, &decimals)?;
        if projected_bps < 10_000 {
            return Err(
                "Insufficient collateral: projected borrow exceeds borrowing power".to_string(),
            );
        }
        let projected_hf = if projected_bps >= 1_000_000 {
            100.0
        } else {
            projected_bps as f64 / 10_000.0
        };
        let min_bps = (min_hf * 10_000.0).round() as u128;
        if projected_bps < min_bps {
            return Err(format!(
                "Borrow would leave health below liquidation threshold ({} bps < {} bps)",
                projected_bps, min_bps
            ));
        }

        // Pay out from pool escrow first; failure = no mutation.
        self.move_leg(
            &asset_name,
            &pool_escrow_account(&asset_name),
            &req.user,
            amount,
        )
        .await
        .map_err(|e| format!("Borrow payout failed (escrow insufficient?): {}", e))?;

        // Mutate ledger (cannot fail from here on).
        {
            let pool = accrued_pools.get_mut(&asset_name).unwrap();
            pool.total_borrowed += amount;
            pool.total_borrow_shares = pool.total_borrow_shares.saturating_add(added_shares);
            Self::update_pool_rates_static(pool);
        };
        *pools = accrued_pools;

        let cur_bshares = pos.borrow_shares.get(&asset_name).copied().unwrap_or(0);
        pos.borrowed.insert(asset_name.clone(), total_borrowed);
        pos.borrow_shares
            .insert(asset_name.clone(), cur_bshares.saturating_add(added_shares));
        pos.borrow_index.insert(asset_name.clone(), borrow_index);
        pos.health_factor = projected_hf;
        let health_factor = pos.health_factor;
        positions.insert(req.user.clone(), pos);

        Ok(BorrowResponse {
            success: true,
            asset: asset_name,
            amount: amount.to_string(),
            borrow_apy,
            health_factor,
            total_borrowed: total_borrowed.to_string(),
        })
    }

    /// Deposit collateral: accrues any existing supply/borrow interest
    /// first, then debits the user into the collateral escrow holder before
    /// any ledger mutation; insufficient balance fails with position unchanged.
    pub async fn deposit_collateral(
        &self,
        req: DepositCollateralRequest,
    ) -> Result<PositionResponse, String> {
        self.ensure_no_flash_loan_active("deposit_collateral")?;
        self.ensure_not_paused("deposit_collateral").await?;
        let asset = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        // Check pool exists
        if !pools.contains_key(&asset) {
            return Err("Asset not supported".to_string());
        }

        let orig_pos = positions
            .get(&req.user)
            .cloned()
            .unwrap_or_else(|| Position {
                user: req.user.clone(),
                supplied: HashMap::new(),
                borrowed: HashMap::new(),
                collateral: HashMap::new(),
                supply_shares: HashMap::new(),
                borrow_shares: HashMap::new(),
                health_factor: 100.0,
                supply_index: HashMap::new(),
                borrow_index: HashMap::new(),
                accrued_supply_interest: HashMap::new(),
                accrued_borrow_interest: HashMap::new(),
                last_accrual_block: current_block,
            });
        let (accrued_pools, mut pos) =
            Self::accrue_cloned_for_position(&pools, &orig_pos, &[], current_block, now_secs)?;

        let current = pos.collateral.get(&asset).copied().unwrap_or(0);
        let new_collateral = current
            .checked_add(amount)
            .ok_or("Overflow in calculation")?;

        self.move_leg(
            &asset,
            &req.user,
            &collateral_escrow_account(&asset),
            amount,
        )
        .await
        .map_err(|e| format!("Collateral debit failed: {}", e))?;

        *pools = accrued_pools;
        pos.collateral.insert(asset, new_collateral);

        // Update health factor when fresh prices exist for every
        // position asset; otherwise leave the last computed value
        // (deposit itself needs no price).
        let price_assets: Vec<String> = pos
            .collateral
            .keys()
            .chain(pos.borrowed.keys())
            .cloned()
            .collect();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        let decimals = self.decimals_for(&price_assets).await;
        if let Some(prices) = &prices {
            pos.health_factor =
                self.calculate_health_factor_internal(&pos, &pools, prices, &decimals);
        }
        let resp = self.position_to_response(&pos, &pools, prices.as_ref(), &decimals);
        positions.insert(req.user.clone(), pos);

        Ok(resp)
    }

    /// Withdraw deposited collateral: accrues interest first, checks remaining
    /// health factor >= liquidation_threshold if the user still has any debt
    /// (requiring fresh oracle prices for all position assets), then transfers
    /// from collateral escrow back to the user.
    pub async fn withdraw_collateral(
        &self,
        req: WithdrawCollateralRequest,
    ) -> Result<PositionResponse, String> {
        self.ensure_no_flash_loan_active("withdraw_collateral")?;
        let asset = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let min_hf = self.params.read().await.liquidation_threshold;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let orig_pos = positions
            .get(&req.user)
            .ok_or_else(|| "User has no position".to_string())?;
        let (accrued_pools, mut pos) =
            Self::accrue_cloned_for_position(&pools, orig_pos, &[], current_block, now_secs)?;

        let current_collateral = pos.collateral.get(&asset).copied().unwrap_or(0);
        if current_collateral < amount {
            return Err(format!(
                "Insufficient deposited collateral: has {}, requested {}",
                current_collateral, amount
            ));
        }
        let remaining_collateral = current_collateral - amount;
        if remaining_collateral == 0 {
            pos.collateral.remove(&asset);
        } else {
            pos.collateral.insert(asset.clone(), remaining_collateral);
        }

        let has_debt = pos.borrowed.values().any(|&v| v > 0);
        let price_assets: Vec<String> = pos
            .collateral
            .keys()
            .chain(pos.borrowed.keys())
            .cloned()
            .collect();
        let decimals = if has_debt {
            self.decimals_for_risk(&price_assets).await?
        } else {
            self.decimals_for(&price_assets).await
        };
        let prices = if has_debt {
            let p = self
                .prices_for(price_assets.iter().map(|a| a.as_str()))
                .await?;
            let new_bps = self.health_bps_checked(&pos, &accrued_pools, &p, &decimals)?;
            let new_hf = if new_bps >= 1_000_000 {
                100.0
            } else {
                new_bps as f64 / 10_000.0
            };
            let min_bps = (min_hf * 10_000.0).round() as u128;
            if new_bps < min_bps {
                return Err(format!(
                    "Collateral withdrawal would drop health to {} bps (minimum {} bps)",
                    new_bps, min_bps
                ));
            }
            pos.health_factor = new_hf;
            Some(p)
        } else {
            pos.health_factor = 100.0;
            self.maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
                .await
        };

        self.move_leg(
            &asset,
            &collateral_escrow_account(&asset),
            &req.user,
            amount,
        )
        .await
        .map_err(|e| format!("Collateral withdrawal payout failed: {}", e))?;

        *pools = accrued_pools;
        let resp = self.position_to_response(&pos, &pools, prices.as_ref(), &decimals);
        positions.insert(req.user.clone(), pos);
        Ok(resp)
    }

    /// Repay borrowed asset (capped at accrued outstanding debt): accrues
    /// interest up to the current block, debits the user into the pool
    /// escrow holder before any ledger mutation; insufficient balance fails
    /// with debt unchanged.
    pub async fn repay(&self, req: RepayRequest) -> Result<SupplyResponse, String> {
        self.ensure_no_flash_loan_active("repay")?;
        let asset_name = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        // Validate pool + debt first.
        if !pools.contains_key(&asset_name) {
            return Err("Pool not found".to_string());
        }
        let orig_pos = positions
            .get(&req.user)
            .ok_or_else(|| "User has no position".to_string())?;

        let (mut accrued_pools, mut pos) = Self::accrue_cloned_for_position(
            &pools,
            orig_pos,
            &[asset_name.as_str()],
            current_block,
            now_secs,
        )?;

        let borrowed = pos.borrowed.get(&asset_name).copied().unwrap_or(0);
        if borrowed == 0 {
            return Err("No debt to repay".to_string());
        }

        let repay_amount = std::cmp::min(amount, borrowed);
        let new_balance = borrowed - repay_amount;

        self.move_leg(
            &asset_name,
            &req.user,
            &pool_escrow_account(&asset_name),
            repay_amount,
        )
        .await
        .map_err(|e| format!("Repay debit failed: {}", e))?;

        // Mutate ledger (cannot fail from here on).
        let borrow_index = accrued_pools.get(&asset_name).unwrap().borrow_index;
        let cur_bshares = pos.borrow_shares.get(&asset_name).copied().unwrap_or(0);
        let burn_shares = if new_balance == 0 {
            cur_bshares
        } else {
            std::cmp::min(
                cur_bshares,
                mul_div_u128(repay_amount, INDEX_SCALE, borrow_index)?,
            )
        };

        let supply_apy = {
            let pool = accrued_pools.get_mut(&asset_name).unwrap();
            pool.total_borrowed = pool.total_borrowed.saturating_sub(repay_amount);
            pool.total_borrow_shares = pool.total_borrow_shares.saturating_sub(burn_shares);
            Self::update_pool_rates_static(pool);
            pool.supply_apy
        };
        *pools = accrued_pools;

        pos.borrowed.insert(asset_name.clone(), new_balance);
        pos.borrow_shares
            .insert(asset_name.clone(), cur_bshares.saturating_sub(burn_shares));
        pos.borrow_index.insert(asset_name.clone(), borrow_index);
        let price_assets: Vec<String> = pos
            .collateral
            .keys()
            .chain(pos.borrowed.keys())
            .cloned()
            .collect();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        let decimals = self.decimals_for(&price_assets).await;
        if let Some(prices) = &prices {
            pos.health_factor =
                self.calculate_health_factor_internal(&pos, &pools, prices, &decimals);
        }
        positions.insert(req.user.clone(), pos);

        Ok(SupplyResponse {
            success: true,
            asset: asset_name,
            amount: repay_amount.to_string(),
            supply_apy,
            new_balance: new_balance.to_string(),
        })
    }

    // ===== Flash Loans =====

    /// Distribute a flash-loan fee to suppliers through the pool
    /// supply index (same mechanics as supply-interest accrual), so
    /// `total_supplied` grows by (up to rounding) the fee instead of
    /// the fee sitting unaccounted in the escrow.
    fn distribute_flash_fee(pool: &mut PoolData, fee: u128) -> Result<(), String> {
        if fee == 0 {
            return Ok(());
        }
        if pool.total_supplied == 0 || pool.total_supply_shares == 0 {
            return Err("flash-loan fee cannot be distributed: pool has no suppliers".to_string());
        }
        let idx_delta = mul_div_u128(pool.supply_index, fee, pool.total_supplied)?;
        pool.supply_index = pool
            .supply_index
            .checked_add(idx_delta)
            .ok_or("Overflow distributing flash-loan fee")?;
        pool.total_supplied =
            mul_div_u128(pool.total_supply_shares, pool.supply_index, INDEX_SCALE)?;
        Self::update_pool_rates_static(pool);
        Ok(())
    }

    /// Flash loan (any asset): disburse pool escrow -> borrower,
    /// invoke the borrower's registered callback (if any) with the
    /// funds in the borrower's account, then pull `amount + fee`
    /// back into the escrow and distribute the fee to suppliers.
    ///
    /// Atomicity: callback error or a post-callback borrower balance
    /// below `amount + fee` (under-/no-repay) reverts the whole
    /// loan — journaled callback transfers are reversed, lending and
    /// token snapshots taken before disbursement are restored, and
    /// when no ambient block transaction is already open the loan
    /// runs inside one that is rolled back on failure (reverting
    /// native balance effects). Inside an ambient block transaction
    /// the journal + snapshot restore is the revert mechanism, so
    /// callbacks must move balances through `FlashLoanContext`.
    /// Nested flash loans and other lending mutations during the
    /// callback are rejected by the reentrancy guard.
    pub async fn flash_loan(&self, req: FlashLoanRequest) -> Result<FlashLoanResponse, String> {
        if self.flash_active.swap(true, Ordering::SeqCst) {
            return Err("reentrant flash loan rejected while a flash loan is active".to_string());
        }
        let _guard = FlashLoanGuard(self.flash_active.clone());
        self.flash_loan_inner(req).await
    }

    async fn flash_loan_inner(&self, req: FlashLoanRequest) -> Result<FlashLoanResponse, String> {
        self.ensure_not_paused("flash_loan").await?;
        let asset = canonical_asset(&req.asset)?;
        let amount = req
            .amount
            .parse::<u128>()
            .map_err(|_| "Invalid amount".to_string())?;
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let user = req
            .user
            .as_deref()
            .filter(|u| !u.is_empty() && !u.starts_with("system:"))
            .ok_or("Flash loan requires 'user' (borrower account)")?
            .to_string();

        // Callback resolution: registered hook (in-process or WASM
        // borrower contract) runs; callback_data with no hook is an
        // error, never silently ignored.
        let callback = self.flash_callbacks.read().await.get(&user).cloned();
        let wasm_callback = if callback.is_none() {
            self.flash_wasm_callbacks.read().await.get(&user).cloned()
        } else {
            None
        };
        if callback.is_none()
            && wasm_callback.is_none()
            && req
                .callback_data
                .as_deref()
                .map(|d| !d.is_empty())
                .unwrap_or(false)
        {
            return Err(format!(
                "flash loan callback_data supplied but no callback is registered for borrower {}",
                user
            ));
        }

        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let mut pool = {
            let pools = self.pools.read().await;
            pools
                .get(&asset)
                .cloned()
                .ok_or_else(|| "Pool not found".to_string())?
        };
        Self::accrue_pool_at(&mut pool, current_block, now_secs)?;
        let available = pool
            .total_supplied
            .checked_sub(pool.total_borrowed)
            .ok_or("Pool accounting inconsistent: borrowed exceeds supplied")?;
        if available < amount {
            return Err("Insufficient liquidity for flash loan".to_string());
        }

        // Exact integer fee (ceil of amount * fee_bps / 10_000); the
        // f64 param is converted to bps once instead of multiplying
        // a lossy f64 amount.
        let fee_bps = (self.params.read().await.flash_loan_fee * 10_000.0).round();
        if !fee_bps.is_finite() || fee_bps < 0.0 || fee_bps > 10_000.0 {
            return Err("Invalid flash loan fee parameter".to_string());
        }
        let fee = mul_div_u128_ceil(amount, fee_bps as u128, 10_000)?;
        let total_repayment = amount.checked_add(fee).ok_or("Overflow in calculation")?;
        // Pre-validate fee distribution so it cannot fail after the
        // repayment leg has moved.
        {
            let mut probe = pool.clone();
            Self::distribute_flash_fee(&mut probe, fee)?;
        }

        let escrow = pool_escrow_account(&asset);
        let escrow_balance = self.asset_balance(&asset, &escrow).await?;
        if escrow_balance < amount {
            return Err(format!(
                "Insufficient escrow balance for flash loan: has {}, needs {}",
                escrow_balance, amount
            ));
        }

        // Pre-loan snapshots for revert (in-memory module state is
        // not covered by the ambient transaction).
        let lending_snapshot = self.snapshot().await;
        let token_snapshot = self.tokens.snapshot().await;
        // Standalone (non-replicated) execution: run inside an
        // ambient transaction so native callback effects revert
        // with the loan. Inside a block transaction we cannot nest;
        // journal + snapshot restore below is the revert path.
        let mut ambient_guard = if self.state.ambient_tx_active() {
            None
        } else {
            Some(self.state.begin_ambient_tx_guard().await?)
        };

        let journal: Arc<tokio::sync::Mutex<Vec<FlashJournalLeg>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let callback_invoked = callback.is_some() || wasm_callback.is_some();

        let outcome: Result<(), String> = async {
            // Leg 1: escrow -> borrower.
            self.move_leg(&asset, &escrow, &user, amount)
                .await
                .map_err(|e| format!("Flash loan disbursement failed: {}", e))?;

            // Borrower hook with the funds in the borrower's account.
            if let Some(callback) = callback {
                let ctx = FlashLoanContext {
                    asset: asset.clone(),
                    amount,
                    fee,
                    total_repayment,
                    user: user.clone(),
                    callback_data: req.callback_data.clone(),
                    lending: self.clone(),
                    journal: journal.clone(),
                };
                callback(ctx)
                    .await
                    .map_err(|e| format!("flash loan callback failed: {}", e))?;
            } else if let Some(bytecode) = wasm_callback {
                // External borrower contract: runs against a balance
                // snapshot, legs applied + journaled on success
                // (see run_flash_loan_wasm_callback).
                self.run_flash_loan_wasm_callback(
                    &asset,
                    &user,
                    amount,
                    fee,
                    total_repayment,
                    req.callback_data.clone(),
                    bytecode,
                    &journal,
                )
                .await?;
            }

            // Repayment invariant: borrower must cover amount + fee
            // now (it may have earned the fee during the callback;
            // no pre-held-fee requirement).
            let borrower_balance = self.asset_balance(&asset, &user).await?;
            if borrower_balance < total_repayment {
                return Err(format!(
                    "flash loan under-repaid: borrower holds {}, repayment is {} (amount {} + fee {}); loan reverted",
                    borrower_balance, total_repayment, amount, fee
                ));
            }
            // Leg 2: borrower -> escrow amount + fee.
            self.move_leg(&asset, &user, &escrow, total_repayment)
                .await
                .map_err(|e| format!("Flash loan repayment failed: {}", e))?;

            // Fee accounting: distribute to suppliers via supply index.
            let mut pools = self.pools.write().await;
            let live_pool = pools
                .get_mut(&asset)
                .ok_or_else(|| "Pool not found".to_string())?;
            Self::accrue_pool_at(live_pool, current_block, now_secs)?;
            Self::distribute_flash_fee(live_pool, fee)?;
            Ok(())
        }
        .await;

        match outcome {
            Ok(()) => {
                if let Some(guard) = ambient_guard.take() {
                    // Ambiguous on error (commit may have landed):
                    // do not restore snapshots over possibly-committed
                    // balances; surface it for reload/recheck.
                    guard.commit().await.map_err(|e| {
                        format!(
                            "flash loan executed but ambient commit failed (ambiguous, reload state before retrying): {}",
                            e
                        )
                    })?;
                }
                Ok(FlashLoanResponse {
                    success: true,
                    amount: amount.to_string(),
                    fee: fee.to_string(),
                    total_repayment: total_repayment.to_string(),
                    callback_invoked,
                })
            }
            Err(e) => {
                let mut rollback_errors: Vec<String> = Vec::new();
                if let Some(guard) = ambient_guard.take() {
                    // Reverts every native balance effect (disbursement
                    // + callback transfers).
                    if let Err(re) = guard.rollback().await {
                        rollback_errors.push(format!("ambient rollback: {}", re));
                    }
                } else {
                    // Inside a block transaction: reverse journaled
                    // callback legs, then pull the principal back.
                    // (Token balances are additionally restored from
                    // snapshot below; native legs need the journal.)
                    let legs = journal.lock().await.clone();
                    for (leg_asset, from, to, leg_amount) in legs.iter().rev() {
                        if let Err(re) = self.move_leg(leg_asset, to, from, *leg_amount).await {
                            rollback_errors.push(format!(
                                "journal reversal {} {} -> {}: {}",
                                leg_amount, to, from, re
                            ));
                        }
                    }
                    if is_native(&asset) {
                        match self.asset_balance(&asset, &user).await {
                            Ok(balance) => {
                                let pull = balance.min(amount);
                                if pull > 0 {
                                    if let Err(re) =
                                        self.move_leg(&asset, &user, &escrow, pull).await
                                    {
                                        rollback_errors
                                            .push(format!("principal pull-back: {}", re));
                                    }
                                }
                                if pull < amount {
                                    rollback_errors.push(format!(
                                        "principal shortfall: recovered {} of {} from borrower",
                                        pull, amount
                                    ));
                                }
                            }
                            Err(re) => rollback_errors.push(format!("balance check: {}", re)),
                        }
                    }
                }
                if let Err(re) = self.restore_inner(lending_snapshot).await {
                    rollback_errors.push(format!("lending snapshot restore: {}", re));
                }
                if let Err(re) = self.tokens.restore(token_snapshot).await {
                    rollback_errors.push(format!("token snapshot restore: {}", re));
                }
                if rollback_errors.is_empty() {
                    Err(e)
                } else {
                    Err(format!(
                        "{} (ROLLBACK INCOMPLETE: {})",
                        e,
                        rollback_errors.join("; ")
                    ))
                }
            }
        }
    }

    // ===== Liquidations =====

    /// Liquidate an unhealthy position at oracle median prices
    /// (batch 25 partial): close factor 50% of the debt asset (full
    /// close only when total collateral value < total debt value),
    /// liquidator repays that amount into the debt pool escrow and
    /// receives seized collateral worth repaid + bonus, proportional
    /// across collateral assets (debt asset first, then sorted).
    /// If collateral is exhausted with debt remaining (any asset),
    /// the remainder is written off into each pool's `bad_debt`
    /// ledger instead of lingering as phantom borrowed. Forbids
    /// self-liquidation; allowed while paused. Any leg failure
    /// rolls back prior transfers and leaves state unchanged.
    pub async fn liquidate(&self, req: LiquidateRequest) -> Result<LiquidateResponse, String> {
        self.ensure_no_flash_loan_active("liquidate")?;
        if req.liquidator == req.user {
            return Err("Self-liquidation is not allowed".to_string());
        }
        let debt_asset = canonical_asset(&req.asset)?;
        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let params = *self.params.read().await;
        let mut pools = self.pools.write().await;
        let mut positions = self.positions.write().await;

        let orig_pos = positions
            .get(&req.user)
            .ok_or_else(|| "User has no position".to_string())?;
        if !pools.contains_key(&debt_asset) {
            return Err("Pool not found".to_string());
        }

        let (mut accrued_pools, mut pos) = Self::accrue_cloned_for_position(
            &pools,
            orig_pos,
            &[debt_asset.as_str()],
            current_block,
            now_secs,
        )?;

        // Fresh prices for debt asset + every collateral/debt asset.
        let mut price_assets = vec![debt_asset.clone()];
        price_assets.extend(pos.collateral.keys().cloned());
        price_assets.extend(pos.borrowed.keys().cloned());
        let prices = self
            .prices_for(price_assets.iter().map(|a| a.as_str()))
            .await?;
        let decimals = self.decimals_for_risk(&price_assets).await?;

        // Health comparison retains small base units. Settlement below
        // the existing USD-e9 settlement precision is blocked explicitly
        // rather than allowing a zero-value repayment to seize collateral.
        let health_bps = self.health_bps_checked(&pos, &accrued_pools, &prices, &decimals)?;
        let threshold_bps = (params.liquidation_threshold * 10_000.0).round() as u128;
        if health_bps >= threshold_bps {
            return Err(format!(
                "Position is healthy (health {} bps, threshold {} bps)",
                health_bps, threshold_bps
            ));
        }
        let debt = pos.borrowed.get(&debt_asset).copied().unwrap_or(0);
        if debt == 0 {
            return Err("No debt to liquidate".to_string());
        }
        let bonus_bps = (params.liquidation_bonus * 10_000.0).round() as u128;
        // Totals for the underwater (full-close) test.
        let mut collateral_value_e9: u128 = 0;
        for (asset, &amount) in pos.collateral.iter() {
            collateral_value_e9 = collateral_value_e9
                .saturating_add(Self::value_usd_e9(asset, amount, &prices, &decimals));
        }
        let mut total_debt_value_e9: u128 = 0;
        for (asset, &amount) in pos.borrowed.iter() {
            total_debt_value_e9 = total_debt_value_e9
                .saturating_add(Self::value_usd_e9(asset, amount, &prices, &decimals));
        }
        if total_debt_value_e9 == 0 {
            return Err(
                "Debt is below liquidation settlement precision; repay normally".to_string(),
            );
        }
        let underwater = collateral_value_e9 < total_debt_value_e9;
        let close_target = if underwater {
            debt
        } else {
            mul_div_u128(debt, CLOSE_FACTOR_BPS, 10_000)
                .unwrap_or(debt)
                .max(1)
                .min(debt)
        };
        // Cap repay so seized value (repay + bonus) fits collateral.
        let max_seize_value_e9 = collateral_value_e9;
        let max_repay_value_e9 =
            mul_div_u128(max_seize_value_e9, 10_000, 10_000 + bonus_bps).unwrap_or(0);
        let max_repay =
            Self::amount_for_usd_e9(&debt_asset, max_repay_value_e9, &prices, &decimals).min(debt);
        let repay = close_target.min(max_repay);
        let repay_value_e9 = Self::value_usd_e9(&debt_asset, repay, &prices, &decimals);
        if repay > 0 && repay_value_e9 == 0 {
            return Err(
                "Repayment is below liquidation settlement precision; repay normally".to_string(),
            );
        }
        // If repay was capped by collateral value, seize ALL
        // collateral explicitly: recomputing seize from the capped
        // repay loses dust to rounding and would leave the position
        // with debt + dust collateral instead of a bad-debt close.
        let seize_target_e9 = if repay < close_target {
            collateral_value_e9
        } else {
            mul_div_u128(repay_value_e9, 10_000 + bonus_bps, 10_000).unwrap_or(0)
        };
        let bonus_value_e9 = seize_target_e9.saturating_sub(repay_value_e9);
        let bonus = Self::amount_for_usd_e9(&debt_asset, bonus_value_e9, &prices, &decimals);

        // Seize legs proportional to seize_target_e9 (debt asset
        // first, then other collateral sorted by name).
        let mut collateral_assets: Vec<String> = pos.collateral.keys().cloned().collect();
        collateral_assets.sort();
        collateral_assets.sort_by_key(|a| *a != debt_asset);
        let mut seize_legs: Vec<(String, u128)> = Vec::new();
        let mut remaining_e9 = seize_target_e9;
        for asset in &collateral_assets {
            if remaining_e9 == 0 {
                break;
            }
            let available = pos.collateral.get(asset).copied().unwrap_or(0);
            if available == 0 {
                continue;
            }
            let seize = available.min(Self::amount_for_usd_e9(
                asset,
                remaining_e9,
                &prices,
                &decimals,
            ));
            if seize > 0 {
                remaining_e9 = remaining_e9
                    .saturating_sub(Self::value_usd_e9(asset, seize, &prices, &decimals));
                seize_legs.push((asset.clone(), seize));
            }
        }
        // Collateral exhausted? (every collateral balance seized)
        let collateral_exhausted = collateral_assets.iter().all(|asset| {
            let available = pos.collateral.get(asset).copied().unwrap_or(0);
            let seized = seize_legs
                .iter()
                .find(|(a, _)| a == asset)
                .map(|(_, amt)| *amt)
                .unwrap_or(0);
            seized >= available
        });

        // Step 1: liquidator repays into pool escrow.
        let debt_escrow = pool_escrow_account(&debt_asset);
        if repay > 0 {
            self.move_leg(&debt_asset, &req.liquidator, &debt_escrow, repay)
                .await
                .map_err(|e| format!("Liquidation debt repayment failed: {}", e))?;
        }
        // Step 2: seized collateral to liquidator; rollback on failure.
        let mut done: Vec<(String, String, u128)> = Vec::new();
        for (asset, amount) in &seize_legs {
            let col_escrow = collateral_escrow_account(asset);
            if let Err(e) = self
                .move_leg(asset, &col_escrow, &req.liquidator, *amount)
                .await
            {
                for (a, esc, amt) in done.iter().rev() {
                    let _ = self.move_leg(a, &req.liquidator, esc, *amt).await;
                }
                if repay > 0 {
                    let _ = self
                        .move_leg(&debt_asset, &debt_escrow, &req.liquidator, repay)
                        .await;
                }
                return Err(format!(
                    "Liquidation payout failed (escrow insufficient?): {}",
                    e
                ));
            }
            done.push((asset.clone(), col_escrow, *amount));
        }

        // Mutate ledger. Debt cleared = repaid + bad debt written
        // off. Bad debt only when collateral is exhausted and debt
        // remains (this asset and/or others): those remainders are
        // recorded per-pool and cleared from the position.
        let mut bad_debt_total: u128 = 0;
        let mut debt_cleared_this_asset = repay;
        // Remaining borrowed after repay, per asset.
        let mut remaining_borrowed: Vec<(String, u128)> = pos
            .borrowed
            .iter()
            .map(|(asset, &amount)| {
                let remaining = if *asset == debt_asset {
                    amount.saturating_sub(repay)
                } else {
                    amount
                };
                (asset.clone(), remaining)
            })
            .collect();
        remaining_borrowed.sort();
        let write_off_all =
            collateral_exhausted && remaining_borrowed.iter().any(|(_, amt)| *amt > 0);
        for (asset, remaining) in &remaining_borrowed {
            let cleared = if *asset == debt_asset {
                repay + if write_off_all { *remaining } else { 0 }
            } else if write_off_all {
                *remaining
            } else {
                0
            };
            if cleared == 0 {
                continue;
            }
            let bad = if write_off_all { *remaining } else { 0 };
            bad_debt_total = bad_debt_total.saturating_add(bad);
            if *asset == debt_asset {
                debt_cleared_this_asset = cleared;
            }
            // Pool accounting + borrow shares proportional to cleared.
            let pos_debt_before = pos.borrowed.get(asset).copied().unwrap_or(0);
            let cur_bshares = pos.borrow_shares.get(asset).copied().unwrap_or(0);
            let shares_cleared = if cleared >= pos_debt_before {
                cur_bshares
            } else {
                mul_div_u128(cur_bshares, cleared, pos_debt_before.max(1)).unwrap_or(0)
            };
            if let Some(pool) = accrued_pools.get_mut(asset) {
                pool.total_borrowed = pool.total_borrowed.saturating_sub(cleared);
                pool.total_borrow_shares = pool.total_borrow_shares.saturating_sub(shares_cleared);
                pool.bad_debt = pool.bad_debt.saturating_add(bad);
                Self::update_pool_rates_static(pool);
            }
            pos.borrow_shares
                .insert(asset.clone(), cur_bshares.saturating_sub(shares_cleared));
            pos.borrowed
                .insert(asset.clone(), pos_debt_before.saturating_sub(cleared));
        }
        // Borrow index refresh for the debt asset.
        if let Some(pool) = accrued_pools.get(&debt_asset) {
            pos.borrow_index
                .insert(debt_asset.clone(), pool.borrow_index);
        }
        *pools = accrued_pools;
        for (asset, amount) in &seize_legs {
            let current = pos.collateral.get(asset).copied().unwrap_or(0);
            pos.collateral
                .insert(asset.clone(), current.saturating_sub(*amount));
        }
        pos.health_factor = self.calculate_health_factor_internal(&pos, &pools, &prices, &decimals);
        let new_health_factor = pos.health_factor;
        let debt_remaining = pos.borrowed.get(&debt_asset).copied().unwrap_or(0);
        positions.insert(req.user.clone(), pos);

        Ok(LiquidateResponse {
            success: true,
            liquidator: req.liquidator,
            user: req.user,
            debt_cleared: debt_cleared_this_asset.to_string(),
            bonus: bonus.to_string(),
            new_health_factor,
            debt_repaid: repay.to_string(),
            debt_remaining: debt_remaining.to_string(),
            bad_debt_recorded: bad_debt_total.to_string(),
            partial: debt_remaining > 0,
            health_bps_before: health_bps.to_string(),
        })
    }

    // ===== User Position =====

    pub async fn get_position(&self, user: &str) -> Result<PositionResponse, String> {
        let current_block = self.current_block().await?;
        let now_secs = self.current_accrual_time().await?;
        let pools = self.pools.read().await;
        let positions = self.positions.read().await;

        let orig_pos = positions
            .get(user)
            .ok_or_else(|| "User has no position".to_string())?;
        let (accrued_pools, mut pos) =
            Self::accrue_cloned_for_position(&pools, orig_pos, &[], current_block, now_secs)?;

        let price_assets: Vec<String> = pos
            .collateral
            .keys()
            .chain(pos.borrowed.keys())
            .cloned()
            .collect();
        let prices = self
            .maybe_prices_for(price_assets.iter().map(|a| a.as_str()))
            .await;
        let decimals = self.decimals_for(&price_assets).await;
        if let Some(prices) = &prices {
            pos.health_factor =
                self.calculate_health_factor_internal(&pos, &accrued_pools, prices, &decimals);
        }
        Ok(self.position_to_response(&pos, &accrued_pools, prices.as_ref(), &decimals))
    }

    // ===== Helper Functions =====

    /// Borrow power in USD at the given oracle prices (per asset).
    fn calculate_borrow_power_internal(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> f64 {
        let mut total = 0.0;

        // Phase 4: sorted iteration — float addition order must be
        // identical on every validator.
        let mut collateral: Vec<(&String, &u128)> = position.collateral.iter().collect();
        collateral.sort_by(|a, b| a.0.cmp(b.0));
        for (asset, amount) in collateral {
            if let Some(pool) = pools.get(asset) {
                let value = Self::value_usd(asset, *amount, prices, decimals);
                total += value * pool.collateral_factor;
            }
        }

        total
    }

    /// Use one exact integer scale for every registered asset. Prices
    /// retain the protocol's existing e9 oracle conversion; base-unit
    /// fractions are not truncated before calculating the health ratio.
    fn risk_value_scaled(
        asset: &str,
        amount: u128,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> Result<num_bigint::BigUint, String> {
        use num_bigint::BigUint;
        if amount == 0 {
            return Ok(BigUint::from(0u8));
        }
        let key = Self::price_key(asset);
        let price = prices.get(&key).ok_or("Missing risk oracle price")?;
        let scaled = (*price * 1_000_000_000.0).round();
        if !scaled.is_finite() || scaled < 1.0 || scaled >= u128::MAX as f64 {
            return Err("Invalid risk oracle price".to_string());
        }
        let dec = *decimals.get(&key).ok_or("Missing risk asset decimals")?;
        let max_dec = crate::rpc::token::MAX_DECIMALS;
        if dec > max_dec {
            return Err("Invalid risk decimal scale".to_string());
        }
        Ok(BigUint::from(amount)
            * BigUint::from(scaled as u128)
            * BigUint::from(10u128.pow(u32::from(max_dec - dec))))
    }

    /// Exact health ratio, rounded down only at the final basis-point
    /// division. The debt-free sentinel applies only to genuinely zero
    /// outstanding base units, not a tiny positive USD value.
    fn health_bps_checked(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> Result<u128, String> {
        use num_bigint::BigUint;
        use num_traits::{ToPrimitive, Zero};
        if !position.borrowed.values().any(|&v| v > 0) {
            return Ok(1_000_000);
        }
        let mut borrowed = BigUint::zero();
        let mut debts: Vec<(&String, &u128)> = position.borrowed.iter().collect();
        debts.sort_by(|a, b| a.0.cmp(b.0));
        for (asset, &amount) in debts {
            borrowed += Self::risk_value_scaled(asset, amount, prices, decimals)?;
        }
        if borrowed.is_zero() {
            return Err("Nonzero debt has no valid risk valuation".to_string());
        }
        let mut weighted_power = BigUint::zero();
        let mut collateral: Vec<(&String, &u128)> = position.collateral.iter().collect();
        collateral.sort_by(|a, b| a.0.cmp(b.0));
        for (asset, &amount) in collateral {
            if amount == 0 {
                continue;
            }
            let pool = pools.get(asset).ok_or("Collateral pool missing")?;
            let cf_bps = (pool.collateral_factor * 10_000.0).round();
            if !cf_bps.is_finite() || !(0.0..=10_000.0).contains(&cf_bps) {
                return Err("Invalid collateral factor".to_string());
            }
            weighted_power += Self::risk_value_scaled(asset, amount, prices, decimals)?
                * BigUint::from(cf_bps as u128);
        }
        Ok((weighted_power / borrowed).to_u128().unwrap_or(u128::MAX))
    }

    /// Display compatibility only; risk-changing paths propagate errors.
    fn health_bps_internal(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> u128 {
        self.health_bps_checked(position, pools, prices, decimals)
            .unwrap_or(0)
    }

    /// Display health factor derived from fixed-point bps.
    fn calculate_health_factor_internal(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: &HashMap<String, f64>,
        decimals: &HashMap<String, u8>,
    ) -> f64 {
        let bps = self.health_bps_internal(position, pools, prices, decimals);
        if bps >= 1_000_000 {
            100.0
        } else {
            bps as f64 / 10_000.0
        }
    }

    fn update_pool_rates_internal(&self, pool: &mut PoolData) {
        Self::update_pool_rates_static(pool);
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
            last_accrual_block: pool.last_accrual_block,
            supply_index: pool.supply_index.to_string(),
            borrow_index: pool.borrow_index.to_string(),
            bad_debt: pool.bad_debt.to_string(),
        }
    }

    fn position_to_response(
        &self,
        position: &Position,
        pools: &HashMap<String, PoolData>,
        prices: Option<&HashMap<String, f64>>,
        decimals: &HashMap<String, u8>,
    ) -> PositionResponse {
        let supplied: HashMap<String, String> = position
            .supplied
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        let borrowed: HashMap<String, String> = position
            .borrowed
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        let collateral: HashMap<String, String> = position
            .collateral
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        let accrued_supply_interest: HashMap<String, String> = position
            .accrued_supply_interest
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        let accrued_borrow_interest: HashMap<String, String> = position
            .accrued_borrow_interest
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        // Borrow power in USD; "0" when any needed oracle price is
        // missing/stale (stored health is then the last computed one).
        let borrow_power = prices
            .map(|p| self.calculate_borrow_power_internal(position, pools, p, decimals))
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
            accrued_supply_interest,
            accrued_borrow_interest,
            last_accrual_block: position.last_accrual_block,
        }
    }
}

// Helper to parse u128 strings
fn parse_amount(s: &str) -> Result<u128, String> {
    s.parse::<u128>()
        .map_err(|_| "Invalid amount format".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_op() -> String {
        let k11 = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let a11 = crate::core::NusaTxV1::address_from_pubkey(&k11.verifying_key().to_bytes());
        let k12 = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
        let a12 = crate::core::NusaTxV1::address_from_pubkey(&k12.verifying_key().to_bytes());
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", a11, a12));
        a11
    }

    async fn setup() -> (Arc<WorldState>, LendingProtocol) {
        let op = test_op();
        let state = Arc::new(WorldState::new_in_memory());
        let lending = LendingProtocol::new(state.clone());
        // Phase 5: borrow/liquidate need a fresh oracle price.
        let now = crate::core::module_log::deterministic_now_secs();
        lending
            .oracle
            .restore(json!({"v":1,"submissions":{"ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}}}}))
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "ZRAX".to_string(),
                collateral_factor: 0.75,
                operator: Some(op),
            })
            .await
            .unwrap();
        (state, lending)
    }

    #[tokio::test]
    async fn exact_risk_health_is_scale_invariant_and_requires_metadata() {
        let (_state, lending) = setup().await;
        let pools = lending.pools.read().await.clone();
        let mut p = Position {
            user: "fixture".into(),
            supplied: HashMap::new(),
            borrowed: HashMap::from([("ZRAX".into(), 100u128)]),
            collateral: HashMap::from([("ZRAX".into(), 200u128)]),
            supply_shares: HashMap::new(),
            borrow_shares: HashMap::new(),
            health_factor: 0.0,
            supply_index: HashMap::new(),
            borrow_index: HashMap::new(),
            accrued_supply_interest: HashMap::new(),
            accrued_borrow_interest: HashMap::new(),
            last_accrual_block: 0,
        };
        let prices = HashMap::from([("ZRAX".into(), 1.0)]);
        let decimals = HashMap::from([("ZRAX".into(), 12)]);
        assert_eq!(
            lending
                .health_bps_checked(&p, &pools, &prices, &decimals)
                .unwrap(),
            15_000
        );
        p.borrowed.insert("ZRAX".into(), 100_000_000);
        p.collateral.insert("ZRAX".into(), 200_000_000);
        assert_eq!(
            lending
                .health_bps_checked(&p, &pools, &prices, &decimals)
                .unwrap(),
            15_000
        );
        assert!(lending
            .health_bps_checked(&p, &pools, &HashMap::new(), &decimals)
            .is_err());
        assert!(lending
            .health_bps_checked(&p, &pools, &prices, &HashMap::new())
            .is_err());
        p.collateral.clear();
        assert_eq!(
            lending
                .health_bps_checked(&p, &pools, &prices, &decimals)
                .unwrap(),
            0
        );
        p.borrowed.clear();
        assert_eq!(
            lending
                .health_bps_checked(&p, &pools, &HashMap::new(), &HashMap::new())
                .unwrap(),
            1_000_000
        );
    }

    #[tokio::test]
    async fn supply_collateral_borrow_repay_move_real_balances() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        state.set_balance("borrower", 100_000).await;

        // Supply 10_000 ZRAX: supplier -> isolated pool escrow.
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("supplier").await, Some(90_000));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );

        // Collateral 10_000 ZRAX: borrower -> isolated collateral escrow.
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(90_000));
        assert_eq!(
            state.get_balance("system:lending:collateral:ZRAX").await,
            Some(10_000)
        );
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );

        // Borrow 5_000: pool escrow -> borrower.
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "5000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(95_000));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(5_000)
        );

        // Repay 2_000: borrower -> pool escrow.
        lending
            .repay(RepayRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "2000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(93_000));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(7_000)
        );
        let pos = lending.get_position("borrower").await.unwrap();
        assert_eq!(pos.borrowed.get("ZRAX").map(|s| s.as_str()), Some("3000"));
    }

    #[tokio::test]
    async fn insufficient_balance_and_flash_loan() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        state.set_balance("poor", 10).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        let before = lending.snapshot().await;

        // Supply beyond balance fails, state unchanged.
        assert!(lending
            .supply(SupplyRequest {
                user: "poor".to_string(),
                asset: "ZRAX".to_string(),
                amount: "5000".to_string(),
            })
            .await
            .is_err());
        assert_eq!(lending.snapshot().await, before);
        assert_eq!(state.get_balance("poor").await, Some(10));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );

        // Legacy no-callback flash loan 10_000 (fee 9): escrow nets
        // +9 and the fee is distributed to suppliers (pool supplied
        // grows by the fee).
        state.set_balance("flasher", 100).await;
        let resp = lending
            .flash_loan(FlashLoanRequest {
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: Some("flasher".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(resp.fee, "9");
        assert!(!resp.callback_invoked);
        assert_eq!(state.get_balance("flasher").await, Some(91));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
        assert_eq!(
            lending.get_pool("ZRAX").await.unwrap().total_supplied,
            "10009"
        );

        // Flash loan without user, and under-repay (borrower cannot
        // cover amount + fee): fail clean, whole loan reverted.
        assert!(lending
            .flash_loan(FlashLoanRequest {
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: None,
            })
            .await
            .is_err());
        state.set_balance("broke", 1).await;
        assert!(lending
            .flash_loan(FlashLoanRequest {
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
                callback_data: None,
                user: Some("broke".to_string()),
            })
            .await
            .is_err());
        assert_eq!(state.get_balance("broke").await, Some(1));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
    }

    /// Register a callback built from an async closure body helper:
    /// wraps `f` so tests can write plain async blocks.
    fn callback<F, Fut>(f: F) -> FlashLoanCallback
    where
        F: Fn(FlashLoanContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        Arc::new(move |ctx| Box::pin(f(ctx)))
    }

    async fn flash_setup() -> (Arc<WorldState>, LendingProtocol) {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        (state, lending)
    }

    fn flash_req(user: &str) -> FlashLoanRequest {
        FlashLoanRequest {
            asset: "ZRAX".to_string(),
            amount: "10000".to_string(),
            callback_data: Some("arb".to_string()),
            user: Some(user.to_string()),
        }
    }

    #[tokio::test]
    async fn flash_loan_callback_invoked_correct_repay_fee_accounting() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 1_000).await;
        let observed = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let observed_cb = observed.clone();
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(move |ctx| {
                    let observed = observed_cb.clone();
                    async move {
                        // Funds are in the borrower's account now.
                        observed
                            .lock()
                            .await
                            .push((ctx.balance().await?, ctx.callback_data.clone()));
                        // Use part of the loan mid-callback.
                        ctx.transfer("counterparty", 500).await?;
                        Ok(())
                    }
                }),
            )
            .await
            .unwrap();

        let resp = lending.flash_loan(flash_req("flasher")).await.unwrap();
        assert!(resp.callback_invoked);
        assert_eq!(resp.fee, "9");
        assert_eq!(resp.total_repayment, "10009");
        assert_eq!(
            *observed.lock().await,
            vec![(11_000, Some("arb".to_string()))]
        );
        // 1_000 + 10_000 - 500 (callback) - 10_009 (repayment pull).
        assert_eq!(state.get_balance("flasher").await, Some(491));
        assert_eq!(state.get_balance("counterparty").await, Some(500));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
        // Fee distributed to suppliers: pool supplied + supplier
        // position both grow by the fee.
        assert_eq!(
            lending.get_pool("ZRAX").await.unwrap().total_supplied,
            "10009"
        );
        let pos = lending.get_position("supplier").await.unwrap();
        assert_eq!(pos.supplied.get("ZRAX").map(|s| s.as_str()), Some("10009"));
    }

    #[tokio::test]
    async fn flash_loan_under_repay_and_no_repay_revert_whole_loan() {
        // Under-repay: callback spends 5_000, leaving < amount + fee.
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 100).await;
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(|ctx| async move { ctx.transfer("sink", 5_000).await }),
            )
            .await
            .unwrap();
        let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
        assert!(err.contains("under-repaid"), "unexpected: {}", err);
        // Whole loan reverted: borrower, sink and escrow restored.
        assert_eq!(state.get_balance("flasher").await, Some(100));
        assert_eq!(state.get_balance("sink").await.unwrap_or(0), 0);
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );
        assert_eq!(
            lending.get_pool("ZRAX").await.unwrap().total_supplied,
            "10000"
        );

        // No-repay: callback spends everything including the fee.
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 100).await;
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(|ctx| async move { ctx.transfer("sink", 10_100).await }),
            )
            .await
            .unwrap();
        let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
        assert!(err.contains("under-repaid"), "unexpected: {}", err);
        assert_eq!(state.get_balance("flasher").await, Some(100));
        assert_eq!(state.get_balance("sink").await.unwrap_or(0), 0);
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );

        // Callback error also reverts, including its transfers.
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 100).await;
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(|ctx| async move {
                    ctx.transfer("sink", 1_000).await?;
                    Err("strategy failed".to_string())
                }),
            )
            .await
            .unwrap();
        let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
        assert!(err.contains("callback failed"), "unexpected: {}", err);
        assert_eq!(state.get_balance("flasher").await, Some(100));
        assert_eq!(state.get_balance("sink").await.unwrap_or(0), 0);
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );
    }

    #[tokio::test]
    async fn flash_loan_reentrancy_rejected() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 1_000).await;
        let inner = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let inner_cb = inner.clone();
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(move |ctx| {
                    let inner = inner_cb.clone();
                    async move {
                        // Nested flash loan must be rejected.
                        let nested = ctx
                            .lending()
                            .flash_loan(FlashLoanRequest {
                                asset: "ZRAX".to_string(),
                                amount: "100".to_string(),
                                callback_data: None,
                                user: Some("flasher".to_string()),
                            })
                            .await;
                        inner
                            .lock()
                            .await
                            .push(nested.map(|_| "ok".to_string()).unwrap_or_else(|e| e));
                        // Other lending mutations are rejected too.
                        let supply = ctx
                            .lending()
                            .supply(SupplyRequest {
                                user: "flasher".to_string(),
                                asset: "ZRAX".to_string(),
                                amount: "100".to_string(),
                            })
                            .await;
                        inner
                            .lock()
                            .await
                            .push(supply.map(|_| "ok".to_string()).unwrap_or_else(|e| e));
                        Ok(())
                    }
                }),
            )
            .await
            .unwrap();

        let resp = lending.flash_loan(flash_req("flasher")).await.unwrap();
        assert!(resp.callback_invoked);
        let inner = inner.lock().await;
        assert!(
            inner[0].contains("reentrant flash loan"),
            "unexpected: {}",
            inner[0]
        );
        assert!(inner[1].contains("reentrant"), "unexpected: {}", inner[1]);
        assert_eq!(state.get_balance("flasher").await, Some(991));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
    }

    #[tokio::test]
    async fn flash_loan_callback_data_without_callback_rejected() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 1_000).await;
        let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
        assert!(
            err.contains("no callback is registered"),
            "unexpected: {}",
            err
        );
        assert_eq!(state.get_balance("flasher").await, Some(1_000));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );
    }

    #[tokio::test]
    async fn flash_loan_token_callback_under_repay_reverts() {
        let (state, lending) = setup().await;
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
                operator: Some(test_op()),
            })
            .await
            .unwrap();
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "DEMO".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .tokens
            .transfer_asset("DEMO", "supplier", "flasher", 100)
            .await
            .unwrap();
        lending
            .register_flash_loan_callback(
                "flasher",
                callback(|ctx| async move { ctx.transfer("sink", 5_000).await }),
            )
            .await
            .unwrap();

        let err = lending
            .flash_loan(FlashLoanRequest {
                asset: "DEMO".to_string(),
                amount: "10000".to_string(),
                callback_data: Some("arb".to_string()),
                user: Some("flasher".to_string()),
            })
            .await
            .unwrap_err();
        assert!(err.contains("under-repaid"), "unexpected: {}", err);
        let bal = |holder: &'static str| {
            let lending = lending.clone();
            async move {
                lending
                    .tokens
                    .erc20_balance_amount("0xTOKEN_DEMO", holder)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(bal("flasher").await, 100);
        assert_eq!(bal("sink").await, 0);
        assert_eq!(bal("system:lending:pool:DEMO").await, 10_000);
        let _ = state;
    }

    // ----- Hand-assembled WASM borrower contracts (no wat crate) -----
    // Fixed type table:
    //   0: () -> i64   1: (i32, i32, i64) -> i32   2: (i64) -> i32
    //   3: () -> i32   4: (i32) -> i32
    fn wasm_uleb(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    fn wasm_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        wasm_uleb(out, payload.len() as u64);
        out.extend_from_slice(payload);
    }

    fn wasm_name(out: &mut Vec<u8>, s: &str) {
        wasm_uleb(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    /// Module importing `imports` (module, name, type index) in order
    /// (import function indices follow that order), one memory,
    /// exporting `export_name` with type `func_type` (plus "memory"
    /// when `export_memory`), an optional data segment at offset 0,
    /// and `body` as the function body (locals/end appended here).
    fn wasm_flash_module(
        imports: &[(&str, &str, u8)],
        data: Option<&str>,
        export_name: &str,
        func_type: u8,
        export_memory: bool,
        body: &[u8],
    ) -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let types: &[&[u8]] = &[
            &[0x60, 0x00, 0x01, 0x7e],
            &[0x60, 0x03, 0x7f, 0x7f, 0x7e, 0x01, 0x7f],
            &[0x60, 0x01, 0x7e, 0x01, 0x7f],
            &[0x60, 0x00, 0x01, 0x7f],
            &[0x60, 0x01, 0x7f, 0x01, 0x7f],
        ];
        let mut p = vec![types.len() as u8];
        for t in types {
            p.extend_from_slice(t);
        }
        wasm_section(&mut m, 1, &p);
        if !imports.is_empty() {
            let mut p = vec![imports.len() as u8];
            for (module, name, ty) in imports {
                wasm_name(&mut p, module);
                wasm_name(&mut p, name);
                p.push(0x00); // func import
                p.push(*ty);
            }
            wasm_section(&mut m, 2, &p);
        }
        wasm_section(&mut m, 3, &[0x01, func_type]);
        wasm_section(&mut m, 5, &[0x01, 0x00, 0x01]); // memory, min 1 page
        let mut p = vec![1 + export_memory as u8];
        if export_memory {
            wasm_name(&mut p, "memory");
            p.extend_from_slice(&[0x02, 0x00]);
        }
        wasm_name(&mut p, export_name);
        p.push(0x00);
        p.push(imports.len() as u8);
        wasm_section(&mut m, 7, &p);
        let mut func = vec![0x00]; // no locals
        func.extend_from_slice(body);
        func.push(0x0b);
        let mut p = vec![0x01];
        wasm_uleb(&mut p, func.len() as u64);
        p.extend_from_slice(&func);
        wasm_section(&mut m, 10, &p);
        if let Some(data) = data {
            let mut p = vec![0x01, 0x00, 0x41, 0x00, 0x0b];
            wasm_uleb(&mut p, data.len() as u64);
            p.extend_from_slice(data.as_bytes());
            wasm_section(&mut m, 11, &p);
        }
        m
    }

    #[tokio::test]
    async fn flash_loan_wasm_callback_happy_path() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 1_000).await;
        // Imports: 0 balance, 1 transfer, 2 repay_amount,
        // 3 callback_data_len, 4 callback_data. The contract checks
        // balance/repay/callback_data, transfers 500 to
        // "counterparty" (data segment at 0), then checks balance()
        // reflects the leg (snapshot semantics); distinct nonzero
        // returns identify which check failed.
        let body: &[u8] = &[
            0x10, 0x00, // call balance
            0x42, 0xf8, 0xd5, 0x00, // i64.const 11000
            0x52, // i64.ne
            0x04, 0x40, 0x41, 0x07, 0x0f, 0x0b, // if { return 7 }
            0x10, 0x02, // call repay_amount
            0x42, 0x99, 0xce, 0x00, // i64.const 10009
            0x52, 0x04, 0x40, 0x41, 0x08, 0x0f, 0x0b, // if ne { return 8 }
            0x10, 0x03, // call callback_data_len
            0x41, 0x03, 0x47, // i32.const 3; i32.ne
            0x04, 0x40, 0x41, 0x09, 0x0f, 0x0b, // if { return 9 }
            0x41, 0x20, 0x10, 0x04, // i32.const 32; call callback_data
            0x41, 0x03, 0x47, 0x04, 0x40, 0x41, 0x0a, 0x0f, 0x0b, // != 3 -> 10
            0x41, 0x20, 0x2d, 0x00, 0x00, // i32.const 32; i32.load8_u
            0x41, 0xe1, 0x00, 0x47, // i32.const 97 ('a'); i32.ne
            0x04, 0x40, 0x41, 0x0b, 0x0f, 0x0b, // if { return 11 }
            0x41, 0x00, 0x41, 0x0c, // recipient ptr 0, len 12
            0x42, 0xf4, 0x03, // i64.const 500
            0x10, 0x01, 0x1a, // call transfer; drop status
            0x10, 0x00, // call balance
            0x42, 0x84, 0xd2, 0x00, // i64.const 10500
            0x52, 0x04, 0x40, 0x41, 0x0c, 0x0f, 0x0b, // if ne { return 12 }
            0x41, 0x00, // return 0
        ];
        let module = wasm_flash_module(
            &[
                ("nusa", "balance", 0),
                ("nusa", "transfer", 1),
                ("nusa", "repay_amount", 0),
                ("nusa", "callback_data_len", 3),
                ("nusa", "callback_data", 4),
            ],
            Some("counterparty"),
            "on_flash_loan",
            3,
            true,
            body,
        );
        lending
            .register_flash_loan_wasm_callback("flasher", module)
            .await
            .unwrap();
        assert!(lending.has_flash_loan_callback("flasher").await);

        let resp = lending.flash_loan(flash_req("flasher")).await.unwrap();
        assert!(resp.callback_invoked);
        assert_eq!(resp.fee, "9");
        assert_eq!(resp.total_repayment, "10009");
        // 1_000 + 10_000 - 500 (wasm leg) - 10_009 (repayment pull).
        assert_eq!(state.get_balance("flasher").await, Some(491));
        assert_eq!(state.get_balance("counterparty").await, Some(500));
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
        assert_eq!(
            lending.get_pool("ZRAX").await.unwrap().total_supplied,
            "10009"
        );
    }

    #[tokio::test]
    async fn flash_loan_wasm_under_repay_reverts() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 100).await;
        // transfer("sink", 5000); return 0 — leaves < amount + fee.
        let body: &[u8] = &[
            0x41, 0x00, 0x41, 0x04, // ptr 0, len 4
            0x42, 0x88, 0x27, // i64.const 5000
            0x10, 0x00, 0x1a, // call transfer; drop
            0x41, 0x00,
        ];
        let module = wasm_flash_module(
            &[("nusa", "transfer", 1)],
            Some("sink"),
            "on_flash_loan",
            3,
            true,
            body,
        );
        lending
            .register_flash_loan_wasm_callback("flasher", module)
            .await
            .unwrap();
        let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
        assert!(err.contains("under-repaid"), "unexpected: {}", err);
        assert_eq!(state.get_balance("flasher").await, Some(100));
        assert_eq!(state.get_balance("sink").await.unwrap_or(0), 0);
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_000)
        );
        assert_eq!(
            lending.get_pool("ZRAX").await.unwrap().total_supplied,
            "10000"
        );
    }

    #[tokio::test]
    async fn flash_loan_wasm_error_and_trap_revert() {
        // Nonzero return after a transfer leg: no leg is applied and
        // the disbursement reverts.
        for (body_tail, expect) in [
            (&[0x41, 0x03][..], "returned error code 3"),
            (&[0x00, 0x41, 0x00][..], "trap"), // unreachable; i32.const 0
        ] {
            let (state, lending) = flash_setup().await;
            state.set_balance("flasher", 1_000).await;
            let mut body: Vec<u8> = vec![
                0x41, 0x00, 0x41, 0x04, // ptr 0, len 4 ("sink")
                0x42, 0xe8, 0x07, // i64.const 1000
                0x10, 0x00, 0x1a, // call transfer; drop
            ];
            body.extend_from_slice(body_tail);
            let module = wasm_flash_module(
                &[("nusa", "transfer", 1)],
                Some("sink"),
                "on_flash_loan",
                3,
                true,
                &body,
            );
            lending
                .register_flash_loan_wasm_callback("flasher", module)
                .await
                .unwrap();
            let err = lending.flash_loan(flash_req("flasher")).await.unwrap_err();
            assert!(err.contains(expect), "expected {:?} in: {}", expect, err);
            assert_eq!(state.get_balance("flasher").await, Some(1_000));
            assert_eq!(state.get_balance("sink").await.unwrap_or(0), 0);
            assert_eq!(
                state.get_balance("system:lending:pool:ZRAX").await,
                Some(10_000)
            );
        }
    }

    #[tokio::test]
    async fn flash_loan_wasm_reentrancy_and_system_recipient_rejected() {
        let (state, lending) = flash_setup().await;
        state.set_balance("flasher", 1_000).await;
        // Imports: 0 flash_loan, 1 transfer. Nested flash_loan must
        // return -1 and transfer to a system: account must return -2;
        // the contract returns 0 only if it observes both, and the
        // outer loan then completes normally.
        let body: &[u8] = &[
            0x42, 0xe4, 0x00, // i64.const 100
            0x10, 0x00, // call flash_loan
            0x41, 0x7f, 0x47, // i32.const -1; i32.ne
            0x04, 0x40, 0x41, 0x05, 0x0f, 0x0b, // if { return 5 }
            0x41, 0x00, 0x41, 0x0b, // ptr 0, len 11 ("system:evil")
            0x42, 0x0a, // i64.const 10
            0x10, 0x01, // call transfer
            0x41, 0x7e, 0x47, // i32.const -2; i32.ne
            0x04, 0x40, 0x41, 0x06, 0x0f, 0x0b, // if { return 6 }
            0x41, 0x00,
        ];
        let module = wasm_flash_module(
            &[("nusa", "flash_loan", 2), ("nusa", "transfer", 1)],
            Some("system:evil"),
            "on_flash_loan",
            3,
            true,
            body,
        );
        lending
            .register_flash_loan_wasm_callback("flasher", module)
            .await
            .unwrap();
        let resp = lending.flash_loan(flash_req("flasher")).await.unwrap();
        assert!(resp.callback_invoked);
        assert_eq!(state.get_balance("flasher").await, Some(991));
        assert_eq!(state.get_balance("system:evil").await.unwrap_or(0), 0);
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await,
            Some(10_009)
        );
    }

    #[tokio::test]
    async fn flash_loan_wasm_invalid_bytecode_rejected_at_registration() {
        let (_state, lending) = flash_setup().await;
        let ok_body: &[u8] = &[0x41, 0x00];
        let valid = wasm_flash_module(&[], None, "on_flash_loan", 3, true, ok_body);

        // Garbage bytes and a module with no entrypoint.
        assert!(lending
            .register_flash_loan_wasm_callback("flasher", vec![1, 2, 3])
            .await
            .is_err());
        let empty = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let err = lending
            .register_flash_loan_wasm_callback("flasher", empty)
            .await
            .unwrap_err();
        assert!(err.contains("on_flash_loan"), "unexpected: {}", err);
        // Wrong export name.
        let wrong_name = wasm_flash_module(&[], None, "run", 3, true, ok_body);
        assert!(lending
            .register_flash_loan_wasm_callback("flasher", wrong_name)
            .await
            .is_err());
        // Entrypoint with wrong type (() -> i64).
        let wrong_type = wasm_flash_module(&[], None, "on_flash_loan", 0, true, &[0x42, 0x00]);
        let err = lending
            .register_flash_loan_wasm_callback("flasher", wrong_type)
            .await
            .unwrap_err();
        assert!(err.contains("() -> i32"), "unexpected: {}", err);
        // Unknown import module / name, and wrong host signature.
        let env_import = wasm_flash_module(
            &[("env", "foo", 3)],
            None,
            "on_flash_loan",
            3,
            true,
            ok_body,
        );
        let err = lending
            .register_flash_loan_wasm_callback("flasher", env_import)
            .await
            .unwrap_err();
        assert!(err.contains("unsupported import"), "unexpected: {}", err);
        let bad_sig = wasm_flash_module(
            &[("nusa", "transfer", 3)],
            None,
            "on_flash_loan",
            3,
            true,
            ok_body,
        );
        let err = lending
            .register_flash_loan_wasm_callback("flasher", bad_sig)
            .await
            .unwrap_err();
        assert!(err.contains("wrong signature"), "unexpected: {}", err);
        // transfer import without an exported memory.
        let no_memory = wasm_flash_module(
            &[("nusa", "transfer", 1)],
            None,
            "on_flash_loan",
            3,
            false,
            ok_body,
        );
        let err = lending
            .register_flash_loan_wasm_callback("flasher", no_memory)
            .await
            .unwrap_err();
        assert!(err.contains("memory"), "unexpected: {}", err);
        // System borrower account.
        assert!(lending
            .register_flash_loan_wasm_callback("system:evil", valid.clone())
            .await
            .is_err());

        // Nothing stuck from the failures; a valid module registers
        // and unregisters cleanly.
        assert!(!lending.has_flash_loan_callback("flasher").await);
        lending
            .register_flash_loan_wasm_callback("flasher", valid)
            .await
            .unwrap();
        assert!(lending.has_flash_loan_callback("flasher").await);
        assert!(lending.unregister_flash_loan_callback("flasher").await);
        assert!(!lending.has_flash_loan_callback("flasher").await);
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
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
        let pool = lending2.get_pool("ZRAX").await.unwrap();
        assert_eq!(pool.total_supplied, "10000");
        let pos = lending2.get_position("supplier").await.unwrap();
        assert_eq!(pos.collateral.get("ZRAX").map(|s| s.as_str()), Some("4000"));

        // Restore fully replaces; bad snapshot rejected, state unchanged.
        let empty = LendingProtocol::new(state.clone()).snapshot().await;
        lending2.restore(empty).await.unwrap();
        assert_eq!(lending2.list_pools().await.unwrap().count, 0);
        let before = lending.snapshot().await;
        assert!(lending.restore(json!({"v": 99})).await.is_err());
        assert_eq!(lending.snapshot().await, before);
    }

    /// Batch 64: phantom lending snapshots rejected with live
    /// state untouched — supplied/shares above pool totals,
    /// collateral above collateral escrow, pool liquidity above
    /// pool escrow, position referencing a nonexistent pool,
    /// phantom APY/collateral factor. Valid snapshot restores
    /// and withdraw still works (no counter/claim collision).
    #[tokio::test]
    async fn batch64_restore_rejects_phantom_lending_state() {
        let (state, lending) = setup().await;
        state.set_balance("supplier", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "4000".to_string(),
            })
            .await
            .unwrap();
        let snap = lending.snapshot().await;
        let before = snap.clone();

        // Phantom supplied amount above pool total.
        let mut bad = snap.clone();
        bad["positions"]["supplier"]["supplied"]["ZRAX"] = json!("999999");
        assert!(lending.restore(bad).await.is_err());
        // Phantom supply shares above pool share total.
        let mut bad = snap.clone();
        bad["positions"]["supplier"]["supply_shares"]["ZRAX"] = json!("999999");
        assert!(lending.restore(bad).await.is_err());
        // Phantom collateral above collateral escrow (4000 real).
        let mut bad = snap.clone();
        bad["positions"]["supplier"]["collateral"]["ZRAX"] = json!("999999");
        assert!(lending.restore(bad).await.is_err());
        // Phantom pool liquidity: totals inflated coherently with
        // the position, but pool escrow only holds 10000.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX"]["total_supplied"] = json!("999999");
        bad["pools"]["ZRAX"]["total_supply_shares"] = json!("999999");
        bad["positions"]["supplier"]["supplied"]["ZRAX"] = json!("999999");
        bad["positions"]["supplier"]["supply_shares"]["ZRAX"] = json!("999999");
        assert!(lending.restore(bad).await.is_err());
        // Collateral in a nonexistent pool (borrow-power phantom).
        let mut bad = snap.clone();
        bad["positions"]["supplier"]["collateral"]["GHOST"] = json!("999999");
        assert!(lending.restore(bad).await.is_err());
        // Phantom APY / collateral factor.
        let mut bad = snap.clone();
        bad["pools"]["ZRAX"]["borrow_apy"] = json!(999.0);
        assert!(lending.restore(bad).await.is_err());
        let mut bad = snap.clone();
        bad["pools"]["ZRAX"]["collateral_factor"] = json!(1.5);
        assert!(lending.restore(bad).await.is_err());
        // Non-canonical pool key shadowing the real pool.
        let mut bad = snap.clone();
        let pool = bad["pools"]["ZRAX"].clone();
        bad["pools"]["zrax"] = pool;
        assert!(lending.restore(bad).await.is_err());

        assert_eq!(lending.snapshot().await, before, "live state untouched");

        lending.restore(snap).await.unwrap();
        let withdrawn = lending
            .withdraw(WithdrawRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        assert_eq!(withdrawn.remaining_balance, "0");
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
                operator: Some(test_op()),
            })
            .await
            .unwrap();
        // Supply 10_000 DEMO: supplier -> isolated lending pool escrow holder.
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
            .erc20_balance_amount("0xTOKEN_DEMO", "system:lending:pool:DEMO")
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
                operator: Some(test_op()),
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
        let op = test_op();
        let state = Arc::new(WorldState::new_in_memory());
        let lending = LendingProtocol::new(state.clone());
        lending
            .create_pool(CreatePoolRequest {
                asset: "ZRAX".to_string(),
                collateral_factor: 0.75,
                operator: Some(op),
            })
            .await
            .unwrap();
        state.set_balance("supplier", 100_000).await;
        state.set_balance("borrower", 100_000).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "10000".to_string(),
            })
            .await
            .unwrap();
        // No oracle submission: borrow must fail safely (no 1:1).
        let err = lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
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
        let (state, lending) = setup().await; // ZRAX pool, ZRAX oracle $1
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
                operator: Some(test_op()),
            })
            .await
            .unwrap();
        // Borrower holds 10 DEMO; supplier supplies 100 ZRAX liquidity.
        lending
            .tokens
            .transfer_asset("DEMO", "supplier", "borrower", 10 * whole)
            .await
            .unwrap();
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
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
                asset: "ZRAX".to_string(),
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
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{"nusa1oracle":{"price_usd":2.0,"timestamp":now},"nusa1oracle2":{"price_usd":2.0,"timestamp":now},"nusa1oracle3":{"price_usd":2.0,"timestamp":now}}
            }}))
            .await
            .unwrap();
        // $20 borrow exceeds $15 power.
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (20 * whole).to_string(),
            })
            .await
            .is_err());
        // $10 borrow succeeds and pays out of escrow.
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("borrower").await, Some(10 * whole));
        let pos = lending.get_position("borrower").await.unwrap();
        assert_eq!(pos.borrow_power, "15");
    }

    async fn advance_blocks(state: &WorldState, target_height: u64) {
        let start = state
            .latest_block()
            .await
            .map(|b| b.height as u64)
            .unwrap_or(0);
        let mut prev = state
            .latest_block()
            .await
            .map(|b| b.hash)
            .unwrap_or_else(crate::core::state::genesis_block_hash);
        for h in (start + 1)..=target_height {
            let hash = format!("0x{:064x}", h * 7919);
            state
                .insert_block(h as u128, &hash, &prev, 1_700_000_000 + h as i64, 0)
                .await
                .unwrap();
            prev = hash;
        }
    }

    #[tokio::test]
    async fn interest_accrues_deterministically_with_block_height() {
        let (state, lending) = setup().await;
        // Batch 57: accrual is time-based; the chain (and its
        // clock) must exist before supply/borrow.
        advance_blocks(&state, 1).await;
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 200 * whole).await;
        state.set_balance("borrower", 200 * whole).await;

        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (50 * whole).to_string(),
            })
            .await
            .unwrap();

        let pos_b0 = lending.get_position("borrower").await.unwrap();
        let debt_0: u128 = pos_b0.borrowed["ZRAX"].parse().unwrap();
        assert_eq!(debt_0, 50 * whole);

        // Advance 1,000 blocks so both borrow and supply interest accrue meaningfully.
        advance_blocks(&state, 1_000).await;

        let pos_b1 = lending.get_position("borrower").await.unwrap();
        let debt_1: u128 = pos_b1.borrowed["ZRAX"].parse().unwrap();
        let accrued_borrow: u128 = pos_b1.accrued_borrow_interest["ZRAX"].parse().unwrap();
        assert!(debt_1 > debt_0, "debt must grow with block height");
        assert_eq!(debt_1 - debt_0, accrued_borrow);
        assert!(pos_b1.health_factor < pos_b0.health_factor);

        let pos_s1 = lending.get_position("supplier").await.unwrap();
        let sup_1: u128 = pos_s1.supplied["ZRAX"].parse().unwrap();
        let accrued_sup: u128 = pos_s1.accrued_supply_interest["ZRAX"].parse().unwrap();
        assert!(sup_1 > 100 * whole, "supplier balance must earn interest");
        assert_eq!(sup_1 - 100 * whole, accrued_sup);
        // Reserve factor invariants: supply_apy <= borrow_apy and borrow interest >= supply interest.
        let pool_info = lending.get_pool("ZRAX").await.unwrap();
        assert!(pool_info.supply_apy <= pool_info.borrow_apy);
        assert!(accrued_borrow > accrued_sup);
        // Deterministic: repeated query at same block yields identical values.
        let pos_s1_again = lending.get_position("supplier").await.unwrap();
        assert_eq!(pos_s1_again.supplied["ZRAX"], pos_s1.supplied["ZRAX"]);

        // Materialize via accrue_interest and verify snapshot/restore keeps accrued indices.
        lending.accrue_interest("ZRAX").await.unwrap();
        let snap = lending.snapshot().await;
        let lending2 = LendingProtocol::new(state.clone());
        lending2.restore(snap.clone()).await.unwrap();
        assert_eq!(lending2.snapshot().await, snap);
        assert_eq!(
            lending2.get_position("borrower").await.unwrap().borrowed["ZRAX"],
            debt_1.to_string()
        );

        // Borrower repays full accrued debt (principal + interest);
        // supplier withdraws full principal + accrued supply interest.
        let repaid = lending2
            .repay(RepayRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: debt_1.to_string(),
            })
            .await
            .unwrap();
        assert_eq!(repaid.new_balance, "0");
        assert_eq!(repaid.amount, debt_1.to_string());

        let withdrawn = lending2
            .withdraw(WithdrawRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: sup_1.to_string(),
            })
            .await
            .unwrap();
        assert_eq!(withdrawn.remaining_balance, "0");
        assert_eq!(withdrawn.amount, sup_1.to_string());
        assert_eq!(
            state.get_balance("supplier").await,
            Some(100 * whole + sup_1)
        );
    }

    #[tokio::test]
    async fn accrued_interest_can_trigger_liquidation() {
        let (state, lending) = setup().await;
        advance_blocks(&state, 1).await;
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 200 * whole).await;
        state.set_balance("borrower", 200 * whole).await;
        state.set_balance("liquidator", 100 * whole).await;

        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        // 100 ZRAX collateral -> 75 ZRAX borrow power (HF threshold 1.2 => max healthy debt 62.5 ZRAX).
        // Borrow 62.49999 ZRAX so HF is just above 1.20 initially.
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        let initial_debt: u128 = 62_499_990_000_000;
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: initial_debt.to_string(),
            })
            .await
            .unwrap();
        assert!(
            lending
                .get_position("borrower")
                .await
                .unwrap()
                .health_factor
                >= 1.2
        );

        // Advance 500 blocks at ~14.5% borrow APY -> debt crosses 62.5 ZRAX -> HF < 1.2!
        advance_blocks(&state, 500).await;
        let pos = lending.get_position("borrower").await.unwrap();
        assert!(
            pos.health_factor < 1.2,
            "HF should drop below 1.2: {}",
            pos.health_factor
        );

        let liq_before = state.get_balance("liquidator").await.unwrap();
        let pool_escrow_before = state.get_balance("system:lending:pool:ZRAX").await.unwrap();
        let col_escrow_before = state
            .get_balance("system:lending:collateral:ZRAX")
            .await
            .unwrap();

        let liq = lending
            .liquidate(LiquidateRequest {
                liquidator: "liquidator".to_string(),
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
            })
            .await
            .unwrap();
        assert!(liq.success);
        // Batch 25 partial: close factor 50% of accrued debt, the
        // position survives with the other half and health recovers.
        assert!(liq.partial);
        assert_eq!(liq.bad_debt_recorded, "0");
        let cleared: u128 = liq.debt_cleared.parse().unwrap();
        assert!(cleared > initial_debt / 2 && cleared < initial_debt);
        let remaining: u128 = lending.get_position("borrower").await.unwrap().borrowed["ZRAX"]
            .parse()
            .unwrap();
        assert!(remaining > 0 && remaining < initial_debt);
        assert!(liq.new_health_factor >= 1.2, "hf {}", liq.new_health_factor);
        // Pool escrow gained debt repayment; collateral escrow paid debt + 5% bonus;
        // liquidator netted +5% bonus rather than getting free debt+collateral.
        assert_eq!(
            state.get_balance("system:lending:pool:ZRAX").await.unwrap(),
            pool_escrow_before + cleared
        );
        let liq_after = state.get_balance("liquidator").await.unwrap();
        let col_escrow_after = state
            .get_balance("system:lending:collateral:ZRAX")
            .await
            .unwrap();
        assert_eq!(
            liq_after - liq_before,
            (col_escrow_before - col_escrow_after) - cleared
        );
    }

    #[tokio::test]
    async fn dynamic_decimals_collateral_valuation_6_and_18() {
        let (state, lending) = setup().await;
        let nusa_whole: u128 = 1_000_000_000_000; // 12 decimals
        let usdc_whole: u128 = 1_000_000; // 6 decimals
        let weth_whole: u128 = 1_000_000_000_000_000_000; // 18 decimals

        state.set_balance("supplier", 10_000 * nusa_whole).await;
        lending
            .tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("borrower_u".to_string()),
                name: "USD Coin".to_string(),
                symbol: "USDC".to_string(),
                total_supply: 1_000 * usdc_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        lending
            .tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("borrower_w".to_string()),
                name: "Wrapped Ether".to_string(),
                symbol: "WETH".to_string(),
                total_supply: 10 * weth_whole,
                token_type: "ERC20".to_string(),
                decimals: Some(18),
            })
            .await
            .unwrap();

        lending
            .create_pool(CreatePoolRequest {
                asset: "USDC".to_string(),
                collateral_factor: 0.80,
                operator: Some(test_op()),
            })
            .await
            .unwrap();
        lending
            .create_pool(CreatePoolRequest {
                asset: "WETH".to_string(),
                collateral_factor: 0.75,
                operator: Some(test_op()),
            })
            .await
            .unwrap();

        let now = crate::core::module_log::deterministic_now_secs();
        lending
            .oracle
            .restore(json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "USDC":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "WETH":{"nusa1oracle":{"price_usd":2000.0,"timestamp":now},"nusa1oracle2":{"price_usd":2000.0,"timestamp":now},"nusa1oracle3":{"price_usd":2000.0,"timestamp":now}}
            }}))
            .await
            .unwrap();

        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: (5_000 * nusa_whole).to_string(),
            })
            .await
            .unwrap();

        // 100 USDC (6 dec) * $1.00 * 0.80 = $80 borrow power -> max borrow with HF >= 1.2 is 66.66 ZRAX.
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower_u".to_string(),
                asset: "USDC".to_string(),
                amount: (100 * usdc_whole).to_string(),
            })
            .await
            .unwrap();
        // Borrowing 67 ZRAX pushes HF < 1.2 (must fail); 66 ZRAX keeps HF >= 1.2 (succeeds).
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower_u".to_string(),
                asset: "ZRAX".to_string(),
                amount: (67 * nusa_whole).to_string(),
            })
            .await
            .is_err());
        lending
            .borrow(BorrowRequest {
                user: "borrower_u".to_string(),
                asset: "ZRAX".to_string(),
                amount: (66 * nusa_whole).to_string(),
            })
            .await
            .unwrap();
        assert_eq!(
            lending
                .get_position("borrower_u")
                .await
                .unwrap()
                .borrow_power,
            "80"
        );

        // 1 WETH (18 dec) * $2000 * 0.75 = $1500 borrow power.
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower_w".to_string(),
                asset: "WETH".to_string(),
                amount: weth_whole.to_string(),
            })
            .await
            .unwrap();
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower_w".to_string(),
                asset: "ZRAX".to_string(),
                amount: (1501 * nusa_whole).to_string(),
            })
            .await
            .is_err());
        lending
            .borrow(BorrowRequest {
                user: "borrower_w".to_string(),
                asset: "ZRAX".to_string(),
                amount: (1000 * nusa_whole).to_string(),
            })
            .await
            .unwrap();
        assert_eq!(
            lending
                .get_position("borrower_w")
                .await
                .unwrap()
                .borrow_power,
            "1500"
        );
    }

    #[tokio::test]
    async fn c3_1_2_3_self_liquidation_pool_permissions_and_escrow_isolation() {
        let (state, lending) = setup().await;
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 200 * whole).await;
        state.set_balance("borrower", 200 * whole).await;

        // C3-2: non-operator cannot create pools, collateral_factor > 0.90 rejected,
        // canonical alias rejected if pool already exists.
        assert!(lending
            .create_pool(CreatePoolRequest {
                asset: "NEW".to_string(),
                collateral_factor: 0.75,
                operator: Some("nusa1attacker".to_string()),
            })
            .await
            .is_err());
        assert!(lending
            .create_pool(CreatePoolRequest {
                asset: "NEW".to_string(),
                collateral_factor: 0.95,
                operator: Some(test_op()),
            })
            .await
            .is_err());
        assert!(lending
            .create_pool(CreatePoolRequest {
                asset: "zrax".to_string(),
                collateral_factor: 0.75,
                operator: Some(test_op()),
            })
            .await
            .is_err());

        // C3-1 & C3-3: supply 100 ZRAX, borrower deposits 100 ZRAX collateral.
        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        // Borrowing 62.6 ZRAX pushes HF below 1.2 -> must be rejected.
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "62600000000000".to_string(),
            })
            .await
            .is_err());
        // Borrow just at threshold (62.49999 ZRAX).
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: "62499990000000".to_string(),
            })
            .await
            .unwrap();

        // Advance 500 blocks so accrued interest pushes HF below 1.2.
        advance_blocks(&state, 500).await;

        // Self-liquidation is forbidden.
        let err = lending
            .liquidate(LiquidateRequest {
                liquidator: "borrower".to_string(),
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
            })
            .await
            .unwrap_err();
        assert!(err.contains("Self-liquidation"), "unexpected: {}", err);

        // Liquidator with insufficient funds to repay debt cannot liquidate.
        state.set_balance("broke_liq", 10).await;
        assert!(lending
            .liquidate(LiquidateRequest {
                liquidator: "broke_liq".to_string(),
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn withdraw_collateral_enforces_health_factor() {
        let (state, lending) = setup().await;
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 200 * whole).await;
        state.set_balance("borrower", 200 * whole).await;

        lending
            .supply(SupplyRequest {
                user: "supplier".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .borrow(BorrowRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (50 * whole).to_string(),
            })
            .await
            .unwrap();

        // Withdrawing 30 ZRAX drops collateral to 70 (70*0.75/50 = 1.05 < 1.2) -> rejected.
        assert!(lending
            .withdraw_collateral(WithdrawCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (30 * whole).to_string(),
            })
            .await
            .is_err());

        // Repay full debt, then withdraw 100 ZRAX collateral -> succeeds.
        lending
            .repay(RepayRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (50 * whole).to_string(),
            })
            .await
            .unwrap();
        let pos = lending
            .withdraw_collateral(WithdrawCollateralRequest {
                user: "borrower".to_string(),
                asset: "ZRAX".to_string(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        assert!(pos.collateral.is_empty());
        assert_eq!(state.get_balance("borrower").await, Some(200 * whole));
    }

    /// Batch 25: pause blocks borrow/supply but repay/withdraw/
    /// liquidate stay open; underwater liquidation records bad debt.
    #[tokio::test]
    async fn batch25_pause_allows_exit_and_bad_debt_recorded() {
        let (state, lending) = setup().await;
        let whole: u128 = 1_000_000_000_000;
        state.set_balance("supplier", 1_000 * whole).await;
        state.set_balance("borrower", 1_000 * whole).await;
        state.set_balance("liquidator", 1_000 * whole).await;
        lending
            .supply(SupplyRequest {
                user: "supplier".into(),
                asset: "ZRAX".into(),
                amount: (500 * whole).to_string(),
            })
            .await
            .unwrap();
        lending
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".into(),
                asset: "ZRAX".into(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        // Borrow 60 (power 75, HF 1.25).
        lending
            .borrow(BorrowRequest {
                user: "borrower".into(),
                asset: "ZRAX".into(),
                amount: (60 * whole).to_string(),
            })
            .await
            .unwrap();

        // Pause: borrow/supply blocked, repay/withdraw open.
        lending.pause(Some(&test_op())).await.unwrap();
        assert!(lending
            .borrow(BorrowRequest {
                user: "borrower".into(),
                asset: "ZRAX".into(),
                amount: whole.to_string(),
            })
            .await
            .is_err());
        assert!(lending
            .supply(SupplyRequest {
                user: "supplier".into(),
                asset: "ZRAX".into(),
                amount: whole.to_string(),
            })
            .await
            .is_err());
        lending
            .repay(RepayRequest {
                user: "borrower".into(),
                asset: "ZRAX".into(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap();
        // Supplier withdraws some supplied while paused.
        lending
            .withdraw(WithdrawRequest {
                user: "supplier".into(),
                asset: "ZRAX".into(),
                amount: (10 * whole).to_string(),
            })
            .await
            .unwrap();

        lending.unpause(Some(&test_op())).await.unwrap();

        // Bad debt, cross-asset: collateral DEMO crashes vs ZRAX debt.
        let (state2, lending2) = setup().await;
        state2.set_balance("supplier", 10_000 * whole).await;
        state2.set_balance("liquidator", 10_000 * whole).await;
        lending2
            .tokens
            .create_system_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("borrower".into()),
                name: "Demo".into(),
                symbol: "DEMO".into(),
                total_supply: 10_000 * whole,
                token_type: "ERC20".into(),
                decimals: Some(12),
            })
            .await
            .unwrap();
        lending2
            .create_pool(CreatePoolRequest {
                asset: "DEMO".into(),
                collateral_factor: 0.75,
                operator: Some(test_op()),
            })
            .await
            .unwrap();
        let now = crate::core::module_log::deterministic_now_secs();
        let seed = |demo_price: f64| {
            json!({"v":1,"submissions":{
                "ZRAX":{"nusa1oracle":{"price_usd":1.0,"timestamp":now},"nusa1oracle2":{"price_usd":1.0,"timestamp":now},"nusa1oracle3":{"price_usd":1.0,"timestamp":now}},
                "DEMO":{"nusa1oracle":{"price_usd":demo_price,"timestamp":now},"nusa1oracle2":{"price_usd":demo_price,"timestamp":now},"nusa1oracle3":{"price_usd":demo_price,"timestamp":now}}
            }})
        };
        lending2.oracle.restore(seed(2.0)).await.unwrap();
        lending2
            .supply(SupplyRequest {
                user: "supplier".into(),
                asset: "ZRAX".into(),
                amount: (1_000 * whole).to_string(),
            })
            .await
            .unwrap();
        // 100 DEMO @ $2 = $200 collateral, power $150; borrow 100 ZRAX.
        lending2
            .deposit_collateral(DepositCollateralRequest {
                user: "borrower".into(),
                asset: "DEMO".into(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        lending2
            .borrow(BorrowRequest {
                user: "borrower".into(),
                asset: "ZRAX".into(),
                amount: (100 * whole).to_string(),
            })
            .await
            .unwrap();
        // DEMO crashes to $0.50: collateral $50 < debt $100 underwater.
        lending2.oracle.restore(seed(0.5)).await.unwrap();
        let liq = lending2
            .liquidate(LiquidateRequest {
                liquidator: "liquidator".into(),
                user: "borrower".into(),
                asset: "ZRAX".into(),
            })
            .await
            .unwrap();
        // Collateral exhausted, remainder written off as bad debt:
        // repay capped at $50/1.05 = 47.61 ZRAX, bad debt ~52.38.
        assert!(!liq.partial);
        assert_eq!(liq.debt_remaining, "0");
        let bad: u128 = liq.bad_debt_recorded.parse().unwrap();
        assert!(bad > 50 * whole && bad < 55 * whole, "bad {}", bad);
        let repaid: u128 = liq.debt_repaid.parse().unwrap();
        assert_eq!(repaid + bad, 100 * whole);
        let pool = lending2.get_pool("ZRAX").await.unwrap();
        assert_eq!(pool.bad_debt, liq.bad_debt_recorded);
        // Bad debt + pause survive snapshot/restore.
        lending2.pause(Some(&test_op())).await.unwrap();
        let snap = lending2.snapshot().await;
        let lending3 = LendingProtocol::new(state2.clone());
        lending3.restore(snap).await.unwrap();
        assert!(lending3.is_paused().await);
        assert_eq!(
            lending3.get_pool("ZRAX").await.unwrap().bad_debt,
            pool.bad_debt
        );
    }

    #[test]
    fn batch57_accrual_is_time_based_not_block_based() {
        let mk = |last_time: i64| PoolData {
            asset: "ZRAX".into(),
            total_supplied: 100_000_000,
            total_borrowed: 50_000_000,
            total_supply_shares: 100_000_000,
            total_borrow_shares: 50_000_000,
            supply_apy: 0.0,
            borrow_apy: 12.0,
            utilization_rate: 0.5,
            collateral_factor: 0.75,
            last_accrual_block: 10,
            last_accrual_time: last_time,
            supply_index: INDEX_SCALE,
            borrow_index: INDEX_SCALE,
            bad_debt: 0,
        };
        // One year of chain time at 12% APY: debt +12%
        // regardless of how many blocks that year contained.
        let mut a = mk(1_700_000_000);
        LendingProtocol::accrue_pool_at(&mut a, 11, 1_700_000_000 + SECONDS_PER_YEAR as i64)
            .unwrap();
        assert_eq!(a.total_borrowed, 56_000_000);
        let mut b = mk(1_700_000_000);
        LendingProtocol::accrue_pool_at(
            &mut b,
            10_000_000,
            1_700_000_000 + SECONDS_PER_YEAR as i64,
        )
        .unwrap();
        assert_eq!(a.total_borrowed, b.total_borrowed);
        assert_eq!(a.borrow_index, b.borrow_index);
        // Pre-batch-57 snapshot (time 0): clock initializes,
        // no interest charged for the unknown interval.
        let mut c = mk(-1);
        LendingProtocol::accrue_pool_at(&mut c, 999, 1_700_000_000).unwrap();
        assert_eq!(c.total_borrowed, 50_000_000);
        assert_eq!(c.last_accrual_time, 1_700_000_000);
        // Non-advancing clock: no negative interest.
        let mut d = mk(1_700_000_000);
        LendingProtocol::accrue_pool_at(&mut d, 999, 1_600_000_000).unwrap();
        assert_eq!(d.total_borrowed, 50_000_000);
    }
}
