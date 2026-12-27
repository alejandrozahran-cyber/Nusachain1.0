// REST API wrapper for Rollups (Layer 2 Scaling)
// Supports: Optimistic Rollups, ZK Rollups, Sovereign Rollups
//
// Phase 2 + Layer-2 VM Integration:
// - All amounts are native ZRAX base units (1 ZRAX = 1_000_000_000_000 units).
// - `bridge_deposit` debits the user into the per-rollup escrow account
//   `system:rollup:{rollup_id}`, records the deposit, and credits the user's
//   isolated Layer-2 balance (`l2_states[rollup_id]`).
// - `bridge_withdraw` verifies that pending L2 transactions are batched, the
//   latest non-reverted batch is finalized, the user's L2 balance covers the
//   amount, and the escrow holds sufficient deposits before transferring
//   escrow -> user on L1.
// - `submit_transaction` and `create_batch` execute WASM payloads via
//   `nusa_vm::NusaVM` with fuel metering and compute deterministic BLAKE3
//   state roots (`nusa_vm::compute_state_root`).
// - `submit_fraud_proof` (Optimistic) re-executes the disputed batch via
//   `NusaVM` from `pre_batch_state`; if execution fails or the recomputed
//   root diverges from the claimed root, the batch is reverted along with
//   `rollup.state_root` and `l2_states[rollup_id]`. Gate 3 note: the proof
//   payload itself is NOT trusted or parsed — the verdict is pure
//   re-execution over node-stored batch data, so a forged/mutated/replayed
//   payload cannot revert a valid batch (it can only trigger re-execution
//   of the batch it names). Transactions from cascade-reverted batches
//   return to the pending pool (`reverted_pending`) so a sequencer claiming
//   a fake root cannot destroy valid transactions; they can be re-batched
//   under an honest root.
// - `submit_validity_proof` (ZK Rollup) verifies a real Winterfell STARK proof
//   via `crate::rpc::zkvm_real::verify_proof` bound to
//   `(prev_state_root, state_root, batch_id, tx_count)`.
// - Internal state (including `l2_states`) is persisted via `snapshot`/`restore`
//   (versioned JSON, `{"v":1,...}`), keeping full compatibility with `module_log`.
// - History retention (batch 63) is OFF by default
//   (`ROLLUP_HISTORY_RETENTION_SECS` /
//   `ROLLUP_HISTORY_MAX_RETAINED_BATCHES`, both bound into the
//   consensus `config_hash`). When enabled it prunes only a
//   contiguous prefix of finalized/reverted batches aged past
//   their challenge window plus a clamped retention floor,
//   keeping newest + newest-finalized anchors; pruned ids answer
//   "410 pruned", batch ids are never reused
//   (`next_batch_id`/`pruned_through_batch_id` persisted).
//
// Lock ordering (std Mutexes; never hold a guard across `.await`):
// rollups -> deposits -> l2_states -> total_rollups -> total_transactions.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use warp::{Filter, Rejection, Reply};

use crate::core::WorldState;
use crate::rpc::zkvm_real;
use nusa_vm::{L2State, L2StateSnapshot, NusaVM, DEFAULT_FUEL_LIMIT};

#[path = "rollup_audit.rs"]
mod rollup_audit;
pub use rollup_audit::RollupAuditQuery;

/// Maximum transactions per batch. Bounds create-batch and fraud-proof
/// re-execution work (both run under the rollups lock); excess pending
/// transactions stay pending for the next batch.
pub const MAX_BATCH_TXS: usize = 1_000;
/// Maximum accepted fraud-proof payload. The payload is untrusted and not
/// parsed (verdict = re-execution), so this only bounds stored/snapshot size.
pub const MAX_FRAUD_PROOF_BYTES: usize = 64 * 1024;
/// Maximum accepted validity-proof payload (batch 64). A real
/// Winterfell STARK proof is far larger than a fraud-proof
/// marker, so the cap is the verifier's own bound
/// (`zkvm_real::MAX_STARK_PROOF_BYTES`, 512 KiB) — the same
/// limit `verify_proof` enforces internally, now checked
/// explicitly at submit time before locking/verifying/storing,
/// mirroring the fraud-proof cap. Stored batch proofs are
/// likewise capped on restore.
pub const MAX_VALIDITY_PROOF_BYTES: usize = zkvm_real::MAX_STARK_PROOF_BYTES;
/// Maximum pending (unbatched) transactions per rollup (batch 52).
/// Bounds memory/snapshot size and the pending-outgoing scan in
/// `submit_transaction`; excess submissions are rejected, never
/// silently dropped.
pub const MAX_PENDING_TXS: usize = 10_000;
/// Maximum L2 transaction payload (batch 52). Bounds stored data
/// and WASM dry-run work per submission.
pub const MAX_TX_DATA_BYTES: usize = 256 * 1024;
/// Maximum from/to address length accepted on L2 submissions.
pub const MAX_L2_ADDRESS_LEN: usize = 256;
/// Optimistic challenge window: a batch cannot finalize (and a
/// fraud proof stays admissible) until this long after creation.
pub const CHALLENGE_PERIOD_SECS: u128 = 604_800; // 7 days
/// Batch 63 history retention floor. When retention is enabled at
/// all, a batch becomes prunable only this long AFTER its
/// challenge period ends, so no configuration can prune into (or
/// immediately at the edge of) the challenge window: the earliest
/// possible prune is creation + 14 days.
pub const MIN_HISTORY_RETENTION_SECS: u64 = 604_800; // 7 days
/// Retention ceiling (~10 years); larger values clamp down so a
/// typo cannot overflow the eligibility arithmetic.
pub const MAX_HISTORY_RETENTION_SECS: u64 = 315_360_000;
/// Retained-batch cap ceiling; larger values clamp down.
pub const MAX_HISTORY_RETAINED_BATCHES: u64 = 10_000_000;

/// Resolve `ROLLUP_HISTORY_RETENTION_SECS` (batch 63). Default is
/// OFF (0 = keep history forever, mirroring
/// `MODULE_RECEIPT_RETENTION_BLOCKS`): pruning replicated history
/// is an operator/Founder policy choice, never a silent default.
/// Unset, empty, unparsable or negative values fail closed to OFF
/// (never prune on a typo). A positive value is clamped UP to
/// [`MIN_HISTORY_RETENTION_SECS`] so it can never reach into the
/// challenge window, and down to the ceiling above.
pub fn resolve_rollup_history_retention_secs(raw: Option<&str>) -> u64 {
    match raw.and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(v) if v > 0 => {
            (v as u64).clamp(MIN_HISTORY_RETENTION_SECS, MAX_HISTORY_RETENTION_SECS)
        }
        _ => 0,
    }
}

/// Resolve `ROLLUP_HISTORY_MAX_RETAINED_BATCHES` (batch 63).
/// Default OFF (0 = no count cap). Invalid/negative fails closed
/// to OFF. The cap is a retention target among batches that are
/// already age-eligible (see `prune_history`); it never overrides
/// finality or the age gate, and exceeding it never rejects a new
/// batch (that would block exits). Safety anchors may keep the
/// retained count above the cap.
pub fn resolve_rollup_history_max_retained_batches(raw: Option<&str>) -> u64 {
    match raw.and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(v) if v > 0 => (v as u64).min(MAX_HISTORY_RETAINED_BATCHES),
        _ => 0,
    }
}

/// Effective history-retention configuration. Both values are
/// bound into the consensus `config_hash` (batch 63, following the
/// batch-48 pattern): rollup history lives in the replicated
/// module snapshot that feeds the state hash, so validators that
/// prune differently would diverge — divergence must fail the
/// handshake, not the state. Changing either value is therefore a
/// coordinated, all-validators change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollupHistoryRetention {
    pub retention_secs: u64,
    pub max_retained_batches: u64,
}

impl RollupHistoryRetention {
    pub fn from_env() -> Self {
        Self {
            retention_secs: resolve_rollup_history_retention_secs(
                std::env::var("ROLLUP_HISTORY_RETENTION_SECS")
                    .ok()
                    .as_deref(),
            ),
            max_retained_batches: resolve_rollup_history_max_retained_batches(
                std::env::var("ROLLUP_HISTORY_MAX_RETAINED_BATCHES")
                    .ok()
                    .as_deref(),
            ),
        }
    }

    pub fn enabled(&self) -> bool {
        self.retention_secs > 0 || self.max_retained_batches > 0
    }

    /// Age a batch must reach past its challenge-period end before
    /// either mechanism may prune it. With retention set, the cap
    /// respects it; with only the cap set, the floor applies.
    fn age_gate_secs(&self) -> u128 {
        if self.retention_secs > 0 {
            self.retention_secs as u128
        } else {
            MIN_HISTORY_RETENTION_SECS as u128
        }
    }
}

/// Native-balance escrow account for a rollup's bridged deposits.
pub fn rollup_escrow(rollup_id: &str) -> String {
    format!("system:rollup:{}", rollup_id)
}

/// System escrow accounts must never be usable as a user-side source or
/// destination, otherwise bookkeeping could be created against other
/// users' escrowed funds.
fn is_system_address(addr: &str) -> bool {
    addr.starts_with("system:")
}

/// Map an arbitrary string state root into the Goldilocks field (< MODULUS)
/// for binding into a `zkvm_real` STARK proof.
pub fn state_root_to_field(root: &str) -> u64 {
    let hash = blake3::hash(root.as_bytes());
    let bytes = hash.as_bytes();
    let raw = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    raw % zkvm_real::MODULUS
}

/// Canonical 4-instruction `zkvm_real` v1 program binding all four public
/// batch inputs: `[prev_root_fe, new_root_fe, batch_id_fe, tx_count_fe]`.
pub fn zk_batch_transition_program() -> Vec<zkvm_real::Instruction> {
    vec![
        zkvm_real::Instruction {
            opcode: zkvm_real::OP_MOVR,
            operand: 0,
        },
        zkvm_real::Instruction {
            opcode: zkvm_real::OP_MIXR,
            operand: 1,
        },
        zkvm_real::Instruction {
            opcode: zkvm_real::OP_MIXR,
            operand: 2,
        },
        zkvm_real::Instruction {
            opcode: zkvm_real::OP_MIXR,
            operand: 3,
        },
    ]
}

/// Public inputs passed to `zkvm_real` when proving/verifying a ZK rollup batch.
pub fn batch_zk_public_inputs(batch: &RollupBatch) -> [u64; 4] {
    [
        state_root_to_field(&batch.prev_state_root),
        state_root_to_field(&batch.state_root),
        (batch.batch_id as u64) % zkvm_real::MODULUS,
        (batch.tx_count as u64) % zkvm_real::MODULUS,
    ]
}

/// serde helper for u128 fields: serializes as a JSON number when it fits
/// in u64 (unchanged wire format for normal amounts) and as a string above
/// that, because serde_json::Value cannot represent integers > u64::MAX
/// and base-unit amounts can exceed it. Deserializes from either form.
mod u128_flex {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        if *v <= u64::MAX as u128 {
            s.serialize_u64(*v as u64)
        } else {
            s.serialize_str(&v.to_string())
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = u128;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("u128 as number or string")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u128, E> {
                Ok(v as u128)
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u128, E> {
                u128::try_from(v).map_err(|_| E::custom("negative u128"))
            }
            fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<u128, E> {
                Ok(v)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u128, E> {
                v.parse().map_err(|_| E::custom("invalid u128 string"))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<u128, E> {
                self.visit_str(&v)
            }
        }
        d.deserialize_any(Visitor)
    }
}

// ========================================
// ROLLUP SERVICE (CORE LOGIC)
// ========================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RollupType {
    Optimistic, // Fraud proofs, 7-day challenge
    ZkRollup,   // Validity proofs, instant finality
    Sovereign,  // App-specific
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupDepositEvent {
    pub address: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
    #[serde(with = "u128_flex")]
    pub after_batch_id: u128,
}

/// A bridge withdrawal, replayed (debited) on fraud-revert exactly
/// like deposits are replayed (credited): without it, a withdrawal
/// recorded after the reverted batch would resurrect in the
/// restored L2 state and could be withdrawn twice (batch 52).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupWithdrawEvent {
    pub address: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
    #[serde(with = "u128_flex")]
    pub after_batch_id: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rollup {
    pub rollup_id: String,
    pub rollup_type: RollupType,
    pub name: String,
    pub operator: String,
    pub state_root: String,
    pub transactions: Vec<RollupTransaction>,
    pub batches: Vec<RollupBatch>,
    pub active: bool,
    #[serde(default)]
    pub deposit_log: Vec<RollupDepositEvent>,
    #[serde(default)]
    pub withdraw_log: Vec<RollupWithdrawEvent>,
    /// Batch 63: next batch id to assign. Persisted explicitly so
    /// pruning old batches can never cause id reuse (ids were
    /// previously derived from `batches.len() + 1`). 0 in a legacy
    /// snapshot means "derive on restore" (max retained/pruned id
    /// + 1); live rollups always carry the real counter.
    #[serde(default, with = "u128_flex")]
    pub next_batch_id: u128,
    /// Batch 63: history-retention watermark. Every batch with
    /// `batch_id <= pruned_through_batch_id` (and its transactions)
    /// has been pruned; queries for those ids answer "410 pruned",
    /// distinct from "not found". 0 = nothing pruned. Pruning only
    /// ever removes a contiguous prefix, so this single watermark
    /// describes it exactly.
    #[serde(default, with = "u128_flex")]
    pub pruned_through_batch_id: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupTransaction {
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    #[serde(with = "u128_flex")]
    pub value: u128,
    pub data: Vec<u8>,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    #[serde(default)]
    pub execution_output: Option<String>,
    #[serde(default)]
    pub fuel_consumed: u64,
    /// True while this tx sits in the pending pool because its batch was
    /// cascade-reverted by a fraud proof. Such txs encumber the sender's
    /// withdrawable balance but do not block other users' exits.
    #[serde(default)]
    pub reverted_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupBatch {
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    pub tx_count: usize,
    #[serde(default)]
    pub prev_state_root: String,
    pub state_root: String,
    pub proof: Option<Vec<u8>>,
    #[serde(with = "u128_flex")]
    pub timestamp: u128,
    pub finalized: bool,
    #[serde(with = "u128_flex")]
    pub challenge_period_end: u128,
    #[serde(default)]
    pub pre_batch_state: Option<L2StateSnapshot>,
    #[serde(default)]
    pub reverted: bool,
}

/// A batch executes against a working state and stages only small metadata
/// plus the committed outputs. Input transactions remain borrowed until the
/// entire batch succeeds; no payload bytes are copied for execution/replay.
struct ExecutedBatch {
    state: L2State,
    root: String,
    outputs: Vec<(String, String)>,
    fuel_consumed: Vec<u64>,
}

pub struct RollupService {
    rollups: Arc<Mutex<BTreeMap<String, Rollup>>>,
    /// Recorded bridge deposits: rollup_id -> address -> base units.
    /// Withdrawals are capped by this escrow bookkeeping and L2 balances.
    deposits: Arc<Mutex<BTreeMap<String, BTreeMap<String, u128>>>>,
    /// Isolated Layer-2 state per rollup (L2 balances + contract KV storage).
    l2_states: Arc<Mutex<BTreeMap<String, L2State>>>,
    total_rollups: Arc<Mutex<u128>>,
    total_transactions: Arc<Mutex<u128>>,
    state: Arc<WorldState>,
    vm: Arc<NusaVM>,
    /// Serializes *all* rollup mutations. Value-moving operations may await
    /// an L1 transfer while holding this async gate, but never hold a sync
    /// collection lock across that await. Sync mutators fail busy rather
    /// than block a Tokio worker or mutate the checked state mid-transfer.
    /// The production module execution guard also serializes committed ops.
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    // Node-local read pagination epoch; not persisted, hashed, or used
    // by consensus. Any acquired mutation invalidates existing cursors.
    audit_instance: u128,
    audit_revision: Arc<std::sync::atomic::AtomicU64>,
    experimental_zk: bool,
    history_retention: RollupHistoryRetention,
}

impl Clone for RollupService {
    fn clone(&self) -> Self {
        Self {
            rollups: self.rollups.clone(),
            deposits: self.deposits.clone(),
            l2_states: self.l2_states.clone(),
            total_rollups: self.total_rollups.clone(),
            total_transactions: self.total_transactions.clone(),
            state: self.state.clone(),
            vm: self.vm.clone(),
            mutation_lock: self.mutation_lock.clone(),
            audit_instance: self.audit_instance,
            audit_revision: self.audit_revision.clone(),
            experimental_zk: self.experimental_zk,
            history_retention: self.history_retention,
        }
    }
}

/// Versioned snapshot of all rollup bookkeeping and L2 states. u128 counters,
/// deposits, and L2 balances are string-encoded (`serde_json::Value` cannot hold
/// integers > u64::MAX); u128 fields inside Rollup use `u128_flex`.
#[derive(Debug, Serialize, Deserialize)]
struct RollupSnapshot {
    v: u32,
    rollups: BTreeMap<String, Rollup>,
    deposits: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    l2_states: BTreeMap<String, L2StateSnapshot>,
    total_rollups: String,
    total_transactions: String,
}

impl RollupService {
    fn try_mutation_guard(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
        let guard = self
            .mutation_lock
            .try_lock()
            .map_err(|_| "Rollup mutation busy; retry after current action".to_string())?;
        self.invalidate_audit_pages();
        Ok(guard)
    }

    fn checked_balance_total(
        balances: Option<&BTreeMap<String, u128>>,
        label: &str,
    ) -> Result<u128, String> {
        balances
            .into_iter()
            .flat_map(|map| map.values())
            .try_fold(0u128, |total, amount| {
                total
                    .checked_add(*amount)
                    .ok_or_else(|| format!("{} total overflow", label))
            })
    }

    pub fn new(state: Arc<WorldState>) -> Self {
        Self::with_vm(state, Arc::new(NusaVM::new()))
    }

    pub fn with_vm(state: Arc<WorldState>, vm: Arc<NusaVM>) -> Self {
        Self {
            rollups: Arc::new(Mutex::new(BTreeMap::new())),
            deposits: Arc::new(Mutex::new(BTreeMap::new())),
            l2_states: Arc::new(Mutex::new(BTreeMap::new())),
            total_rollups: Arc::new(Mutex::new(0)),
            total_transactions: Arc::new(Mutex::new(0)),
            state,
            vm,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            audit_instance: rand::random::<u128>(),
            audit_revision: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            experimental_zk: crate::rpc::privacy::experimental_zk_enabled(),
            history_retention: RollupHistoryRetention::from_env(),
        }
    }

    #[cfg(test)]
    pub fn with_experimental_zk(mut self, enabled: bool) -> Self {
        self.experimental_zk = enabled;
        self
    }

    #[cfg(test)]
    pub fn with_history_retention(mut self, retention: RollupHistoryRetention) -> Self {
        self.history_retention = retention;
        self
    }

    /// Snapshot all internal state as versioned JSON (`{"v":1,...}`).
    /// Synchronous; caller must hold the outer committed execution guard or
    /// otherwise guarantee no service mutation is in flight.
    pub fn snapshot(&self) -> serde_json::Value {
        // Lock order: rollups -> deposits -> l2_states -> total_rollups -> total_transactions.
        let rollups = self.rollups.lock().unwrap();
        let deposits = self.deposits.lock().unwrap();
        let l2_states = self.l2_states.lock().unwrap();
        let total_rollups = self.total_rollups.lock().unwrap();
        let total_transactions = self.total_transactions.lock().unwrap();
        let snap = RollupSnapshot {
            v: 1,
            rollups: rollups.clone(),
            deposits: deposits
                .iter()
                .map(|(rid, per_addr)| {
                    (
                        rid.clone(),
                        per_addr
                            .iter()
                            .map(|(addr, amt)| (addr.clone(), amt.to_string()))
                            .collect(),
                    )
                })
                .collect(),
            l2_states: l2_states
                .iter()
                .map(|(rid, st)| (rid.clone(), st.to_snapshot()))
                .collect(),
            total_rollups: total_rollups.to_string(),
            total_transactions: total_transactions.to_string(),
        };
        // Infallible: u128s are string- or flex-encoded (see above).
        serde_json::to_value(snap).expect("rollup snapshot serialization")
    }

    /// Batch 70 production restore: like `restore`, plus the
    /// escrow-vs-ledger check — recorded deposits per rollup
    /// must be covered by the actual L1 escrow balance
    /// (`system:rollup:{id}:escrow`), so a tampered snapshot
    /// cannot invent withdrawable deposits. Boot and
    /// rollback/state-sync paths use this; plain `restore`
    /// remains the ledger-unchecked variant for tests/local use.
    pub async fn restore_checked(&self, v: serde_json::Value) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        self.invalidate_audit_pages();
        // Parse deposit totals first to know which escrows to read.
        let deposits = v
            .get("deposits")
            .and_then(|d| d.as_object())
            .cloned()
            .unwrap_or_default();
        let mut escrow_balances: BTreeMap<String, u128> = BTreeMap::new();
        for rollup_id in deposits.keys() {
            let bal = self
                .state
                .try_get_balance(&rollup_escrow(rollup_id))
                .await?
                .unwrap_or(0);
            escrow_balances.insert(rollup_id.clone(), bal);
        }
        self.restore_inner(v, Some(&escrow_balances))
    }

    /// Restore a snapshot produced by `snapshot`, fully replacing all
    /// internal state. Parses and validates everything before touching
    /// live state, so a bad snapshot leaves the service unchanged.
    /// Synchronous; returns busy if another service mutation is in flight.
    /// Ledger-unchecked: production paths use `restore_checked`.
    pub fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let _mutation_guard = self.try_mutation_guard()?;
        self.restore_inner(v, None)
    }

    fn restore_inner(
        &self,
        v: serde_json::Value,
        escrow_balances: Option<&BTreeMap<String, u128>>,
    ) -> Result<(), String> {
        let mut snap: RollupSnapshot =
            serde_json::from_value(v).map_err(|e| format!("Invalid rollup snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!("Unsupported rollup snapshot version: {}", snap.v));
        }

        let mut deposits: BTreeMap<String, BTreeMap<String, u128>> = BTreeMap::new();
        for (rollup_id, per_addr) in snap.deposits {
            let mut parsed = BTreeMap::new();
            for (addr, amount) in per_addr {
                let amount: u128 = amount
                    .parse()
                    .map_err(|_| format!("Invalid deposit amount for {} in {}", addr, rollup_id))?;
                parsed.insert(addr, amount);
            }
            deposits.insert(rollup_id, parsed);
        }

        let mut l2_states: BTreeMap<String, L2State> = BTreeMap::new();
        for (rollup_id, l2_snap) in snap.l2_states {
            let state = L2State::from_snapshot(&l2_snap)
                .map_err(|e| format!("Invalid L2 state for {}: {}", rollup_id, e))?;
            l2_states.insert(rollup_id, state);
        }
        // Backward compatibility for legacy v1 snapshots created before `l2_states`:
        // seed L2 balances from recorded deposits when missing.
        for (rollup_id, per_addr) in &deposits {
            l2_states.entry(rollup_id.clone()).or_insert_with(|| {
                let mut seeded = L2State::default();
                for (addr, amt) in per_addr {
                    if *amt > 0 {
                        seeded.balances.insert(addr.clone(), *amt);
                    }
                }
                seeded
            });
        }
        for rollup_id in snap.rollups.keys() {
            l2_states.entry(rollup_id.clone()).or_default();
        }

        let total_rollups: u128 = snap
            .total_rollups
            .parse()
            .map_err(|_| "Invalid total_rollups in rollup snapshot".to_string())?;
        let total_transactions: u128 = snap
            .total_transactions
            .parse()
            .map_err(|_| "Invalid total_transactions in rollup snapshot".to_string())?;

        // Batch 63: validate history-retention bookkeeping before
        // touching live state. A pruned history must restore as
        // pruned (watermark intact, ids never reused); an
        // inconsistent snapshot is rejected explicitly rather than
        // silently resurrecting pruned batches/transactions or
        // reusing a batch id. Legacy snapshots (no counters) derive
        // next_batch_id from the retained batches.
        for rollup in snap.rollups.values_mut() {
            let mut prev_id = rollup.pruned_through_batch_id;
            for batch in &rollup.batches {
                if batch.batch_id == 0 || batch.batch_id <= prev_id {
                    return Err(format!(
                        "Invalid rollup snapshot: batch id {} in {} is not above pruned watermark / previous batch {}",
                        batch.batch_id, rollup.rollup_id, prev_id
                    ));
                }
                if batch.finalized && batch.reverted {
                    return Err(format!(
                        "Invalid rollup snapshot: batch {} in {} is both finalized and reverted",
                        batch.batch_id, rollup.rollup_id
                    ));
                }
                // Batch 64: stored proofs obey the submit caps;
                // a sovereign rollup never carries a proof.
                if let Some(proof) = &batch.proof {
                    let cap = match rollup.rollup_type {
                        RollupType::Optimistic => MAX_FRAUD_PROOF_BYTES,
                        RollupType::ZkRollup => MAX_VALIDITY_PROOF_BYTES,
                        RollupType::Sovereign => 0,
                    };
                    if proof.is_empty() || proof.len() > cap {
                        return Err(format!(
                            "Invalid rollup snapshot: batch {} in {} stored proof {} bytes exceeds cap {}",
                            batch.batch_id,
                            rollup.rollup_id,
                            proof.len(),
                            cap
                        ));
                    }
                }
                prev_id = batch.batch_id;
            }
            if rollup.next_batch_id == 0 {
                rollup.next_batch_id = prev_id
                    .checked_add(1)
                    .ok_or("Invalid rollup snapshot: batch id exhausted")?;
            } else if rollup.next_batch_id <= prev_id {
                return Err(format!(
                    "Invalid rollup snapshot: next_batch_id {} in {} would reuse an existing/pruned batch id (highest {})",
                    rollup.next_batch_id, rollup.rollup_id, prev_id
                ));
            }
            let retained_ids: std::collections::HashSet<u128> =
                rollup.batches.iter().map(|b| b.batch_id).collect();
            for tx in &rollup.transactions {
                if tx.batch_id != 0 && !retained_ids.contains(&tx.batch_id) {
                    return Err(format!(
                        "Invalid rollup snapshot: transaction {} in {} references pruned/nonexistent batch {}",
                        tx.tx_hash, rollup.rollup_id, tx.batch_id
                    ));
                }
            }
        }

        // Batch 70 escrow/bookkeeping invariants, before live
        // state is touched: deposits only for existing rollups
        // from non-system addresses; L2 balances sum exactly to
        // recorded deposits per rollup (deposit/withdraw adjust
        // both, L2 transfers conserve, fraud-revert replays
        // both — a mismatch is invented or vanished value);
        // and, when ledger balances are supplied, escrow covers
        // recorded deposits.
        for (rollup_id, per_addr) in &deposits {
            if !snap.rollups.contains_key(rollup_id) {
                return Err(format!(
                    "Invalid rollup snapshot: deposits for unknown rollup {}",
                    rollup_id
                ));
            }
            let mut deposit_total: u128 = 0;
            for (addr, amount) in per_addr {
                if addr.trim().is_empty() || is_system_address(addr) {
                    return Err(format!(
                        "Invalid rollup snapshot: deposit from invalid address {} in {}",
                        addr, rollup_id
                    ));
                }
                deposit_total = deposit_total.checked_add(*amount).ok_or_else(|| {
                    format!(
                        "Invalid rollup snapshot: deposit total overflow in {}",
                        rollup_id
                    )
                })?;
            }
            let l2_total: u128 = match l2_states.get(rollup_id) {
                Some(st) => st.balances.values().try_fold(0u128, |acc, amt| {
                    acc.checked_add(*amt).ok_or_else(|| {
                        format!(
                            "Invalid rollup snapshot: L2 balance total overflow in {}",
                            rollup_id
                        )
                    })
                })?,
                None => 0,
            };
            if l2_total != deposit_total {
                return Err(format!(
                    "Invalid rollup snapshot: L2 balances {} != recorded deposits {} in {}",
                    l2_total, deposit_total, rollup_id
                ));
            }
            if let Some(balances) = escrow_balances {
                let escrow = balances.get(rollup_id).copied().unwrap_or(0);
                if deposit_total > escrow {
                    return Err(format!(
                        "Invalid rollup snapshot: recorded deposits {} exceed escrow balance {} in {}",
                        deposit_total, escrow, rollup_id
                    ));
                }
            }
        }
        for (rollup_id, st) in &l2_states {
            if !deposits.contains_key(rollup_id) && st.balances.values().any(|amt| *amt > 0) {
                return Err(format!(
                    "Invalid rollup snapshot: L2 balances without deposits in {}",
                    rollup_id
                ));
            }
        }

        // Lock order: rollups -> deposits -> l2_states -> total_rollups -> total_transactions.
        let mut rollups = self.rollups.lock().unwrap();
        let mut deposits_guard = self.deposits.lock().unwrap();
        let mut l2_states_guard = self.l2_states.lock().unwrap();
        let mut total_rollups_guard = self.total_rollups.lock().unwrap();
        let mut total_transactions_guard = self.total_transactions.lock().unwrap();
        *rollups = snap.rollups;
        *deposits_guard = deposits;
        *l2_states_guard = l2_states;
        *total_rollups_guard = total_rollups;
        *total_transactions_guard = total_transactions;
        Ok(())
    }

    /// Drop deposit/withdraw log entries that can never be replayed
    /// again: fraud-revert only targets an unfinalized non-reverted
    /// batch and replays entries with `after_batch_id >= target`, so
    /// entries below the smallest such batch (or all entries when
    /// none exists) are dead weight in memory/snapshots (batch 52).
    fn prune_replay_logs(rollup: &mut Rollup) {
        let threshold = rollup
            .batches
            .iter()
            .filter(|b| !b.reverted && !b.finalized)
            .map(|b| b.batch_id)
            .min()
            .unwrap_or(u128::MAX);
        rollup
            .deposit_log
            .retain(|ev| ev.after_batch_id >= threshold);
        rollup
            .withdraw_log
            .retain(|ev| ev.after_batch_id >= threshold);
    }

    /// Highest batch id ever assigned in this rollup (0 = none),
    /// whether retained or pruned. Deposit/withdraw replay logs key
    /// off this, never off `batches.last()` (batch 63: the last
    /// retained batch may not be the last assigned once pruning
    /// and reverts interleave).
    fn last_batch_id(rollup: &Rollup) -> u128 {
        rollup
            .next_batch_id
            .saturating_sub(1)
            .max(rollup.pruned_through_batch_id)
            .max(rollup.batches.last().map(|b| b.batch_id).unwrap_or(0))
    }

    /// Distinct error for a pruned batch id vs a never-existing
    /// one (410-style, mirroring the existing "403: ..." string
    /// convention; the REST envelope is unchanged).
    fn batch_lookup_error(rollup: &Rollup, batch_id: u128) -> String {
        if batch_id != 0 && batch_id <= rollup.pruned_through_batch_id {
            format!(
                "410: Batch {} pruned by history retention (pruned through batch {}); finalized history beyond the retention window is not stored on this node",
                batch_id, rollup.pruned_through_batch_id
            )
        } else {
            "Batch not found".to_string()
        }
    }

    /// Batch 63: prune aged, irreversible batch history.
    ///
    /// What is NEVER pruned, by construction:
    /// - unfinalized non-reverted batches (still challengeable:
    ///   fraud-proof re-execution needs their transactions and
    ///   `pre_batch_state`; exits wait on them);
    /// - any batch inside its challenge window or inside the
    ///   retention age gate past it (floor 7 days past challenge
    ///   end, so earliest prune is creation + 14 days);
    /// - pending / reverted-pending transactions (`batch_id == 0`),
    ///   which encumber balances and must survive to re-batch;
    /// - deposit/withdraw replay logs (separate batch-52 rule),
    ///   live L2 state, deposits bookkeeping, `state_root`;
    /// - two anchors: the newest batch overall and the newest
    ///   finalized batch, so root linkage stays auditable from a
    ///   retained finalized batch (the L3 watchdog auditor chains
    ///   `prev_state_root` from the first retained batch) even if
    ///   everything older is gone.
    ///
    /// A finalized batch is already irreversible in this code
    /// (fraud proofs reject it, cascade-revert cannot cross it,
    /// sequential finalization has passed it), and an aged
    /// reverted batch's transactions already returned to pending,
    /// so removing their records + batched transactions cannot
    /// change balances, the state root, withdrawability, or any
    /// future fraud verdict. Only a contiguous prefix is removed
    /// (stop at the first ineligible batch), which is what makes
    /// the single `pruned_through_batch_id` watermark exact.
    ///
    /// Runs only inside replicated batch-lifecycle ops
    /// (create/finalize/validity/fraud) with the deterministic
    /// execution clock, never on reads or restore, and the config
    /// is bound into `config_hash`: every validator prunes
    /// identically or fails the handshake. Returns batches pruned.
    fn prune_history(rollup: &mut Rollup, cfg: RollupHistoryRetention, now: u128) -> usize {
        if !cfg.enabled() || rollup.batches.is_empty() {
            return 0;
        }
        let age_gate = cfg.age_gate_secs();
        let newest_id = rollup.batches.last().map(|b| b.batch_id).unwrap_or(0);
        let newest_finalized_id = rollup
            .batches
            .iter()
            .filter(|b| b.finalized && !b.reverted)
            .map(|b| b.batch_id)
            .max()
            .unwrap_or(0);

        // Count how much of the prefix is eligible. A batch is
        // prunable when it is irreversible, not an anchor, past
        // the minimum age gate, and either past the (possibly
        // longer) retention age or excess over the count cap.
        // Anchors/ineligible stop the prefix either way, so the
        // cap is a target, never a reason to prune young or
        // challengeable history, and exceeding it never rejects
        // new batches/exits.
        let total = rollup.batches.len();
        let mut prune_count = 0usize;
        for batch in &rollup.batches {
            let irreversible = batch.finalized || batch.reverted;
            let past_min_age = now
                >= batch
                    .challenge_period_end
                    .saturating_add(MIN_HISTORY_RETENTION_SECS as u128);
            let past_retention_age = cfg.retention_secs > 0
                && now >= batch.challenge_period_end.saturating_add(age_gate);
            let cap_excess = cfg.max_retained_batches > 0
                && (total - prune_count) > cfg.max_retained_batches as usize;
            if !irreversible
                || !past_min_age
                || !(past_retention_age || cap_excess)
                || batch.batch_id == newest_id
                || batch.batch_id == newest_finalized_id
            {
                break;
            }
            prune_count += 1;
        }
        if prune_count == 0 {
            return 0;
        }
        let watermark = rollup.batches[prune_count - 1].batch_id;
        rollup.batches.drain(..prune_count);
        rollup.pruned_through_batch_id = watermark;
        // Batched transactions of pruned batches go with them;
        // pending/reverted-pending (batch_id == 0) always stay.
        rollup
            .transactions
            .retain(|tx| tx.batch_id == 0 || tx.batch_id > watermark);
        prune_count
    }

    // Deploy new rollup (gates ZkRollup behind NUSA_ENABLE_EXPERIMENTAL_ZK)
    pub fn deploy_rollup(
        &self,
        name: String,
        rollup_type: RollupType,
        operator: String,
    ) -> Result<String, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        if matches!(rollup_type, RollupType::ZkRollup) && !self.experimental_zk {
            return Err(
                "ZkRollup is disabled by default until full L2 STF STARK circuits are enabled (set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)"
                    .to_string(),
            );
        }
        // Lock order: rollups -> l2_states -> total_rollups.
        let mut rollups = self.rollups.lock().unwrap();
        let mut l2_states = self.l2_states.lock().unwrap();
        let mut total = self.total_rollups.lock().unwrap();
        let next_total = total.checked_add(1).ok_or("Rollup id exhausted")?;
        let rollup_id = format!("rollup_{}", next_total);
        if rollups.contains_key(&rollup_id) {
            return Err("Rollup id would reuse an existing rollup".to_string());
        }

        let rollup = Rollup {
            rollup_id: rollup_id.clone(),
            rollup_type: rollup_type.clone(),
            name: name.clone(),
            operator,
            state_root: "genesis_root".to_string(),
            transactions: Vec::new(),
            batches: Vec::new(),
            active: true,
            deposit_log: Vec::new(),
            withdraw_log: Vec::new(),
            next_batch_id: 1,
            pruned_through_batch_id: 0,
        };

        rollups.insert(rollup_id.clone(), rollup);
        l2_states.insert(rollup_id.clone(), L2State::default());
        *total = next_total;

        println!("🚀 Rollup deployed: {} ({:?})", name, rollup_type);

        Ok(rollup_id)
    }

    // Submit transaction to rollup (validates L2 balance & dry-runs WASM payload)
    pub fn submit_transaction(
        &self,
        rollup_id: String,
        from: String,
        to: String,
        value: u128,
        data: Vec<u8>,
    ) -> Result<String, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        // Lock order: rollups -> l2_states -> total_transactions.
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get_mut(&rollup_id).ok_or("Rollup not found")?;

        if !rollup.active {
            return Err("Rollup not active".to_string());
        }
        if from.is_empty()
            || to.is_empty()
            || from.len() > MAX_L2_ADDRESS_LEN
            || to.len() > MAX_L2_ADDRESS_LEN
            || is_system_address(&from)
            || is_system_address(&to)
        {
            return Err("Invalid from/to address".to_string());
        }
        if data.len() > MAX_TX_DATA_BYTES {
            return Err(format!(
                "Transaction data exceeds {} bytes",
                MAX_TX_DATA_BYTES
            ));
        }
        // Count pending work and sender reservations in one pass. Stop as
        // soon as the pool is full; neither cap nor reservation semantics
        // change. Accumulate the sender total only when it is needed.
        let mut pending_count = 0;
        let mut pending_outgoing = Some(0u128);
        for pending in rollup.transactions.iter().filter(|t| t.batch_id == 0) {
            pending_count += 1;
            if pending_count >= MAX_PENDING_TXS {
                return Err(format!(
                    "Pending transaction pool full ({}); batch existing transactions first",
                    MAX_PENDING_TXS
                ));
            }
            if value > 0 && pending.from == from {
                pending_outgoing = pending_outgoing.and_then(|amt| amt.checked_add(pending.value));
            }
        }

        let l2_states = self.l2_states.lock().unwrap();
        if value > 0 {
            let l2_balance = l2_states
                .get(&rollup_id)
                .and_then(|st| st.balances.get(&from))
                .copied()
                .unwrap_or(0);
            let needed = pending_outgoing
                .ok_or("Pending outgoing L2 value overflow")?
                .checked_add(value)
                .ok_or("L2 transfer value overflow")?;
            if needed > l2_balance {
                return Err(format!(
                    "Insufficient L2 balance for {}: has {}, needs {}",
                    from, l2_balance, needed
                ));
            }
        }
        drop(l2_states);

        let (execution_output, fuel_consumed) = if nusa_vm::is_wasm_bytecode(&data) {
            let res = self.vm.execute_with_fuel(&data, DEFAULT_FUEL_LIMIT)?;
            (Some(res.output), res.fuel_consumed)
        } else {
            (None, 0)
        };

        let mut total_tx = self.total_transactions.lock().unwrap();
        let next_total = total_tx
            .checked_add(1)
            .ok_or("Rollup transaction id exhausted")?;
        let tx_hash = format!("tx_{}", next_total);

        let tx = RollupTransaction {
            tx_hash: tx_hash.clone(),
            from,
            to,
            value,
            data,
            batch_id: 0, // Will be assigned when batched
            execution_output,
            fuel_consumed,
            reverted_pending: false,
        };

        rollup.transactions.push(tx);
        *total_tx = next_total;

        println!("📝 Transaction submitted to rollup: {}", rollup_id);

        Ok(tx_hash)
    }

    // Create batch (operator): executes unbatched transactions in NusaVM and computes
    // deterministic BLAKE3 state_root from `prev_state_root` + L2 state delta.
    fn authorize_rollup_operator(rollup: &Rollup, caller: Option<&str>) -> Result<(), String> {
        match caller.map(str::trim).filter(|s| !s.is_empty()) {
            Some(op) if op == rollup.operator || crate::core::auth::is_operator(op) => Ok(()),
            Some(op) => Err(format!(
                "403: caller {} is not rollup operator ({})",
                op, rollup.operator
            )),
            None => Err("403: operator authorization required".to_string()),
        }
    }

    pub fn create_batch(
        &self,
        rollup_id: String,
        tx_count: usize,
        new_state_root: String,
        operator: Option<&str>,
    ) -> Result<u128, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        // Lock order: rollups -> l2_states.
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get_mut(&rollup_id).ok_or("Rollup not found")?;
        Self::authorize_rollup_operator(rollup, operator)?;
        if !rollup.active {
            return Err("Rollup not active".to_string());
        }

        let mut l2_states = self.l2_states.lock().unwrap();
        let empty_state = L2State::default();
        let pre_state = l2_states.get(&rollup_id).unwrap_or(&empty_state);
        let prev_state_root = rollup.state_root.clone();

        // tx_count == 0 means "all pending", capped at MAX_BATCH_TXS.
        // Apply the cap *before* collecting indexes: no need to allocate an
        // index for every pending transaction in a large rollup.
        let take = if tx_count == 0 {
            MAX_BATCH_TXS
        } else {
            tx_count.min(MAX_BATCH_TXS)
        };
        let selected_indices: Vec<usize> = rollup
            .transactions
            .iter()
            .enumerate()
            .filter(|(_, tx)| tx.batch_id == 0)
            .map(|(idx, _)| idx)
            .take(take)
            .collect();
        if selected_indices.is_empty() {
            // Batch 52: an empty batch advances the state root and
            // challenge/finality bookkeeping without moving any
            // transaction; it only serves to grief exits (withdraw
            // blocks on unfinalized batches) and bloat snapshots.
            return Err("Cannot create empty batch: no pending transactions".to_string());
        }

        // Reserve the next id before any mutation (including malicious or
        // corrupt snapshots whose persisted counter is exhausted).
        let batch_id = Self::last_batch_id(rollup)
            .checked_add(1)
            .ok_or("Rollup batch id exhausted")?;
        let following_id = batch_id.checked_add(1).ok_or("Rollup batch id exhausted")?;
        let ExecutedBatch {
            state: working_state,
            root: computed_root,
            outputs,
            fuel_consumed,
        } = Self::execute_batch_transactions(
            &self.vm,
            &prev_state_root,
            pre_state,
            selected_indices
                .iter()
                .map(|&idx| &rollup.transactions[idx]),
            selected_indices.len(),
        )?;

        let trimmed_claimed = new_state_root.trim();
        let committed_root = if trimmed_claimed.is_empty() || trimmed_claimed == "auto" {
            computed_root
        } else if matches!(rollup.rollup_type, RollupType::Optimistic) {
            // Optimistic rollups allow an operator-claimed root that can later
            // be challenged and reverted via `submit_fraud_proof`.
            trimmed_claimed.to_string()
        } else if trimmed_claimed == computed_root {
            computed_root
        } else {
            return Err(format!(
                "State root mismatch: claimed {}, computed {}",
                trimmed_claimed, computed_root
            ));
        };

        // Only now materialize the pre-state snapshot and commit metadata.
        let pre_batch_state = pre_state.to_snapshot();
        rollup.next_batch_id = following_id;
        let current_time = Self::current_timestamp();

        for ((&idx, (_, output)), fuel) in selected_indices.iter().zip(outputs).zip(fuel_consumed) {
            let target = &mut rollup.transactions[idx];
            target.batch_id = batch_id;
            target.reverted_pending = false;
            target.execution_output = Some(output);
            target.fuel_consumed = fuel;
        }

        let batch = RollupBatch {
            batch_id,
            tx_count: selected_indices.len(),
            prev_state_root,
            state_root: committed_root.clone(),
            proof: None,
            timestamp: current_time,
            finalized: false,
            challenge_period_end: current_time + CHALLENGE_PERIOD_SECS,
            pre_batch_state: Some(pre_batch_state),
            reverted: false,
        };

        l2_states.insert(rollup_id.clone(), working_state);
        rollup.batches.push(batch);
        rollup.state_root = committed_root;
        Self::prune_replay_logs(rollup);
        Self::prune_history(rollup, self.history_retention, current_time);

        println!(
            "📦 Batch created: {} in rollup {} ({} txs)",
            batch_id,
            rollup_id,
            selected_indices.len()
        );

        Ok(batch_id)
    }

    // Submit fraud proof (Optimistic Rollup): re-executes the batch's transactions
    // in `NusaVM` from `pre_batch_state` and reverts on divergence or execution failure.
    pub fn submit_fraud_proof(
        &self,
        rollup_id: String,
        batch_id: u128,
        fraud_proof: Vec<u8>,
    ) -> Result<String, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        if fraud_proof.is_empty() {
            return Err("Invalid fraud proof: proof payload cannot be empty".to_string());
        }
        if fraud_proof.len() > MAX_FRAUD_PROOF_BYTES {
            return Err(format!(
                "Invalid fraud proof: proof payload exceeds {} bytes",
                MAX_FRAUD_PROOF_BYTES
            ));
        }

        // Lock order: rollups -> l2_states.
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get_mut(&rollup_id).ok_or("Rollup not found")?;

        if !matches!(rollup.rollup_type, RollupType::Optimistic) {
            return Err("Not an optimistic rollup".to_string());
        }

        let batch_idx = rollup
            .batches
            .iter()
            .position(|b| b.batch_id == batch_id)
            .ok_or_else(|| Self::batch_lookup_error(rollup, batch_id))?;

        if rollup.batches[batch_idx].finalized {
            return Err("Batch already finalized".to_string());
        }
        if rollup.batches[batch_idx].reverted {
            return Err("Batch already reverted".to_string());
        }
        if rollup
            .batches
            .iter()
            .any(|b| !b.reverted && b.batch_id >= batch_id && b.finalized)
        {
            return Err("Cannot revert: a subsequent batch is already finalized".to_string());
        }

        let prev_state_root = rollup.batches[batch_idx].prev_state_root.clone();
        let claimed_root = rollup.batches[batch_idx].state_root.clone();
        // A missing predecessor or missing/excess transaction data is not
        // evidence of fraud. Never execute against an invented empty state or
        // partially retained history, since either could falsely revert an
        // honest batch and change balances. Legacy incomplete snapshots can
        // still be read, but cannot authorize a destructive challenge.
        let batch = &rollup.batches[batch_idx];
        let pre_snapshot = batch
            .pre_batch_state
            .as_ref()
            .ok_or("Cannot verify fraud proof: missing pre-batch state")?;
        let expected_count = batch.tx_count;
        if expected_count == 0 || expected_count > MAX_BATCH_TXS {
            return Err("Cannot verify fraud proof: invalid batch transaction count".to_string());
        }
        let replay_txs: Vec<&RollupTransaction> = rollup
            .transactions
            .iter()
            .filter(|tx| tx.batch_id == batch_id)
            .take(expected_count + 1)
            .collect();
        if replay_txs.len() != expected_count {
            return Err(
                "Cannot verify fraud proof: incomplete or inconsistent batch transaction data"
                    .to_string(),
            );
        }
        let mut working_restore = L2State::from_snapshot(pre_snapshot)?;

        let fraud_detected = match Self::execute_batch_transactions(
            &self.vm,
            &prev_state_root,
            &working_restore,
            replay_txs.into_iter(),
            expected_count,
        ) {
            Ok(recomputed) => recomputed.root != claimed_root,
            Err(_) => true,
        };

        if fraud_detected {
            // Compute and validate the complete rollback before changing
            // the proof, transaction reservations, flags, or live state.
            // The service gate excludes all other rollup mutations. Preserve
            // the original replay ordering and adjudication above.
            let deposits = self.deposits.lock().unwrap();
            let recorded_total =
                Self::checked_balance_total(deposits.get(&rollup_id), "Recorded deposits")?;
            let mut l2_states = self.l2_states.lock().unwrap();
            let current_state = l2_states.get(&rollup_id).ok_or("Rollup L2 state missing")?;
            if Self::checked_balance_total(Some(&current_state.balances), "L2 balance")?
                != recorded_total
            {
                return Err(
                    "Cannot revert: current L2 balances do not match recorded deposits".into(),
                );
            }
            Self::stage_bridge_log_replay(rollup, batch_id, &mut working_restore)?;
            if Self::checked_balance_total(Some(&working_restore.balances), "Restored L2 balance")?
                != recorded_total
            {
                return Err(
                    "Cannot revert: restored L2 balances do not match recorded deposits".into(),
                );
            }

            println!(
                "🚨 FRAUD DETECTED! Cascade-reverting batches >= {}",
                batch_id
            );
            rollup.batches[batch_idx].proof = Some(fraud_proof);
            for b in rollup.batches.iter_mut() {
                if b.batch_id >= batch_id && !b.reverted {
                    b.finalized = false;
                    b.reverted = true;
                }
            }
            // Return every transaction from the cascade-reverted batches to
            // the pending pool (original order preserved). Without this, a
            // sequencer claiming a fake root over valid transactions would
            // permanently destroy them once challenged: balances roll back
            // but the txs could never be re-batched. Re-pending makes the
            // valid txs survive to be re-batched under an honest root; the
            // sender's restored balance stays encumbered by them.
            for tx in rollup.transactions.iter_mut() {
                if tx.batch_id >= batch_id {
                    tx.batch_id = 0;
                    tx.reverted_pending = true;
                }
            }
            Self::prune_replay_logs(rollup);
            Self::prune_history(rollup, self.history_retention, Self::current_timestamp());
            rollup.state_root = prev_state_root;
            l2_states.insert(rollup_id, working_restore);
            Ok("Fraud proven, batch reverted".to_string())
        } else {
            Err("Invalid fraud proof: re-execution matches claimed state_root".to_string())
        }
    }

    /// Stage the historical bridge effects onto an isolated pre-batch state.
    /// Bridge logs store batch ids, not a shared cross-log sequence number;
    /// preserve the existing deposit-then-withdraw replay (within each log,
    /// insertion order). No claim that this authenticates a restored snapshot.
    fn stage_bridge_log_replay(
        rollup: &Rollup,
        batch_id: u128,
        working: &mut L2State,
    ) -> Result<(), String> {
        let last_batch_id = Self::last_batch_id(rollup);
        let mut last_event = 0;
        for ev in &rollup.deposit_log {
            // The live bridge always appends at the monotonically assigned
            // last batch id; equal ids are valid between successive batches.
            if ev.after_batch_id < last_event
                || ev.after_batch_id > last_batch_id
                || ev.address.is_empty()
                || is_system_address(&ev.address)
                || ev.amount == 0
            {
                return Err("Cannot revert: invalid deposit replay log".into());
            }
            last_event = ev.after_batch_id;
            if ev.after_batch_id >= batch_id {
                let cur = working.balances.get(&ev.address).copied().unwrap_or(0);
                let new = cur
                    .checked_add(ev.amount)
                    .ok_or("Cannot revert: deposit replay overflow")?;
                working.balances.insert(ev.address.clone(), new);
            }
        }
        let mut last_event = 0;
        for ev in &rollup.withdraw_log {
            if ev.after_batch_id < last_event
                || ev.after_batch_id > last_batch_id
                || ev.address.is_empty()
                || is_system_address(&ev.address)
                || ev.amount == 0
            {
                return Err("Cannot revert: invalid withdrawal replay log".into());
            }
            last_event = ev.after_batch_id;
            if ev.after_batch_id >= batch_id {
                let cur = working.balances.get(&ev.address).copied().unwrap_or(0);
                let new = cur
                    .checked_sub(ev.amount)
                    .ok_or("Cannot revert: withdrawal replay underflow")?;
                if new == 0 {
                    working.balances.remove(&ev.address);
                } else {
                    working.balances.insert(ev.address.clone(), new);
                }
            }
        }
        Ok(())
    }

    /// Generate a real Winterfell STARK validity proof for a ZK rollup batch
    /// using `crate::rpc::zkvm_real`.
    pub fn generate_batch_validity_proof(
        &self,
        rollup_id: &str,
        batch_id: u128,
    ) -> Result<Vec<u8>, String> {
        if !self.experimental_zk {
            return Err(
                "ZK rollup validity proofs are disabled by default (set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)"
                    .to_string(),
            );
        }
        let batch = self.get_batch(rollup_id.to_string(), batch_id)?;
        let program = zk_batch_transition_program();
        let inputs = batch_zk_public_inputs(&batch);
        let outcome = zkvm_real::prove(&program, 0, true, inputs)?;
        Ok(outcome.proof_bytes)
    }

    // Submit validity proof (ZK Rollup) — verified by real Winterfell STARK verifier
    pub fn submit_validity_proof(
        &self,
        rollup_id: String,
        batch_id: u128,
        validity_proof: Vec<u8>,
    ) -> Result<String, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        // Batch 64: explicit size cap before any lock/verify/store
        // work, mirroring submit_fraud_proof.
        if validity_proof.is_empty() {
            return Err("Invalid validity proof: proof payload cannot be empty".to_string());
        }
        if validity_proof.len() > MAX_VALIDITY_PROOF_BYTES {
            return Err(format!(
                "Invalid validity proof: proof payload exceeds {} bytes",
                MAX_VALIDITY_PROOF_BYTES
            ));
        }
        if !self.experimental_zk {
            return Err(
                "ZK rollup validity proofs are disabled by default (set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)"
                    .to_string(),
            );
        }
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get_mut(&rollup_id).ok_or("Rollup not found")?;

        match rollup.rollup_type {
            RollupType::ZkRollup => {
                if rollup
                    .batches
                    .iter()
                    .any(|b| !b.reverted && b.batch_id < batch_id && !b.finalized)
                {
                    return Err(format!(
                        "Cannot finalize batch {} before earlier batches are finalized",
                        batch_id
                    ));
                }
                {
                    let lookup_err = Self::batch_lookup_error(rollup, batch_id);
                    let batch = rollup
                        .batches
                        .iter_mut()
                        .find(|b| b.batch_id == batch_id)
                        .ok_or(lookup_err)?;

                    if batch.reverted {
                        return Err("Batch was reverted".to_string());
                    }
                    if batch.finalized {
                        return Err("Batch already finalized".to_string());
                    }

                    Self::verify_validity_proof(batch, &validity_proof)?;

                    batch.proof = Some(validity_proof);
                    batch.finalized = true;
                }

                println!("✅ Validity proof verified: Batch {} finalized", batch_id);
                Self::prune_history(rollup, self.history_retention, Self::current_timestamp());

                Ok("Batch finalized instantly".to_string())
            }
            _ => Err("Not a ZK rollup".to_string()),
        }
    }

    // Finalize batch sequentially (after challenge period / validity proof)
    pub fn finalize_batch(
        &self,
        rollup_id: String,
        batch_id: u128,
        operator: Option<&str>,
    ) -> Result<String, String> {
        let _mutation_guard = self.try_mutation_guard()?;
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get_mut(&rollup_id).ok_or("Rollup not found")?;
        Self::authorize_rollup_operator(rollup, operator)?;

        if rollup
            .batches
            .iter()
            .any(|b| !b.reverted && b.batch_id < batch_id && !b.finalized)
        {
            return Err(format!(
                "Cannot finalize batch {} before earlier batches are finalized",
                batch_id
            ));
        }

        let current_time = Self::current_timestamp();
        let msg = {
            let lookup_err = Self::batch_lookup_error(rollup, batch_id);
            let batch = rollup
                .batches
                .iter_mut()
                .find(|b| b.batch_id == batch_id)
                .ok_or(lookup_err)?;

            if batch.reverted {
                return Err("Batch was reverted".to_string());
            }
            if batch.finalized {
                return Err("Already finalized".to_string());
            }

            match rollup.rollup_type {
                RollupType::Optimistic => {
                    if current_time < batch.challenge_period_end {
                        return Err("Challenge period not ended".to_string());
                    }

                    batch.finalized = true;

                    println!("✅ Batch finalized: {} (challenge period ended)", batch_id);
                    "Batch finalized after challenge period".to_string()
                }
                RollupType::ZkRollup => {
                    if batch.proof.is_none() {
                        return Err("No validity proof".to_string());
                    }

                    batch.finalized = true;

                    println!("✅ Batch finalized: {} (validity proof)", batch_id);
                    "Batch finalized with validity proof".to_string()
                }
                RollupType::Sovereign => {
                    batch.finalized = true;
                    "Sovereign rollup batch finalized".to_string()
                }
            }
        };
        // Batch 63: finalizing may make older batches prunable
        // (the just-finalized batch itself is an anchor and inside
        // the age gate, so it is never pruned by its own finalize).
        Self::prune_history(rollup, self.history_retention, current_time);
        Ok(msg)
    }

    // Bridge deposit L1 -> Rollup: debit `from` into the rollup escrow
    // (`system:rollup:{rollup_id}`), record the deposit, and credit the
    // user's isolated L2 balance. Validate -> transfer -> mutate.
    pub async fn bridge_deposit(
        &self,
        rollup_id: String,
        from: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if from.is_empty() || is_system_address(&from) {
            return Err("Invalid from address".to_string());
        }
        let _mutation_guard = self.mutation_lock.lock().await;
        self.invalidate_audit_pages();

        // Stage all fallible arithmetic and identifiers while no other rollup
        // mutation (including fraud reversion or restore) can interleave.
        let (rollup_name, after_batch_id, recorded_total, new_deposit, new_l2, tx_hash, next_tx) = {
            let rollups = self.rollups.lock().unwrap();
            let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;
            if !rollup.active {
                return Err("Rollup not active".to_string());
            }
            let deposits = self.deposits.lock().unwrap();
            let per_addr = deposits.get(&rollup_id);
            let recorded_total = Self::checked_balance_total(per_addr, "Recorded deposits")?;
            recorded_total
                .checked_add(amount)
                .ok_or("Recorded deposits total overflow")?;
            let new_deposit = per_addr
                .and_then(|balances| balances.get(&from))
                .copied()
                .unwrap_or(0)
                .checked_add(amount)
                .ok_or("Deposit total overflow")?;

            let l2_states = self.l2_states.lock().unwrap();
            let l2 = l2_states.get(&rollup_id).ok_or("Rollup L2 state missing")?;
            if Self::checked_balance_total(Some(&l2.balances), "L2 balance")? != recorded_total {
                return Err("Rollup L2 balance total does not match recorded deposits".to_string());
            }
            let new_l2 = l2
                .balances
                .get(&from)
                .copied()
                .unwrap_or(0)
                .checked_add(amount)
                .ok_or("L2 balance overflow")?;

            let total_tx = self.total_transactions.lock().unwrap();
            let next_tx = total_tx
                .checked_add(1)
                .ok_or("Rollup transaction id exhausted")?;
            (
                rollup.name.clone(),
                Self::last_batch_id(rollup),
                recorded_total,
                new_deposit,
                new_l2,
                format!("deposit_{}", *total_tx),
                next_tx,
            )
        };

        let escrow = rollup_escrow(&rollup_id);
        let escrow_balance = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
        if escrow_balance < recorded_total {
            return Err("Native rollup escrow does not cover recorded deposits".to_string());
        }
        escrow_balance
            .checked_add(amount)
            .ok_or("Native rollup escrow overflow")?;
        self.state
            .try_get_nonce(&from)
            .await?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("Native source nonce exhausted")?;

        // No sync collection guard is held across this await. The mutation
        // gate still holds our staged values stable. Production dispatch
        // persists this effect and the service snapshot in the ambient block
        // transaction; a failed native transfer leaves the plan unapplied.
        self.state.transfer_balance(&from, &escrow, amount).await?;

        {
            let mut rollups = self.rollups.lock().unwrap();
            let mut deposits = self.deposits.lock().unwrap();
            let mut l2_states = self.l2_states.lock().unwrap();
            let mut total_tx = self.total_transactions.lock().unwrap();
            rollups
                .get_mut(&rollup_id)
                .expect("rollup held by mutation gate")
                .deposit_log
                .push(RollupDepositEvent {
                    address: from.clone(),
                    amount,
                    after_batch_id,
                });
            deposits
                .entry(rollup_id.clone())
                .or_default()
                .insert(from.clone(), new_deposit);
            l2_states
                .get_mut(&rollup_id)
                .expect("L2 state held by mutation gate")
                .balances
                .insert(from.clone(), new_l2);
            *total_tx = next_tx;
        }

        println!(
            "🌉 Deposit: {} base units → rollup {} by {}",
            amount, rollup_name, from
        );
        Ok(tx_hash)
    }

    // Bridge withdraw Rollup -> L1: verify L2 state finality and sufficient L2
    // balance, then credit escrow -> `to` and debit L2 + escrow bookkeeping.
    // Withdrawals are allowed even if the rollup is inactive (exit path).
    pub async fn bridge_withdraw(
        &self,
        rollup_id: String,
        to: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if to.is_empty() || is_system_address(&to) {
            return Err("Invalid to address".to_string());
        }
        let _mutation_guard = self.mutation_lock.lock().await;
        self.invalidate_audit_pages();

        // Plan exact debits before the native transfer. Preserve the existing
        // exit gates and deterministic deposit debit order: recipient's own
        // deposits first, then other addresses in BTreeMap order.
        let (
            rollup_name,
            after_batch_id,
            recorded_total,
            deposit_updates,
            new_l2,
            tx_hash,
            next_tx,
        ) = {
            let rollups = self.rollups.lock().unwrap();
            let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;

            if rollup
                .transactions
                .iter()
                .any(|tx| tx.batch_id == 0 && !tx.reverted_pending)
            {
                return Err("Cannot withdraw: pending unbatched L2 transactions must be batched and finalized".to_string());
            }
            let reverted_pending_outgoing = rollup
                .transactions
                .iter()
                .filter(|tx| tx.batch_id == 0 && tx.reverted_pending && tx.from == to)
                .try_fold(0u128, |acc, tx| {
                    acc.checked_add(tx.value)
                        .ok_or("Pending outgoing L2 value overflow")
                })?;
            if rollup.batches.iter().any(|b| !b.reverted && !b.finalized) {
                return Err(
                    "Cannot withdraw: unfinalized non-reverted batches must be finalized first"
                        .to_string(),
                );
            }

            let deposits = self.deposits.lock().unwrap();
            let per_addr = deposits.get(&rollup_id);
            let recorded_total = Self::checked_balance_total(per_addr, "Recorded deposits")?;
            if amount > recorded_total {
                return Err(format!(
                    "Withdrawal exceeds recorded deposits: has {}, needs {}",
                    recorded_total, amount
                ));
            }

            let l2_states = self.l2_states.lock().unwrap();
            let l2 = l2_states.get(&rollup_id).ok_or("Rollup L2 state missing")?;
            if Self::checked_balance_total(Some(&l2.balances), "L2 balance")? != recorded_total {
                return Err("Rollup L2 balance total does not match recorded deposits".to_string());
            }
            let l2_balance = l2.balances.get(&to).copied().unwrap_or(0);
            let new_l2 = l2_balance.checked_sub(amount).ok_or_else(|| {
                format!(
                    "Withdrawal exceeds L2 balance: has {}, needs {}",
                    l2_balance, amount
                )
            })?;
            // An underfunded reservation leaves no withdrawable balance.
            let withdrawable = l2_balance.saturating_sub(reverted_pending_outgoing);
            if amount > withdrawable {
                return Err(format!(
                    "Withdrawal exceeds unencumbered L2 balance: has {} unencumbered ({} encumbered by reverted-pending transactions), needs {}",
                    withdrawable, reverted_pending_outgoing, amount
                ));
            }

            let per_addr = per_addr.ok_or("Rollup deposit bookkeeping missing")?;
            let mut remaining = amount;
            let mut updates = Vec::new();
            // Debit the recipient's deposit first, if present.
            if let Some(own) = per_addr.get(&to) {
                let take = (*own).min(remaining);
                updates.push((to.clone(), *own - take));
                remaining -= take;
            }
            for (address, balance) in per_addr {
                if remaining == 0 {
                    break;
                }
                if address == &to {
                    continue;
                }
                let take = (*balance).min(remaining);
                updates.push((address.clone(), *balance - take));
                remaining -= take;
            }
            if remaining != 0 {
                return Err("Rollup deposit bookkeeping cannot fund withdrawal".to_string());
            }
            let total_tx = self.total_transactions.lock().unwrap();
            let next_tx = total_tx
                .checked_add(1)
                .ok_or("Rollup transaction id exhausted")?;
            (
                rollup.name.clone(),
                Self::last_batch_id(rollup),
                recorded_total,
                updates,
                new_l2,
                format!("withdraw_{}", *total_tx),
                next_tx,
            )
        };

        let escrow = rollup_escrow(&rollup_id);
        let escrow_balance = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
        if escrow_balance < recorded_total {
            return Err("Native rollup escrow does not cover recorded deposits".to_string());
        }
        self.state
            .try_get_balance(&to)
            .await?
            .unwrap_or(0)
            .checked_add(amount)
            .ok_or("Native withdrawal destination overflow")?;
        self.state
            .try_get_nonce(&escrow)
            .await?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or("Native escrow nonce exhausted")?;

        // Only apply the already-checked plan if the L1 transfer succeeds.
        // The async mutation gate prevents a direct service call from adding
        // a reservation, batching, reverting or restoring meanwhile.
        self.state.transfer_balance(&escrow, &to, amount).await?;

        {
            let mut rollups = self.rollups.lock().unwrap();
            let mut deposits = self.deposits.lock().unwrap();
            let mut l2_states = self.l2_states.lock().unwrap();
            let mut total_tx = self.total_transactions.lock().unwrap();
            rollups
                .get_mut(&rollup_id)
                .expect("rollup held by mutation gate")
                .withdraw_log
                .push(RollupWithdrawEvent {
                    address: to.clone(),
                    amount,
                    after_batch_id,
                });
            let per_addr = deposits
                .get_mut(&rollup_id)
                .expect("deposits held by mutation gate");
            for (address, new_balance) in deposit_updates {
                if new_balance == 0 {
                    per_addr.remove(&address);
                } else {
                    per_addr.insert(address, new_balance);
                }
            }
            let l2 = &mut l2_states
                .get_mut(&rollup_id)
                .expect("L2 state held by mutation gate")
                .balances;
            if new_l2 == 0 {
                l2.remove(&to);
            } else {
                l2.insert(to.clone(), new_l2);
            }
            *total_tx = next_tx;
        }

        println!(
            "🌉 Withdraw: {} base units ← rollup {} to {}",
            amount, rollup_name, to
        );
        Ok(tx_hash)
    }

    // Get rollup info
    pub fn get_rollup(&self, rollup_id: String) -> Result<Rollup, String> {
        let rollups = self.rollups.lock().unwrap();
        rollups
            .get(&rollup_id)
            .cloned()
            .ok_or("Rollup not found".to_string())
    }

    // Get isolated L2 state for a rollup
    pub fn get_l2_state(&self, rollup_id: &str) -> Result<L2State, String> {
        let rollups = self.rollups.lock().unwrap();
        if !rollups.contains_key(rollup_id) {
            return Err("Rollup not found".to_string());
        }
        let l2_states = self.l2_states.lock().unwrap();
        Ok(l2_states.get(rollup_id).cloned().unwrap_or_default())
    }

    pub fn get_l2_balance(&self, rollup_id: &str, address: &str) -> u128 {
        let l2_states = self.l2_states.lock().unwrap();
        l2_states
            .get(rollup_id)
            .and_then(|st| st.balances.get(address))
            .copied()
            .unwrap_or(0)
    }

    // Get all rollups
    pub fn list_rollups(&self) -> Vec<Rollup> {
        let rollups = self.rollups.lock().unwrap();
        rollups.values().cloned().collect()
    }

    // Get batch info
    pub fn get_batch(&self, rollup_id: String, batch_id: u128) -> Result<RollupBatch, String> {
        let rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;

        rollup
            .batches
            .iter()
            .find(|b| b.batch_id == batch_id)
            .cloned()
            .ok_or_else(|| Self::batch_lookup_error(rollup, batch_id))
    }

    // Get stats
    pub fn get_stats(&self) -> HashMap<String, u128> {
        let rollups = self.rollups.lock().unwrap();
        let deposits = self.deposits.lock().unwrap();
        let total = self.total_rollups.lock().unwrap();
        let total_tx = self.total_transactions.lock().unwrap();

        let active_rollups = rollups.values().filter(|r| r.active).count() as u128;
        // Batch 63: total_batches is the lifetime count (retained
        // + pruned, identical to the old retained count when
        // retention is off); retained/pruned split out explicitly.
        let retained_batches: u128 = rollups.values().map(|r| r.batches.len() as u128).sum();
        let pruned_batches: u128 = rollups.values().map(|r| r.pruned_through_batch_id).sum();
        let total_batches = retained_batches + pruned_batches;
        let total_deposits: u128 = deposits
            .values()
            .flat_map(|per_addr| per_addr.values())
            .fold(0u128, |acc, amt| acc.saturating_add(*amt));

        let mut stats = HashMap::new();
        stats.insert("total_rollups".to_string(), *total);
        stats.insert("active_rollups".to_string(), active_rollups);
        stats.insert("total_transactions".to_string(), *total_tx);
        stats.insert("total_batches".to_string(), total_batches);
        stats.insert("retained_batches".to_string(), retained_batches);
        stats.insert("pruned_batches".to_string(), pruned_batches);
        stats.insert("total_deposits".to_string(), total_deposits);

        stats
    }

    fn execute_batch_transactions<'a>(
        vm: &NusaVM,
        prev_state_root: &str,
        base_state: &L2State,
        txs: impl Iterator<Item = &'a RollupTransaction>,
        expected_count: usize,
    ) -> Result<ExecutedBatch, String> {
        let mut working = base_state.clone();
        let mut tx_outputs: Vec<(String, String)> = Vec::with_capacity(expected_count);
        let mut fuel_consumed = Vec::with_capacity(expected_count);

        for tx in txs {
            let (output, fuel) = nusa_vm::execute_l2_transaction(
                vm,
                &mut working,
                &tx.tx_hash,
                &tx.from,
                &tx.to,
                tx.value,
                &tx.data,
            )?;
            fuel_consumed.push(fuel);
            tx_outputs.push((tx.tx_hash.clone(), output));
        }

        let new_root = nusa_vm::compute_state_root(prev_state_root, &working, &tx_outputs);
        Ok(ExecutedBatch {
            state: working,
            root: new_root,
            outputs: tx_outputs,
            fuel_consumed,
        })
    }

    fn verify_validity_proof(batch: &RollupBatch, proof: &[u8]) -> Result<(), String> {
        let program = zk_batch_transition_program();
        let inputs = batch_zk_public_inputs(batch);
        let expected_output = zkvm_real::execute(&program, 0, inputs)?;
        zkvm_real::verify_proof(&program, None, Some(0), inputs, expected_output, proof).map(|_| ())
    }

    fn current_timestamp() -> u128 {
        crate::core::module_log::deterministic_now_secs() as u128
    }
}

// ========================================
// REQUEST/RESPONSE MODELS
// ========================================

#[derive(Deserialize)]
pub struct DeployRollupRequest {
    pub name: String,
    pub rollup_type: String, // "optimistic" | "zk" | "sovereign"
    pub operator: String,
}

#[derive(Deserialize)]
pub struct SubmitTransactionRequest {
    pub rollup_id: String,
    pub from: String,
    pub to: String,
    #[serde(with = "u128_flex")]
    pub value: u128,
    #[serde(default)]
    pub data: Vec<u8>,
}

#[derive(Deserialize)]
pub struct CreateBatchRequest {
    pub rollup_id: String,
    #[serde(default)]
    pub tx_count: usize,
    #[serde(default)]
    pub new_state_root: String,
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Deserialize)]
pub struct SubmitProofRequest {
    pub rollup_id: String,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    pub proof: Vec<u8>,
}

#[derive(Deserialize)]
pub struct FinalizeBatchRequest {
    pub rollup_id: String,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Deserialize)]
pub struct BridgeRequest {
    pub rollup_id: String,
    pub address: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
}

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

// ========================================
// REST API HANDLERS
// ========================================

pub fn rollup_routes(
    service: Arc<RollupService>,
) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
    let deploy = warp::path!("rollups" / "deploy")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_deploy_rollup);

    let submit_tx = warp::path!("rollups" / "transaction" / "submit")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_submit_transaction);

    let create_batch = warp::path!("rollups" / "batch" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_batch);

    let fraud_proof = warp::path!("rollups" / "proof" / "fraud")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_fraud_proof);

    let validity_proof = warp::path!("rollups" / "proof" / "validity")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_validity_proof);

    let finalize = warp::path!("rollups" / "batch" / "finalize")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_finalize_batch);

    let deposit = warp::path!("rollups" / "bridge" / "deposit")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_bridge_deposit);

    let withdraw = warp::path!("rollups" / "bridge" / "withdraw")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_bridge_withdraw);

    let get_l2_state = warp::path!("rollups" / String / "state")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_l2_state);

    let get_rollup = warp::path!("rollups" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_rollup);

    let list_rollups = warp::path!("rollups")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_rollups);

    let get_batch = warp::path!("rollups" / String / "batch" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_batch);

    let stats = warp::path!("rollups" / "stats")
        .and(warp::get())
        .and(with_service(service))
        .and_then(handle_get_stats);

    deploy
        .or(submit_tx)
        .or(create_batch)
        .or(fraud_proof)
        .or(validity_proof)
        .or(finalize)
        .or(deposit)
        .or(withdraw)
        // `stats` must precede `get_rollup`: warp tries alternatives in
        // order, so `/rollups/{id}` would otherwise capture "stats" as a
        // rollup_id and the stats route would be unreachable.
        .or(stats)
        .or(get_l2_state)
        .or(get_rollup)
        .or(list_rollups)
        .or(get_batch)
}

fn with_service(
    service: Arc<RollupService>,
) -> impl Filter<Extract = (Arc<RollupService>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || service.clone())
}

// Handler implementations
async fn handle_deploy_rollup(
    req: DeployRollupRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    let rollup_type = match req.rollup_type.as_str() {
        "optimistic" => RollupType::Optimistic,
        "zk" => RollupType::ZkRollup,
        "sovereign" => RollupType::Sovereign,
        _ => {
            return Ok(warp::reply::json(&ApiResponse::<String> {
                success: false,
                data: None,
                error: Some("Invalid rollup type".to_string()),
            }))
        }
    };

    match service.deploy_rollup(req.name, rollup_type, req.operator) {
        Ok(rollup_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rollup_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_submit_transaction(
    req: SubmitTransactionRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_transaction(req.rollup_id, req.from, req.to, req.value, req.data) {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_create_batch(
    req: CreateBatchRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.create_batch(
        req.rollup_id,
        req.tx_count,
        req.new_state_root,
        req.operator.as_deref(),
    ) {
        Ok(batch_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(batch_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_fraud_proof(
    req: SubmitProofRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_fraud_proof(req.rollup_id, req.batch_id, req.proof) {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_validity_proof(
    req: SubmitProofRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_validity_proof(req.rollup_id, req.batch_id, req.proof) {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_finalize_batch(
    req: FinalizeBatchRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.finalize_batch(req.rollup_id, req.batch_id, req.operator.as_deref()) {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_bridge_deposit(
    req: BridgeRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service
        .bridge_deposit(req.rollup_id, req.address, req.amount)
        .await
    {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_bridge_withdraw(
    req: BridgeRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service
        .bridge_withdraw(req.rollup_id, req.address, req.amount)
        .await
    {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_l2_state(
    rollup_id: String,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.get_l2_state(&rollup_id) {
        Ok(st) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(st.to_snapshot()),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<L2StateSnapshot> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_rollup(
    rollup_id: String,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.get_rollup(rollup_id) {
        Ok(rollup) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rollup),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Rollup> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_rollups(service: Arc<RollupService>) -> Result<impl Reply, Rejection> {
    let rollups = service.list_rollups();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(rollups),
        error: None::<String>,
    }))
}

async fn handle_get_batch(
    rollup_id: String,
    batch_id: String,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    let batch_id_num = match batch_id.parse::<u128>() {
        Ok(id) => id,
        Err(_) => {
            return Ok(warp::reply::json(&ApiResponse::<RollupBatch> {
                success: false,
                data: None,
                error: Some("Invalid batch ID".to_string()),
            }))
        }
    };

    match service.get_batch(rollup_id, batch_id_num) {
        Ok(batch) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(batch),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<RollupBatch> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_stats(service: Arc<RollupService>) -> Result<impl Reply, Rejection> {
    let stats = service.get_stats();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(stats),
        error: None::<String>,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WASM_RETURN_42: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type section: () -> i32
        0x03, 0x02, 0x01, 0x00, // function section
        0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run"
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // code: i32.const 42; end
    ];

    #[tokio::test]
    async fn deposit_and_withdraw_move_real_balances_capped_by_deposits() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::Optimistic, "op".to_string())
            .unwrap();

        svc.bridge_deposit(rid.clone(), "alice".to_string(), 400)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(600));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(400));
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 400);
        assert_eq!(svc.get_stats()["total_deposits"], 400);

        // Withdrawal above recorded deposits is rejected, nothing moves —
        // even for a different address with no deposits at all.
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".to_string(), 401)
            .await
            .is_err());
        assert!(svc
            .bridge_withdraw(rid.clone(), "mallory".to_string(), 1)
            .await
            .is_err());
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(400));

        svc.bridge_withdraw(rid.clone(), "alice".to_string(), 150)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(750));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(250));
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 250);
        assert_eq!(svc.get_stats()["total_deposits"], 250);
    }

    #[tokio::test]
    async fn deposit_with_insufficient_funds_leaves_state_unchanged() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("bob", 10).await;
        let svc = RollupService::new(state.clone()).with_experimental_zk(true);
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::ZkRollup, "op".to_string())
            .unwrap();

        assert!(svc
            .bridge_deposit(rid.clone(), "bob".to_string(), 11)
            .await
            .is_err());
        assert_eq!(state.get_balance("bob").await, Some(10));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, None);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        assert_eq!(svc.get_stats()["total_deposits"], 0);
        assert_eq!(svc.get_stats()["total_transactions"], 0);
    }

    /// Batch 64: validity-proof size cap at submit (empty and
    /// cap+1 rejected explicitly before lock/verify; exactly cap
    /// passes the size gate and fails later for a different
    /// reason), fraud cap unchanged, and stored-proof caps on
    /// restore.
    #[tokio::test]
    async fn batch64_validity_proof_size_cap_boundary() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state);
        // Empty rejected.
        let err = svc
            .submit_validity_proof("rollup_1".to_string(), 1, Vec::new())
            .unwrap_err();
        assert!(err.contains("cannot be empty"), "unexpected: {}", err);
        // Cap + 1 rejected explicitly (before ZK-disabled gate).
        let err = svc
            .submit_validity_proof(
                "rollup_1".to_string(),
                1,
                vec![7u8; MAX_VALIDITY_PROOF_BYTES + 1],
            )
            .unwrap_err();
        assert!(
            err.contains(&format!("exceeds {} bytes", MAX_VALIDITY_PROOF_BYTES)),
            "unexpected: {}",
            err
        );
        // Exactly cap passes the size gate (fails on ZK gate /
        // unknown rollup instead, never on size).
        let err = svc
            .submit_validity_proof(
                "rollup_1".to_string(),
                1,
                vec![7u8; MAX_VALIDITY_PROOF_BYTES],
            )
            .unwrap_err();
        assert!(!err.contains("exceeds"), "unexpected: {}", err);
        assert_eq!(MAX_VALIDITY_PROOF_BYTES, 512 * 1024);
        assert_eq!(MAX_FRAUD_PROOF_BYTES, 64 * 1024);

        // Stored proof above cap in a snapshot is rejected on
        // restore, live state untouched.
        let rid = svc
            .deploy_rollup("cap".to_string(), RollupType::Optimistic, "op".to_string())
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".to_string(), 100)
            .await
            .unwrap();
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            5,
            Vec::new(),
        )
        .unwrap();
        svc.create_batch(rid.clone(), 1, String::new(), Some("op"))
            .unwrap();
        let mut snap = svc.snapshot();
        snap["rollups"][&rid]["batches"][0]["proof"] =
            serde_json::json!(vec![1u8; MAX_FRAUD_PROOF_BYTES + 1]);
        let before = svc.snapshot();
        assert!(svc.restore(snap).is_err());
        assert_eq!(svc.snapshot(), before);
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip_and_full_replace() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::Sovereign, "op".to_string())
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".to_string(), 400)
            .await
            .unwrap();
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            5,
            vec![1, 2, 3],
        )
        .unwrap();
        let batch_id = svc
            .create_batch(rid.clone(), 1, String::new(), Some("op"))
            .unwrap();
        svc.finalize_batch(rid.clone(), batch_id, Some("op"))
            .unwrap();
        let expected_root = svc.get_rollup(rid.clone()).unwrap().state_root;

        let snap = svc.snapshot();
        assert_eq!(snap["v"], 1);
        assert_eq!(snap["deposits"][&rid]["alice"], "400");
        assert_eq!(snap["l2_states"][&rid]["balances"]["alice"], "395");
        assert_eq!(snap["l2_states"][&rid]["balances"]["bob"], "5");

        // Restore into a service with unrelated state: fully replaced.
        let other_state = Arc::new(WorldState::new_in_memory());
        let restored = RollupService::new(other_state.clone());
        let other_rid = restored
            .deploy_rollup(
                "other".to_string(),
                RollupType::Optimistic,
                "op".to_string(),
            )
            .unwrap();
        restored.restore(snap).unwrap();
        assert_eq!(other_rid, rid);
        let restored_rollup = restored.get_rollup(rid.clone()).unwrap();
        assert_eq!(restored_rollup.name, "r1");
        assert_eq!(restored_rollup.transactions.len(), 1);
        assert_eq!(restored_rollup.state_root, expected_root);
        assert_eq!(restored.get_l2_balance(&rid, "alice"), 395);
        assert_eq!(restored.get_l2_balance(&rid, "bob"), 5);
        assert_eq!(restored.get_stats()["total_deposits"], 400);

        // Deposit bookkeeping & L2 balances survived: fund the escrow in the new
        // WorldState (as persistence of balances would) and withdraw Alice's L2 balance.
        other_state.set_balance(&rollup_escrow(&rid), 400).await;
        restored
            .bridge_withdraw(rid.clone(), "alice".to_string(), 395)
            .await
            .unwrap();
        assert_eq!(other_state.get_balance("alice").await, Some(395));
        assert_eq!(restored.get_l2_balance(&rid, "alice"), 0);

        // Bad version rejected, state untouched.
        assert!(restored.restore(serde_json::json!({"v": 99})).is_err());
        assert_eq!(restored.get_stats()["total_rollups"], 1);
    }

    #[tokio::test]
    async fn l1_l2_wasm_execution_batch_and_withdraw_flow() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 2_000).await;
        let svc = RollupService::with_vm(state.clone(), Arc::new(NusaVM::new()));

        let rid = svc
            .deploy_rollup(
                "l2-wasm".to_string(),
                RollupType::Sovereign,
                "operator1".to_string(),
            )
            .unwrap();

        svc.bridge_deposit(rid.clone(), "alice".to_string(), 1_000)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(1_000));
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 1_000);

        let tx_hash = svc
            .submit_transaction(
                rid.clone(),
                "alice".to_string(),
                "bob".to_string(),
                250,
                WASM_RETURN_42.to_vec(),
            )
            .unwrap();

        // Withdraw blocked while L2 transaction is unbatched.
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".to_string(), 100)
            .await
            .is_err());

        let batch_id = svc
            .create_batch(rid.clone(), 1, String::new(), Some("operator1"))
            .unwrap();
        assert_eq!(batch_id, 1);

        let rollup = svc.get_rollup(rid.clone()).unwrap();
        assert_ne!(rollup.state_root, "genesis_root");
        assert_eq!(rollup.transactions[0].batch_id, batch_id);
        assert_eq!(
            rollup.transactions[0].execution_output.as_deref(),
            Some("ok:42")
        );
        assert!(rollup.transactions[0].fuel_consumed > 0);

        let l2_state = svc.get_l2_state(&rid).unwrap();
        assert_eq!(l2_state.balances.get("alice").copied(), Some(750));
        assert_eq!(l2_state.balances.get("bob").copied(), Some(250));
        assert_eq!(
            l2_state
                .storage
                .get(&format!("tx:{}:output", tx_hash))
                .map(String::as_str),
            Some("ok:42")
        );

        let expected_root = nusa_vm::compute_state_root(
            "genesis_root",
            &l2_state,
            &[(tx_hash.clone(), "ok:42".to_string())],
        );
        assert_eq!(rollup.state_root, expected_root);

        // Withdraw blocked until batch is finalized.
        assert!(svc
            .bridge_withdraw(rid.clone(), "bob".to_string(), 250)
            .await
            .is_err());

        svc.finalize_batch(rid.clone(), batch_id, Some("operator1"))
            .unwrap();

        svc.bridge_withdraw(rid.clone(), "alice".to_string(), 750)
            .await
            .unwrap();
        svc.bridge_withdraw(rid.clone(), "bob".to_string(), 250)
            .await
            .unwrap();

        assert_eq!(state.get_balance("alice").await, Some(1_750));
        assert_eq!(state.get_balance("bob").await, Some(250));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(0));
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        assert_eq!(svc.get_stats()["total_deposits"], 0);
    }

    #[tokio::test]
    async fn optimistic_fraud_proof_reexecutes_wasm_and_reverts_state() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone());

        let rid = svc
            .deploy_rollup(
                "opt-l2".to_string(),
                RollupType::Optimistic,
                "seq".to_string(),
            )
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".to_string(), 500)
            .await
            .unwrap();
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            200,
            WASM_RETURN_42.to_vec(),
        )
        .unwrap();

        // Operator submits a fraudulent state root.
        let bad_batch = svc
            .create_batch(
                rid.clone(),
                1,
                "fake_fraudulent_root".to_string(),
                Some("seq"),
            )
            .unwrap();
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 200);

        let res = svc
            .submit_fraud_proof(rid.clone(), bad_batch, b"fraud-challenge".to_vec())
            .unwrap();
        assert_eq!(res, "Fraud proven, batch reverted");

        let rollup = svc.get_rollup(rid.clone()).unwrap();
        assert_eq!(rollup.state_root, "genesis_root");
        assert!(rollup.batches[0].reverted);
        assert!(!rollup.batches[0].finalized);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 500);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        assert!(svc.get_l2_state(&rid).unwrap().storage.is_empty());

        // Honest batch cannot be reverted by a fraud proof.
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            100,
            WASM_RETURN_42.to_vec(),
        )
        .unwrap();
        let good_batch = svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert!(svc
            .submit_fraud_proof(rid.clone(), good_batch, b"false-challenge".to_vec())
            .is_err());
    }

    #[tokio::test]
    async fn zk_rollup_verifies_real_stark_validity_proof() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone()).with_experimental_zk(true);

        let rid = svc
            .deploy_rollup(
                "zk-l2".to_string(),
                RollupType::ZkRollup,
                "prover".to_string(),
            )
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".to_string(), 600)
            .await
            .unwrap();
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            150,
            WASM_RETURN_42.to_vec(),
        )
        .unwrap();
        // The experimental proof does not prove transaction execution.
        // The actual node must re-execute the input batch and reject a
        // mismatched claimed root before the proof/finality stage.
        let before_bad_root = svc.snapshot();
        let err = svc
            .create_batch(rid.clone(), 1, "0".repeat(64), Some("prover"))
            .unwrap_err();
        assert!(err.contains("State root mismatch"));
        assert_eq!(svc.snapshot(), before_bad_root);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 600);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        let batch_id = svc
            .create_batch(rid.clone(), 1, String::new(), Some("prover"))
            .unwrap();

        // Placeholder/fake proof must be rejected by real STARK verifier.
        assert!(svc
            .submit_validity_proof(rid.clone(), batch_id, vec![1, 2, 3])
            .is_err());
        assert!(!svc.get_batch(rid.clone(), batch_id).unwrap().finalized);

        // Generate genuine Winterfell STARK proof for the batch transition.
        let real_proof = svc.generate_batch_validity_proof(&rid, batch_id).unwrap();
        let before_bad_proof = svc.snapshot();
        let mut tampered = real_proof.clone();
        let byte_index = tampered.len() / 2;
        tampered[byte_index] ^= 1;
        assert!(svc
            .submit_validity_proof(rid.clone(), batch_id, tampered)
            .is_err());
        assert_eq!(svc.snapshot(), before_bad_proof);
        let msg = svc
            .submit_validity_proof(rid.clone(), batch_id, real_proof.clone())
            .unwrap();
        assert_eq!(msg, "Batch finalized instantly");
        assert!(svc.get_batch(rid.clone(), batch_id).unwrap().finalized);

        // With batch finalized, Bob can withdraw his L2 balance to L1.
        svc.bridge_withdraw(rid.clone(), "bob".to_string(), 150)
            .await
            .unwrap();
        assert_eq!(state.get_balance("bob").await, Some(150));
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);

        // A proof tied to the preceding batch's public arithmetic
        // statement is not valid for a new batch.
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 25, vec![])
            .unwrap();
        let next_id = svc
            .create_batch(rid.clone(), 1, String::new(), Some("prover"))
            .unwrap();
        let before_replay = svc.snapshot();
        assert!(svc
            .submit_validity_proof(rid.clone(), next_id, real_proof)
            .is_err());
        assert_eq!(svc.snapshot(), before_replay);
        assert!(!svc.get_batch(rid.clone(), next_id).unwrap().finalized);
        assert!(svc
            .bridge_withdraw(rid.clone(), "bob".into(), 25)
            .await
            .is_err());
        let next_proof = svc.generate_batch_validity_proof(&rid, next_id).unwrap();
        svc.submit_validity_proof(rid.clone(), next_id, next_proof)
            .unwrap();
        svc.bridge_withdraw(rid.clone(), "bob".into(), 25)
            .await
            .unwrap();
        assert_eq!(state.get_balance("bob").await, Some(175));
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
    }

    #[tokio::test]
    async fn c3_15_16_17_operator_auth_cascade_revert_deposit_replay_and_zk_gate() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 2_000).await;
        state.set_balance("carol", 2_000).await;

        // C3-17: ZkRollup is disabled by default unless NUSA_ENABLE_EXPERIMENTAL_ZK is set.
        let gated_svc = RollupService {
            experimental_zk: false,
            ..RollupService::new(state.clone())
        };
        let zk_err = gated_svc
            .deploy_rollup("zk".into(), RollupType::ZkRollup, "op".into())
            .unwrap_err();
        assert!(zk_err.contains("disabled"), "unexpected: {}", zk_err);

        // Deploy optimistic rollup with operator "seq".
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("opt".into(), RollupType::Optimistic, "seq".into())
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".into(), 500)
            .await
            .unwrap();
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();

        // C3-16: non-operator cannot create batches.
        assert!(svc
            .create_batch(rid.clone(), 1, "bad_root".into(), Some("attacker"))
            .is_err());

        // Batch 1 created with fraudulent root.
        let b1 = svc
            .create_batch(rid.clone(), 1, "fraud_root_1".into(), Some("seq"))
            .unwrap();

        // Carol deposits L1 -> L2 AFTER batch 1; Bob also transacts in Batch 2.
        svc.bridge_deposit(rid.clone(), "carol".into(), 300)
            .await
            .unwrap();
        svc.submit_transaction(rid.clone(), "bob".into(), "dave".into(), 50, vec![])
            .unwrap();
        let b2 = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();

        // C3-16: non-operator cannot finalize; sequential finalization forbids finalizing b2 while b1 is pending;
        // withdraw blocked while unfinalized non-reverted batches exist.
        assert!(svc.finalize_batch(rid.clone(), b2, Some("seq")).is_err());
        assert!(svc
            .finalize_batch(rid.clone(), b1, Some("attacker"))
            .is_err());
        assert!(svc
            .bridge_withdraw(rid.clone(), "carol".into(), 300)
            .await
            .is_err());

        // Fraud proof against b1 cascade-reverts BOTH b1 AND b2, clears Bob's fraudulent L2 balance,
        // AND replays Carol's post-batch L1 deposit so Carol keeps her 300 L2 balance!
        svc.submit_fraud_proof(rid.clone(), b1, b"proof".to_vec())
            .unwrap();
        let r = svc.get_rollup(rid.clone()).unwrap();
        assert!(r.batches[0].reverted);
        assert!(r.batches[1].reverted);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 500);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "dave"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "carol"), 300);
        // After cascade revert (no unfinalized non-reverted batches), Carol can safely exit L1.
        svc.bridge_withdraw(rid.clone(), "carol".into(), 300)
            .await
            .unwrap();
        assert_eq!(state.get_balance("carol").await, Some(2_000));
    }

    // ---- Gate 3: adversarial fraud-proof tests ----
    // The proof payload is untrusted and never parsed; the verdict is
    // re-execution over node-stored batch data. These tests attack that
    // boundary: forged/mutated/replayed payloads, wrong ids, colluding
    // sequencer+challenger, boundary batch sizes, and exit safety.

    async fn gate3_setup() -> (Arc<WorldState>, RollupService, String) {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 100_000).await;
        state.set_balance("bob", 100_000).await;
        state.set_balance("carol", 100_000).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("gate3".into(), RollupType::Optimistic, "seq".into())
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".into(), 1_000)
            .await
            .unwrap();
        (state, svc, rid)
    }

    #[tokio::test]
    async fn service_wide_gate_blocks_all_sync_mutations_and_queues_bridge() {
        let (state, svc, rid) = gate3_setup().await;
        let before = svc.snapshot();
        let escrow = rollup_escrow(&rid);
        let escrow_before = state.get_balance(&escrow).await;
        // The same gate is held across every bridge transfer await. Verify
        // cloned handles cannot mutate or restore even on independent tasks.
        let gate = svc.mutation_lock.lock().await;
        let other = svc.clone();
        let busy = [
            other
                .deploy_rollup("new".into(), RollupType::Sovereign, "seq".into())
                .unwrap_err(),
            other
                .submit_transaction(rid.clone(), "alice".into(), "bob".into(), 1, vec![])
                .unwrap_err(),
            other
                .create_batch(rid.clone(), 1, String::new(), Some("seq"))
                .unwrap_err(),
            other
                .submit_fraud_proof(rid.clone(), 1, b"proof".to_vec())
                .unwrap_err(),
            other
                .submit_validity_proof(rid.clone(), 1, b"proof".to_vec())
                .unwrap_err(),
            other
                .finalize_batch(rid.clone(), 1, Some("seq"))
                .unwrap_err(),
            other.restore(before.clone()).unwrap_err(),
        ];
        assert!(busy.iter().all(|err| err.contains("Rollup mutation busy")));
        let queued = svc.clone();
        let queued_rid = rid.clone();
        let withdrawal = tokio::spawn(async move {
            queued
                .bridge_withdraw(queued_rid, "alice".into(), 100)
                .await
        });
        tokio::task::yield_now().await;
        assert!(!withdrawal.is_finished());
        assert_eq!(svc.snapshot(), before);
        assert_eq!(state.get_balance(&escrow).await, escrow_before);
        drop(gate);
        assert!(withdrawal.await.unwrap().is_ok());
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 900);
        assert_eq!(state.get_balance(&escrow).await, Some(900));
        assert_eq!(svc.get_stats()["total_deposits"], 900);
        assert!(svc
            .submit_transaction(rid, "alice".into(), "bob".into(), 1, vec![])
            .is_ok());
    }

    #[tokio::test]
    async fn staged_withdrawal_preserves_recipient_first_sorted_escrow_accounting() {
        let state = Arc::new(WorldState::new_in_memory());
        for address in ["alice", "bob", "carol"] {
            state.set_balance(address, 1_000).await;
        }
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("test".into(), RollupType::Sovereign, "seq".into())
            .unwrap();
        // Intentionally deposit out of lexical order. Withdrawal still
        // debits own deposit first, then remaining depositors in map order.
        for address in ["carol", "bob", "alice"] {
            svc.bridge_deposit(rid.clone(), address.into(), 100)
                .await
                .unwrap();
        }
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        svc.submit_transaction(rid.clone(), "carol".into(), "bob".into(), 50, vec![])
            .unwrap();
        assert!(svc
            .bridge_withdraw(rid.clone(), "bob".into(), 180)
            .await
            .is_err());
        let batch = svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert!(svc
            .bridge_withdraw(rid.clone(), "bob".into(), 180)
            .await
            .is_err());
        svc.finalize_batch(rid.clone(), batch, Some("seq")).unwrap();
        assert_eq!(
            svc.bridge_withdraw(rid.clone(), "bob".into(), 180)
                .await
                .unwrap(),
            "withdraw_5"
        );
        let snap = svc.snapshot();
        assert_eq!(
            snap["deposits"][&rid],
            serde_json::json!({"alice":"20","carol":"100"})
        );
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 70);
        assert_eq!(svc.get_l2_balance(&rid, "carol"), 50);
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(120));
        assert_eq!(state.get_balance("bob").await, Some(1_080));
        assert_eq!(svc.get_stats()["total_deposits"], 120);
        // Production-style checked restoration preserves the staged ledger.
        let restored = RollupService::new(state.clone());
        restored.restore_checked(snap).await.unwrap();
        assert_eq!(restored.get_l2_balance(&rid, "bob"), 70);
    }

    #[tokio::test]
    async fn failed_bridge_plans_and_native_transfer_leave_every_rollup_value_unchanged() {
        let (state, svc, rid) = gate3_setup().await;
        let good = svc.snapshot();
        let escrow = rollup_escrow(&rid);
        // All accounting is valid, so the unfunded source reaches the
        // actual native transfer; a failure leaves the staged plan unapplied.
        assert!(svc
            .bridge_deposit(rid.clone(), "unfunded".into(), 1)
            .await
            .unwrap_err()
            .contains("Insufficient balance"));
        assert_eq!(svc.snapshot(), good);
        assert_eq!(state.get_balance(&escrow).await, Some(1_000));
        assert_eq!(state.get_balance("unfunded").await, None);

        // A corrupted native escrow may not be made worse by paying an
        // arbitrary holder or quietly covered by a newly arriving deposit.
        state.set_balance(&escrow, 999).await;
        let bob_before = state.get_balance("bob").await;
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".into(), 1)
            .await
            .unwrap_err()
            .contains("does not cover"));
        assert!(svc
            .bridge_deposit(rid.clone(), "bob".into(), 1)
            .await
            .unwrap_err()
            .contains("does not cover"));
        assert_eq!(svc.snapshot(), good);
        assert_eq!(state.get_balance(&escrow).await, Some(999));
        assert_eq!(state.get_balance("bob").await, bob_before);
        state.set_balance(&escrow, 1_000).await;

        // Destination overflow and counter exhaustion are checked BEFORE
        // moving native value, preventing a later saturating/partial debit.
        let alice_before = state.get_balance("alice").await.unwrap();
        state.set_balance("alice", u128::MAX).await;
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".into(), 1)
            .await
            .unwrap_err()
            .contains("destination overflow"));
        assert_eq!(svc.snapshot(), good);
        assert_eq!(state.get_balance("alice").await, Some(u128::MAX));
        assert_eq!(state.get_balance(&escrow).await, Some(1_000));
        state.set_balance("alice", alice_before).await;

        let mut exhausted = good.clone();
        exhausted["total_transactions"] = serde_json::json!(u128::MAX.to_string());
        svc.restore(exhausted).unwrap();
        let before = svc.snapshot();
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".into(), 1)
            .await
            .unwrap_err()
            .contains("transaction id exhausted"));
        assert!(svc
            .bridge_deposit(rid.clone(), "bob".into(), 1)
            .await
            .unwrap_err()
            .contains("transaction id exhausted"));
        assert_eq!(svc.snapshot(), before);
        assert_eq!(state.get_balance("alice").await, Some(alice_before));
        assert_eq!(state.get_balance("bob").await, bob_before);
        assert_eq!(state.get_balance(&escrow).await, Some(1_000));

        svc.restore(good).unwrap();
        svc.bridge_withdraw(rid.clone(), "alice".into(), 100)
            .await
            .unwrap();
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 900);
        assert_eq!(state.get_balance(&escrow).await, Some(900));
        assert_eq!(state.get_balance("alice").await, Some(alice_before + 100));
    }

    #[tokio::test]
    async fn borrowed_batch_keeps_order_roots_payload_and_fuel() {
        let (_state, svc, rid) = gate3_setup().await;
        let original = svc.get_l2_state(&rid).unwrap();
        let large_payload = vec![0xab; MAX_TX_DATA_BYTES];
        let tx1 = svc
            .submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let tx2 = svc
            .submit_transaction(
                rid.clone(),
                "alice".into(),
                "carol".into(),
                25,
                large_payload.clone(),
            )
            .unwrap();
        let tx3 = svc
            .submit_transaction(
                rid.clone(),
                "alice".into(),
                "bob".into(),
                50,
                WASM_RETURN_42.to_vec(),
            )
            .unwrap();
        // A fourth transaction must remain pending; the staged execution
        // cannot mutate a transaction beyond the requested prefix.
        let tx4 = svc
            .submit_transaction(rid.clone(), "alice".into(), "carol".into(), 10, vec![])
            .unwrap();
        let baseline_fuel = svc.get_rollup(rid.clone()).unwrap().transactions[2].fuel_consumed;
        let batch_id = svc
            .create_batch(rid.clone(), 3, String::new(), Some("seq"))
            .unwrap();
        let rollup = svc.get_rollup(rid.clone()).unwrap();
        let mut expected = original.clone();
        expected.balances.insert("alice".into(), 825);
        expected.balances.insert("bob".into(), 150);
        expected.balances.insert("carol".into(), 25);
        let digest = blake3::hash(&large_payload).to_hex().to_string();
        expected
            .storage
            .insert(format!("tx:{}:data", tx2), digest.clone());
        expected
            .storage
            .insert(format!("tx:{}:output", tx3), "ok:42".into());
        let outputs = vec![
            (tx1.clone(), "transfer:100".into()),
            (tx2.clone(), format!("data:{}", digest)),
            (tx3.clone(), "ok:42".into()),
        ];
        assert_eq!(
            rollup.state_root,
            nusa_vm::compute_state_root("genesis_root", &expected, &outputs)
        );
        assert_eq!(svc.get_l2_state(&rid).unwrap(), expected);
        assert_eq!(
            rollup.batches[0].pre_batch_state,
            Some(original.to_snapshot())
        );
        for (tx, (hash, output)) in rollup.transactions.iter().zip(&outputs) {
            assert_eq!(&tx.tx_hash, hash);
            assert_eq!(tx.execution_output.as_ref(), Some(output));
            assert_eq!(tx.batch_id, batch_id);
        }
        assert_eq!(rollup.transactions[1].data, large_payload);
        assert_eq!(rollup.transactions[2].data, WASM_RETURN_42);
        assert_eq!(rollup.transactions[0].fuel_consumed, 0);
        assert_eq!(rollup.transactions[1].fuel_consumed, 0);
        assert_eq!(rollup.transactions[2].fuel_consumed, baseline_fuel);
        assert!(baseline_fuel > 0);
        assert_eq!(rollup.transactions[3].tx_hash, tx4);
        assert_eq!(rollup.transactions[3].batch_id, 0);
        assert!(rollup.transactions[3].execution_output.is_none());
        assert!(svc
            .submit_fraud_proof(rid.clone(), batch_id, b"challenge".to_vec())
            .is_err());
        assert_eq!(svc.get_l2_state(&rid).unwrap(), expected);
    }

    #[tokio::test]
    async fn fraud_replay_missing_inputs_never_reverts_or_changes_balances() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let batch = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let good = svc.snapshot();
        let mut cases = Vec::new();
        let mut missing_predecessor = good.clone();
        missing_predecessor["rollups"][&rid]["batches"][0]["pre_batch_state"] =
            serde_json::Value::Null;
        cases.push((missing_predecessor, "missing pre-batch state"));
        let mut missing_tx = good.clone();
        missing_tx["rollups"][&rid]["transactions"]
            .as_array_mut()
            .unwrap()
            .clear();
        cases.push((missing_tx, "incomplete or inconsistent"));
        let mut extra_tx = good.clone();
        let extra = extra_tx["rollups"][&rid]["transactions"][0].clone();
        extra_tx["rollups"][&rid]["transactions"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        cases.push((extra_tx, "incomplete or inconsistent"));
        let mut excessive_count = good.clone();
        excessive_count["rollups"][&rid]["batches"][0]["tx_count"] =
            serde_json::json!(MAX_BATCH_TXS + 1);
        cases.push((excessive_count, "invalid batch transaction count"));
        for (snapshot, expected_error) in cases {
            // Legacy incomplete history is readable, but cannot authorize a
            // destructive revert. Restore remains atomic and format-compatible.
            svc.restore(snapshot).unwrap();
            let before = svc.snapshot();
            let err = svc
                .submit_fraud_proof(rid.clone(), batch, b"proof".to_vec())
                .unwrap_err();
            assert!(err.contains(expected_error), "{err}");
            assert_eq!(svc.snapshot(), before);
            assert_eq!(svc.get_l2_balance(&rid, "alice"), 900);
            assert_eq!(svc.get_l2_balance(&rid, "bob"), 100);
        }
        svc.restore(good).unwrap();
        assert!(svc
            .submit_fraud_proof(rid, batch, b"honest".to_vec())
            .unwrap_err()
            .contains("matches claimed state_root"));
    }

    #[tokio::test]
    async fn rollup_snapshot_arithmetic_overflow_fails_closed() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 5, vec![])
            .unwrap();
        let good = svc.snapshot();
        let mut bad_total = good.clone();
        bad_total["deposits"][&rid] = serde_json::json!({"alice": u128::MAX.to_string()});
        bad_total["l2_states"][&rid]["balances"] =
            serde_json::json!({"alice": u128::MAX.to_string(), "bob": "1"});
        assert!(svc
            .restore(bad_total)
            .unwrap_err()
            .contains("L2 balance total overflow"));
        assert_eq!(svc.snapshot(), good);
        let mut exhausted = good;
        exhausted["rollups"][&rid]["next_batch_id"] = serde_json::json!(u128::MAX.to_string());
        svc.restore(exhausted).unwrap();
        let before = svc.snapshot();
        assert!(svc
            .create_batch(rid, 0, String::new(), Some("seq"))
            .unwrap_err()
            .contains("batch id exhausted"));
        assert_eq!(svc.snapshot(), before);
    }

    #[tokio::test]
    async fn gate3_forged_bitflipped_proofs_cannot_revert_valid_batch() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let batch = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let honest_root = svc.get_rollup(rid.clone()).unwrap().state_root;

        // Every single-byte mutation of a plausible proof, plus payloads
        // encoding a wrong pre-state root / wrong tx / wrong batch: all
        // must fail because the payload is never trusted.
        let base = b"fraud-proof-v1:batch=1:pre=genesis_root:tx=alice->bob:100".to_vec();
        let mut variants: Vec<Vec<u8>> = (0..base.len())
            .map(|i| {
                let mut v = base.clone();
                v[i] ^= 0xFF;
                v
            })
            .collect();
        variants.push(base[..base.len() / 2].to_vec()); // truncated
        variants.push([base.clone(), vec![0u8; 32]].concat()); // extended
        variants.push(vec![0u8; 64]);
        variants.push(b"{\"pre_state_root\":\"attacker_root\",\"batch_id\":1}".to_vec());
        variants.push(b"{\"tx\":{\"from\":\"alice\",\"to\":\"mallory\",\"value\":1000}}".to_vec());
        variants.push(honest_root.as_bytes().to_vec());
        for proof in variants {
            assert!(
                svc.submit_fraud_proof(rid.clone(), batch, proof).is_err(),
                "forged proof reverted a valid batch"
            );
        }
        let rollup = svc.get_rollup(rid.clone()).unwrap();
        assert_eq!(rollup.state_root, honest_root);
        assert!(!rollup.batches[0].reverted);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 900);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 100);

        // Conversely, when a batch is genuinely fraudulent, any non-empty
        // payload triggers the (correct) revert: security comes from
        // re-execution, not from payload authenticity.
        for proof in [b"x".to_vec(), vec![0xFF; 128], base.clone()] {
            let (_s, svc2, rid2) = gate3_setup().await;
            svc2.submit_transaction(rid2.clone(), "alice".into(), "bob".into(), 100, vec![])
                .unwrap();
            let bad = svc2
                .create_batch(rid2.clone(), 1, "fake_root".into(), Some("seq"))
                .unwrap();
            assert!(svc2.submit_fraud_proof(rid2.clone(), bad, proof).is_ok());
            assert_eq!(svc2.get_l2_balance(&rid2, "bob"), 0);
        }
    }

    #[tokio::test]
    async fn gate3_wrong_batch_rollup_type_and_oversized_proof_rejected() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let batch = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();

        for wrong_id in [0u128, 999, u128::MAX] {
            assert!(svc
                .submit_fraud_proof(rid.clone(), wrong_id, b"proof".to_vec())
                .is_err());
        }
        assert!(svc
            .submit_fraud_proof("rollup_999".into(), batch, b"proof".to_vec())
            .is_err());
        assert!(svc.submit_fraud_proof(rid.clone(), batch, vec![]).is_err());
        // Oversized payload: rejected and the fraud batch is NOT reverted.
        assert!(svc
            .submit_fraud_proof(rid.clone(), batch, vec![1u8; MAX_FRAUD_PROOF_BYTES + 1])
            .is_err());
        assert!(!svc.get_batch(rid.clone(), batch).unwrap().reverted);
        // A normal-sized proof then still catches the fraud.
        assert!(svc
            .submit_fraud_proof(rid.clone(), batch, vec![1u8; MAX_FRAUD_PROOF_BYTES])
            .is_ok());

        // Non-optimistic rollups reject fraud proofs outright.
        let sov = svc
            .deploy_rollup("sov".into(), RollupType::Sovereign, "seq".into())
            .unwrap();
        svc.submit_transaction(sov.clone(), "alice".into(), "bob".into(), 0, vec![])
            .unwrap();
        let sov_batch = svc
            .create_batch(sov.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        let err = svc
            .submit_fraud_proof(sov, sov_batch, b"proof".to_vec())
            .unwrap_err();
        assert!(err.contains("Not an optimistic"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn gate3_replayed_proof_and_cross_batch_replay() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let bad = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        let proof = b"the-one-true-proof".to_vec();
        assert!(svc
            .submit_fraud_proof(rid.clone(), bad, proof.clone())
            .is_ok());
        // Exact replay against the same batch: already reverted.
        let err = svc
            .submit_fraud_proof(rid.clone(), bad, proof.clone())
            .unwrap_err();
        assert!(err.contains("already reverted"), "unexpected: {err}");

        // Replay the same bytes against an honest batch in another rollup:
        // fails, because the target batch re-executes cleanly.
        let rid2 = svc
            .deploy_rollup("other".into(), RollupType::Optimistic, "seq".into())
            .unwrap();
        svc.bridge_deposit(rid2.clone(), "alice".into(), 500)
            .await
            .unwrap();
        svc.submit_transaction(rid2.clone(), "alice".into(), "bob".into(), 50, vec![])
            .unwrap();
        let honest = svc
            .create_batch(rid2.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        assert!(svc
            .submit_fraud_proof(rid2.clone(), honest, proof.clone())
            .is_err());
        assert_eq!(svc.get_l2_balance(&rid2, "bob"), 50);

        // Concurrent duplicate challenges on one fraud batch: exactly one wins.
        let svc = Arc::new(svc);
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 10, vec![])
            .unwrap();
        let bad2 = svc
            .create_batch(rid.clone(), 0, "fake_root_2".into(), Some("seq"))
            .unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = svc.clone();
            let r = rid.clone();
            handles.push(tokio::spawn(async move {
                s.submit_fraud_proof(r, bad2, b"race".to_vec())
            }));
        }
        let mut wins = 0;
        for h in handles {
            if h.await.unwrap().is_ok() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1);
    }

    #[tokio::test]
    async fn gate3_colluding_sequencer_challenger_cannot_destroy_valid_tx() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 200, vec![])
            .unwrap();

        // Collusion: the sequencer batches the valid tx under a fake root
        // and the (same-party) challenger immediately "proves fraud",
        // three rounds in a row. The batch reverts each time — it IS
        // invalid as claimed — but the valid tx must survive every round.
        for _ in 0..3 {
            let bad = svc
                .create_batch(rid.clone(), 0, "collusion_fake_root".into(), Some("seq"))
                .unwrap();
            assert!(svc
                .submit_fraud_proof(rid.clone(), bad, b"self-challenge".to_vec())
                .is_ok());
            let rollup = svc.get_rollup(rid.clone()).unwrap();
            assert_eq!(rollup.transactions[0].batch_id, 0, "valid tx was destroyed");
            assert!(rollup.transactions[0].reverted_pending);
            assert_eq!(svc.get_l2_balance(&rid, "alice"), 1_000);
            assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        }

        // Re-batched under an honest root, no challenger can revert it.
        let good = svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert!(svc
            .submit_fraud_proof(rid.clone(), good, b"self-challenge".to_vec())
            .is_err());
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 800);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 200);
    }

    #[tokio::test]
    async fn gate3_boundary_batch_sizes_zero_one_and_max() {
        let (_state, svc, rid) = gate3_setup().await;

        // Batch 52: empty batches are rejected outright (honest or
        // fake root alike); they only grief exits and bloat state.
        let root_before = svc.get_rollup(rid.clone()).unwrap().state_root;
        assert!(svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap_err()
            .contains("empty batch"));
        assert!(svc
            .create_batch(rid.clone(), 0, "fake_empty_root".into(), Some("seq"))
            .is_err());
        assert_eq!(svc.get_rollup(rid.clone()).unwrap().state_root, root_before);
        assert!(svc.get_rollup(rid.clone()).unwrap().batches.is_empty());

        // 1-tx honest batch stands; 1-tx fake batch is caught.
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 1, vec![])
            .unwrap();
        let one = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        assert!(svc
            .submit_fraud_proof(rid.clone(), one, b"proof".to_vec())
            .is_err());

        // MAX boundary: tx_count=0 ("all") is capped, remainder stays pending.
        for _ in 0..(MAX_BATCH_TXS + 5) {
            svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 0, vec![])
                .unwrap();
        }
        let max_batch = svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert_eq!(
            svc.get_batch(rid.clone(), max_batch).unwrap().tx_count,
            MAX_BATCH_TXS
        );
        let pending = svc
            .get_rollup(rid.clone())
            .unwrap()
            .transactions
            .iter()
            .filter(|tx| tx.batch_id == 0)
            .count();
        assert_eq!(pending, 5);
        // Honest max-size batch cannot be reverted.
        assert!(svc
            .submit_fraud_proof(rid.clone(), max_batch, b"proof".to_vec())
            .is_err());

        // Fake-root max-size batch is caught and every tx returns to pending.
        let (_s2, svc2, rid2) = gate3_setup().await;
        for _ in 0..MAX_BATCH_TXS {
            svc2.submit_transaction(rid2.clone(), "alice".into(), "bob".into(), 0, vec![])
                .unwrap();
        }
        let fake_max = svc2
            .create_batch(rid2.clone(), 0, "fake_max_root".into(), Some("seq"))
            .unwrap();
        assert!(svc2
            .submit_fraud_proof(rid2.clone(), fake_max, b"proof".to_vec())
            .is_ok());
        let repended = svc2
            .get_rollup(rid2.clone())
            .unwrap()
            .transactions
            .iter()
            .filter(|tx| tx.batch_id == 0 && tx.reverted_pending)
            .count();
        assert_eq!(repended, MAX_BATCH_TXS);
    }

    #[tokio::test]
    async fn fraud_rollback_rejects_bad_bridge_replay_without_mutation() {
        let (state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let bad = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        svc.bridge_deposit(rid.clone(), "carol".into(), 10)
            .await
            .unwrap();
        let valid = svc.snapshot();
        let escrow = rollup_escrow(&rid);
        let native_before = state.get_balance(&escrow).await;
        let alice_native = state.get_balance("alice").await;
        let carol_native = state.get_balance("carol").await;

        // Each snapshot still passes live escrow and balance totals;
        // historical inputs/logs alone are corrupted. A failed challenge
        // must preserve the entire snapshot, including flags/proof/tx ids,
        // pending reservations, state root, logs and L2 balances.
        let mut overflow = valid.clone();
        overflow["rollups"][&rid]["batches"][0]["pre_batch_state"]["balances"]["carol"] =
            serde_json::json!(u128::MAX.to_string());
        let mut underflow = valid.clone();
        underflow["rollups"][&rid]["withdraw_log"] = serde_json::json!([{
            "address": "bob", "amount": 1, "after_batch_id": bad
        }]);
        let mut missing_deposit = valid.clone();
        missing_deposit["rollups"][&rid]["deposit_log"] = serde_json::json!([]);
        let mut future = valid.clone();
        future["rollups"][&rid]["deposit_log"][0]["after_batch_id"] = serde_json::json!(bad + 1);
        let mut unordered = valid.clone();
        unordered["rollups"][&rid]["deposit_log"] = serde_json::json!([
            {"address":"carol", "amount":10, "after_batch_id":bad},
            {"address":"alice", "amount":1, "after_batch_id":0}
        ]);
        let mut system_address = valid.clone();
        system_address["rollups"][&rid]["deposit_log"][0]["address"] =
            serde_json::json!("system:rollup:fake");
        let mut zero_amount = valid.clone();
        zero_amount["rollups"][&rid]["deposit_log"][0]["amount"] = serde_json::json!(0);

        for (corrupt, expected_error) in [
            (overflow, "deposit replay overflow"),
            (underflow, "withdrawal replay underflow"),
            (missing_deposit, "restored L2 balances do not match"),
            (future, "invalid deposit replay log"),
            (unordered, "invalid deposit replay log"),
            (system_address, "invalid deposit replay log"),
            (zero_amount, "invalid deposit replay log"),
        ] {
            svc.restore_checked(corrupt).await.unwrap();
            let before = svc.snapshot();
            let error = svc
                .submit_fraud_proof(rid.clone(), bad, b"proof".to_vec())
                .unwrap_err();
            assert!(
                error.contains(expected_error),
                "expected {expected_error}, got {error}"
            );
            assert_eq!(svc.snapshot(), before);
            assert_eq!(state.get_balance(&escrow).await, native_before);
            assert_eq!(state.get_balance("alice").await, alice_native);
            assert_eq!(state.get_balance("carol").await, carol_native);
            let batch = svc.get_batch(rid.clone(), bad).unwrap();
            assert!(!batch.reverted);
            assert!(batch.proof.is_none());
        }

        // The exact same challenge on coherent history still works, including
        // the post-batch deposit, re-pending the valid transfer in order.
        svc.restore_checked(valid).await.unwrap();
        assert_eq!(
            svc.submit_fraud_proof(rid.clone(), bad, b"proof".to_vec())
                .unwrap(),
            "Fraud proven, batch reverted"
        );
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 1_000);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "carol"), 10);
        assert_eq!(svc.get_stats()["total_deposits"], 1_010);
        let rollup = svc.get_rollup(rid.clone()).unwrap();
        assert!(rollup.batches[0].reverted);
        assert!(rollup.batches[0].proof.is_some());
        assert_eq!(rollup.transactions[0].batch_id, 0);
        assert!(rollup.transactions[0].reverted_pending);
        assert_eq!(state.get_balance(&escrow).await, native_before);
    }

    #[tokio::test]
    async fn batch52_pending_data_caps_and_withdraw_log_replay() {
        let (state, svc, rid) = gate3_setup().await;

        // Data cap + system-address rejection.
        assert!(svc
            .submit_transaction(
                rid.clone(),
                "alice".into(),
                "bob".into(),
                0,
                vec![0u8; MAX_TX_DATA_BYTES + 1],
            )
            .unwrap_err()
            .contains("data exceeds"));
        assert!(svc
            .submit_transaction(
                rid.clone(),
                "alice".into(),
                "system:rollup:x".into(),
                0,
                vec![],
            )
            .is_err());

        // Pending pool cap: fill with zero-value txs, next is rejected.
        for _ in 0..MAX_PENDING_TXS {
            svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 0, vec![])
                .unwrap();
        }
        assert!(svc
            .submit_transaction(rid.clone(), "alice".into(), "bob".into(), 0, vec![])
            .unwrap_err()
            .contains("Pending transaction pool full"));

        // Withdraw-log replay: fake batch, then a withdrawal recorded
        // after it (injected via snapshot, as a racing/restored
        // withdrawal would appear) must be debited back on revert,
        // not resurrect for a second exit.
        let (s2, svc2, rid2) = gate3_setup().await;
        svc2.submit_transaction(rid2.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let bad = svc2
            .create_batch(rid2.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        let mut snap = svc2.snapshot();
        snap["rollups"][&rid2]["withdraw_log"] = serde_json::json!([{
            "address": "alice", "amount": 200, "after_batch_id": bad
        }]);
        // Model a completed historical withdrawal consistently across
        // the native escrow, recorded deposits and current L2 balances.
        // Normal live withdrawal admission remains blocked by this batch.
        s2.transfer_balance(&rollup_escrow(&rid2), "alice", 200)
            .await
            .unwrap();
        snap["deposits"][&rid2]["alice"] = serde_json::json!("800");
        snap["l2_states"][&rid2]["balances"]["alice"] = serde_json::json!("700");
        svc2.restore_checked(snap).await.unwrap();
        svc2.submit_fraud_proof(rid2.clone(), bad, b"proof".to_vec())
            .unwrap();
        // Alice deposited 1_000, tx re-pended, withdrawal of 200
        // already paid on L1: restored L2 must be 800, not 1_000.
        assert_eq!(svc2.get_l2_balance(&rid2, "alice"), 800);
        assert_eq!(svc2.get_l2_balance(&rid2, "bob"), 0);

        // Real withdrawal records a withdraw_log entry.
        let svc3 = RollupService::new(state.clone());
        let rid3 = svc3
            .deploy_rollup("sov".into(), RollupType::Sovereign, "seq".into())
            .unwrap();
        svc3.bridge_deposit(rid3.clone(), "alice".into(), 300)
            .await
            .unwrap();
        svc3.bridge_withdraw(rid3.clone(), "alice".into(), 120)
            .await
            .unwrap();
        let r3 = svc3.get_rollup(rid3.clone()).unwrap();
        assert_eq!(r3.withdraw_log.len(), 1);
        assert_eq!(r3.withdraw_log[0].amount, 120);
        assert_eq!(svc3.get_l2_balance(&rid3, "alice"), 180);
    }

    #[tokio::test]
    async fn gate3_finalized_batch_cannot_be_reverted_even_if_fraudulent() {
        // Honest limit of optimistic finality: once the challenge period
        // ends and the batch finalizes, a late fraud proof is rejected.
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let bad = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        // Simulate the 7-day challenge period elapsing via snapshot restore.
        let mut snap = svc.snapshot();
        snap["rollups"][&rid]["batches"][0]["challenge_period_end"] = serde_json::json!(0);
        svc.restore(snap).unwrap();
        svc.finalize_batch(rid.clone(), bad, Some("seq")).unwrap();
        let err = svc
            .submit_fraud_proof(rid.clone(), bad, b"too-late".to_vec())
            .unwrap_err();
        assert!(err.contains("finalized"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn gate3_snapshot_integrity_is_node_trust_boundary() {
        // Characterization of an honest limit: snapshot/restore has no
        // MAC, so whoever can write node persistence can rewrite a claimed
        // root and make an honest batch revertable. Even then, the valid
        // tx now survives via re-pending. Snapshot integrity must be
        // protected at the storage layer (or a MAC added) before public
        // testnet; challengers via the API cannot do this.
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let honest = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let mut snap = svc.snapshot();
        snap["rollups"][&rid]["batches"][0]["state_root"] = serde_json::json!("tampered_root");
        svc.restore(snap).unwrap();
        assert!(svc
            .submit_fraud_proof(rid.clone(), honest, b"proof".to_vec())
            .is_ok());
        let rollup = svc.get_rollup(rid.clone()).unwrap();
        assert_eq!(rollup.transactions[0].batch_id, 0);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 1_000);
    }

    #[tokio::test]
    async fn gate3_deposit_racing_fraud_revert_preserves_invariant() {
        // The shared mutation gate serializes the deposit and challenge.
        // A sync challenge encountering a busy native transfer can retry
        // afterwards. Alice is restored; Bob keeps only his own deposit.
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 200, vec![])
            .unwrap();
        let bad = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        let svc = Arc::new(svc);
        let s1 = svc.clone();
        let r1 = rid.clone();
        let deposit = tokio::spawn(async move { s1.bridge_deposit(r1, "bob".into(), 10).await });
        let s2 = svc.clone();
        let r2 = rid.clone();
        let challenge =
            tokio::spawn(async move { s2.submit_fraud_proof(r2, bad, b"proof".to_vec()) });
        deposit.await.unwrap().unwrap();
        if let Err(err) = challenge.await.unwrap() {
            assert!(err.contains("Rollup mutation busy"), "{err}");
            svc.submit_fraud_proof(rid.clone(), bad, b"proof".to_vec())
                .unwrap();
        }
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 1_000);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 10);
        assert_eq!(svc.get_stats()["total_deposits"], 1_010);
    }

    #[tokio::test]
    async fn gate3_reverted_pending_encumbers_sender_not_other_exits() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.bridge_deposit(rid.clone(), "carol".into(), 300)
            .await
            .unwrap();
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 200, vec![])
            .unwrap();
        let bad = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        svc.submit_fraud_proof(rid.clone(), bad, b"proof".to_vec())
            .unwrap();

        // Carol (uninvolved) exits in full despite the re-pended tx.
        svc.bridge_withdraw(rid.clone(), "carol".into(), 300)
            .await
            .unwrap();
        // Alice cannot withdraw the 200 encumbered by her re-pended tx...
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".into(), 801)
            .await
            .is_err());
        // ...but can withdraw the unencumbered remainder.
        svc.bridge_withdraw(rid.clone(), "alice".into(), 800)
            .await
            .unwrap();
        // The re-pended tx still executes on re-batch.
        svc.create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 0);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 200);
    }

    // ---- Batch 63: history retention ----

    #[test]
    fn batch63_retention_resolvers_default_off_clamp_and_fail_closed() {
        // Default OFF: unset/empty/invalid/negative/zero never prune.
        for raw in [
            None,
            Some(""),
            Some("  "),
            Some("abc"),
            Some("-5"),
            Some("0"),
            Some("1.5"),
        ] {
            assert_eq!(resolve_rollup_history_retention_secs(raw), 0, "{raw:?}");
            assert_eq!(
                resolve_rollup_history_max_retained_batches(raw),
                0,
                "{raw:?}"
            );
        }
        // Positive retention clamps UP to the 7-day floor (never
        // into the challenge window) and down to the ceiling.
        assert_eq!(
            resolve_rollup_history_retention_secs(Some("1")),
            MIN_HISTORY_RETENTION_SECS
        );
        assert_eq!(
            resolve_rollup_history_retention_secs(Some("2592000")),
            2_592_000
        );
        assert_eq!(
            resolve_rollup_history_retention_secs(Some("999999999999")),
            MAX_HISTORY_RETENTION_SECS
        );
        assert_eq!(
            resolve_rollup_history_max_retained_batches(Some("1000")),
            1000
        );
        assert_eq!(
            resolve_rollup_history_max_retained_batches(Some("999999999999")),
            MAX_HISTORY_RETAINED_BATCHES
        );
    }

    fn batch63_rollup(batches: Vec<RollupBatch>) -> Rollup {
        let next = batches.last().map(|b| b.batch_id + 1).unwrap_or(1);
        Rollup {
            rollup_id: "rollup_1".into(),
            rollup_type: RollupType::Optimistic,
            name: "r".into(),
            operator: "seq".into(),
            state_root: "root_latest".into(),
            transactions: batches
                .iter()
                .map(|b| RollupTransaction {
                    tx_hash: format!("tx_b{}", b.batch_id),
                    from: "alice".into(),
                    to: "bob".into(),
                    value: 1,
                    data: vec![7u8; 16],
                    batch_id: b.batch_id,
                    execution_output: None,
                    fuel_consumed: 0,
                    reverted_pending: false,
                })
                .collect(),
            batches,
            active: true,
            deposit_log: vec![],
            withdraw_log: vec![],
            next_batch_id: next,
            pruned_through_batch_id: 0,
        }
    }

    fn batch63_batch(
        id: u128,
        finalized: bool,
        reverted: bool,
        challenge_end: u128,
    ) -> RollupBatch {
        RollupBatch {
            batch_id: id,
            tx_count: 1,
            prev_state_root: format!("root{}", id - 1),
            state_root: format!("root{}", id),
            proof: None,
            timestamp: challenge_end.saturating_sub(CHALLENGE_PERIOD_SECS),
            finalized,
            challenge_period_end: challenge_end,
            pre_batch_state: Some(L2State::default().to_snapshot()),
            reverted,
        }
    }

    #[test]
    fn batch63_prune_only_aged_irreversible_prefix_keeps_anchors_and_pending() {
        let now = 10_000_000u128;
        let aged_end = now - MIN_HISTORY_RETENTION_SECS as u128; // exactly at gate
        let cfg = RollupHistoryRetention {
            retention_secs: MIN_HISTORY_RETENTION_SECS,
            max_retained_batches: 0,
        };
        // 1,2 finalized+aged; 3 unfinalized (challengeable) blocks
        // the prefix; 4 finalized+aged behind it must also stay.
        let mut r = batch63_rollup(vec![
            batch63_batch(1, true, false, aged_end),
            batch63_batch(2, true, false, aged_end),
            batch63_batch(3, false, false, aged_end),
            batch63_batch(4, true, false, aged_end),
        ]);
        // Pending + reverted-pending txs are never pruned.
        r.transactions.push(RollupTransaction {
            tx_hash: "tx_pending".into(),
            from: "alice".into(),
            to: "bob".into(),
            value: 5,
            data: vec![],
            batch_id: 0,
            execution_output: None,
            fuel_consumed: 0,
            reverted_pending: true,
        });
        let root_before = r.state_root.clone();
        assert_eq!(RollupService::prune_history(&mut r, cfg, now), 2);
        assert_eq!(r.pruned_through_batch_id, 2);
        assert_eq!(
            r.batches.iter().map(|b| b.batch_id).collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert_eq!(r.state_root, root_before, "prune must not move the root");
        assert!(r.transactions.iter().any(|t| t.tx_hash == "tx_pending"));
        assert!(!r
            .transactions
            .iter()
            .any(|t| t.batch_id == 1 || t.batch_id == 2));
        assert!(r.transactions.iter().any(|t| t.batch_id == 3));

        // Inside challenge window / inside retention age: nothing.
        let mut young = batch63_rollup(vec![
            batch63_batch(1, true, false, now), // challenge just ended
            batch63_batch(2, true, false, now - MIN_HISTORY_RETENTION_SECS as u128 + 1),
            batch63_batch(3, true, false, aged_end),
        ]);
        assert_eq!(RollupService::prune_history(&mut young, cfg, now), 0);
        assert_eq!(young.batches.len(), 3);

        // Anchors: newest + newest-finalized survive even when
        // everything is aged; an aged reverted batch prunes but
        // its re-pended tx (batch_id 0) stays.
        let mut anchored = batch63_rollup(vec![
            batch63_batch(1, true, false, aged_end),
            batch63_batch(2, false, true, aged_end),
            batch63_batch(3, true, false, aged_end),
        ]);
        anchored.transactions[1].batch_id = 0; // re-pended by revert
        anchored.transactions[1].reverted_pending = true;
        assert_eq!(RollupService::prune_history(&mut anchored, cfg, now), 2);
        assert_eq!(
            anchored
                .batches
                .iter()
                .map(|b| b.batch_id)
                .collect::<Vec<_>>(),
            vec![3],
            "newest-finalized anchor retained"
        );
        assert!(anchored
            .transactions
            .iter()
            .any(|t| t.tx_hash == "tx_b2" && t.batch_id == 0));

        // Retention OFF: never prunes, however old.
        let mut off = batch63_rollup(vec![
            batch63_batch(1, true, false, 0),
            batch63_batch(2, true, false, 0),
            batch63_batch(3, true, false, 0),
        ]);
        assert_eq!(
            RollupService::prune_history(
                &mut off,
                RollupHistoryRetention {
                    retention_secs: 0,
                    max_retained_batches: 0
                },
                now
            ),
            0
        );
        assert_eq!(off.batches.len(), 3);
    }

    #[test]
    fn batch63_count_cap_prunes_aged_excess_never_young_or_challengeable() {
        let now = 10_000_000u128;
        let aged_end = now - MIN_HISTORY_RETENTION_SECS as u128;
        let cap = RollupHistoryRetention {
            retention_secs: 0,
            max_retained_batches: 2,
        };
        let mut r = batch63_rollup(vec![
            batch63_batch(1, true, false, aged_end),
            batch63_batch(2, true, false, aged_end),
            batch63_batch(3, true, false, aged_end),
            batch63_batch(4, false, false, now + CHALLENGE_PERIOD_SECS),
        ]);
        // Cap 2: prune 1,2 (aged excess); 3 is newest-finalized
        // anchor, 4 is newest/challengeable.
        assert_eq!(RollupService::prune_history(&mut r, cap, now), 2);
        assert_eq!(r.batches.len(), 2);

        // Cap exceeded by young/challengeable history: tolerated,
        // nothing pruned (and create_batch is never rejected).
        let mut young = batch63_rollup(vec![
            batch63_batch(1, true, false, now),
            batch63_batch(2, false, false, now + CHALLENGE_PERIOD_SECS),
            batch63_batch(3, false, false, now + CHALLENGE_PERIOD_SECS),
        ]);
        assert_eq!(RollupService::prune_history(&mut young, cap, now), 0);
        assert_eq!(young.batches.len(), 3);
    }

    #[tokio::test]
    async fn batch63_prune_then_fraud_revert_withdraw_and_id_continuity() {
        let (state, svc, rid) = gate3_setup().await;
        let svc = svc.with_history_retention(RollupHistoryRetention {
            retention_secs: MIN_HISTORY_RETENTION_SECS,
            max_retained_batches: 0,
        });
        // Batch 1 honest, finalized after challenge, Bob exits.
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 100, vec![])
            .unwrap();
        let b1 = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let mut snap = svc.snapshot();
        snap["rollups"][&rid]["batches"][0]["challenge_period_end"] = serde_json::json!(0);
        svc.restore(snap).unwrap();
        svc.finalize_batch(rid.clone(), b1, Some("seq")).unwrap();
        // b1 is the newest-finalized anchor: not pruned by its own finalize.
        assert_eq!(
            svc.get_rollup(rid.clone()).unwrap().pruned_through_batch_id,
            0
        );
        svc.bridge_withdraw(rid.clone(), "bob".into(), 100)
            .await
            .unwrap();
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 900);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 0);

        // Batch 2 honest + aged + finalized: finalizing it makes
        // b1 prunable (b2 becomes the anchor) and prunes b1.
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 50, vec![])
            .unwrap();
        let b2 = svc
            .create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let mut snap = svc.snapshot();
        snap["rollups"][&rid]["batches"][1]["challenge_period_end"] = serde_json::json!(0);
        svc.restore(snap).unwrap();
        svc.finalize_batch(rid.clone(), b2, Some("seq")).unwrap();
        let r = svc.get_rollup(rid.clone()).unwrap();
        assert_eq!(r.pruned_through_batch_id, 1);
        assert_eq!(r.batches.len(), 1);
        assert_eq!(r.batches[0].batch_id, 2);
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 850);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 50);
        // Pruned vs never-existing are distinguished.
        assert!(svc
            .get_batch(rid.clone(), 1)
            .unwrap_err()
            .starts_with("410:"));
        assert_eq!(
            svc.get_batch(rid.clone(), 99).unwrap_err(),
            "Batch not found"
        );
        assert!(svc
            .submit_fraud_proof(rid.clone(), 1, b"late".to_vec())
            .unwrap_err()
            .starts_with("410:"));
        assert_eq!(svc.get_stats()["total_batches"], 2);
        assert_eq!(svc.get_stats()["retained_batches"], 1);
        assert_eq!(svc.get_stats()["pruned_batches"], 1);

        // Snapshot/restore after prune is consistent (watermark +
        // counter survive a restart into a fresh service).
        let restored = RollupService::new(state.clone());
        restored.restore(svc.snapshot()).unwrap();
        assert_eq!(
            restored
                .get_rollup(rid.clone())
                .unwrap()
                .pruned_through_batch_id,
            1
        );
        assert!(restored
            .get_batch(rid.clone(), 1)
            .unwrap_err()
            .starts_with("410:"));

        // Batch 3 fake root; fraud-revert still exact after b1 was
        // pruned, and Bob's already-paid b1-era withdrawal (100)
        // does not resurrect: he holds only his b2 50.
        let root_before_b3 = svc.get_rollup(rid.clone()).unwrap().state_root;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 25, vec![])
            .unwrap();
        let b3 = svc
            .create_batch(rid.clone(), 1, "fake_root".into(), Some("seq"))
            .unwrap();
        assert_eq!(b3, 3);
        svc.submit_fraud_proof(rid.clone(), b3, b"proof".to_vec())
            .unwrap();
        assert_eq!(
            svc.get_rollup(rid.clone()).unwrap().state_root,
            root_before_b3
        );
        assert_eq!(svc.get_l2_balance(&rid, "alice"), 850);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 50);
        assert!(svc
            .bridge_withdraw(rid.clone(), "bob".into(), 51)
            .await
            .is_err());
        svc.bridge_withdraw(rid.clone(), "bob".into(), 50)
            .await
            .unwrap();
        // Alice's re-pended 25 encumbers her: 825 exits, 826 cannot.
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".into(), 826)
            .await
            .is_err());
        svc.bridge_withdraw(rid.clone(), "alice".into(), 825)
            .await
            .unwrap();

        // Next batch id continues at 4, never reusing pruned 1.
        let b4 = svc
            .create_batch(rid.clone(), 0, String::new(), Some("seq"))
            .unwrap();
        assert_eq!(b4, 4);
        assert_eq!(svc.get_l2_balance(&rid, "bob"), 25);
    }

    #[tokio::test]
    async fn batch63_restore_rejects_inconsistent_pruned_history_and_derives_legacy() {
        let (_state, svc, rid) = gate3_setup().await;
        svc.submit_transaction(rid.clone(), "alice".into(), "bob".into(), 10, vec![])
            .unwrap();
        svc.create_batch(rid.clone(), 1, String::new(), Some("seq"))
            .unwrap();
        let good = svc.snapshot();

        // Legacy snapshot without the batch-63 counters: derives
        // next_batch_id, next batch continues at 2.
        let mut legacy = good.clone();
        legacy["rollups"][&rid]
            .as_object_mut()
            .unwrap()
            .remove("next_batch_id");
        legacy["rollups"][&rid]
            .as_object_mut()
            .unwrap()
            .remove("pruned_through_batch_id");
        let svc2 = RollupService::new(Arc::new(WorldState::new_in_memory()));
        svc2.restore(legacy).unwrap();
        assert_eq!(svc2.get_rollup(rid.clone()).unwrap().next_batch_id, 2);

        // Tx referencing a pruned batch: rejected, state untouched.
        let mut bad = good.clone();
        bad["rollups"][&rid]["pruned_through_batch_id"] = serde_json::json!(1);
        bad["rollups"][&rid]["batches"] = serde_json::json!([]);
        // (the batched tx still references batch 1)
        assert!(svc.restore(bad).unwrap_err().contains("pruned/nonexistent"));
        assert_eq!(svc.get_rollup(rid.clone()).unwrap().batches.len(), 1);

        // Retained batch at/below the watermark: rejected.
        let mut bad2 = good.clone();
        bad2["rollups"][&rid]["pruned_through_batch_id"] = serde_json::json!(1);
        assert!(svc.restore(bad2).is_err());

        // next_batch_id that would reuse an id: rejected.
        let mut bad3 = good.clone();
        bad3["rollups"][&rid]["next_batch_id"] = serde_json::json!(1);
        assert!(svc.restore(bad3).unwrap_err().contains("reuse"));
        assert_eq!(svc.get_rollup(rid.clone()).unwrap().next_batch_id, 2);
    }

    #[tokio::test]
    async fn batch70_restore_checked_escrow_coverage_and_l2_equality() {
        let (state, svc, rid) = gate3_setup().await;
        let good = svc.snapshot();
        // Escrow holds alice's 1_000 deposit: checked restore ok.
        let svc2 = RollupService::new(state.clone());
        svc2.restore_checked(good.clone()).await.unwrap();
        assert_eq!(svc2.get_l2_balance(&rid, "alice"), 1_000);
        // Invented deposit + matching invented L2 balance:
        // equality holds but escrow does not cover -> rejected.
        let mut bad = good.clone();
        bad["deposits"][&rid]["mallory"] = serde_json::json!("5000");
        bad["l2_states"][&rid]["balances"]["mallory"] = serde_json::json!("5000");
        assert!(svc2.restore_checked(bad).await.is_err());
        assert_eq!(svc2.get_l2_balance(&rid, "alice"), 1_000);
        // Invented L2 balance alone: equality breaks -> rejected
        // even on the ledger-unchecked path.
        let mut bad2 = good.clone();
        bad2["l2_states"][&rid]["balances"]["mallory"] = serde_json::json!("5000");
        assert!(svc2.restore(bad2).is_err());
        // Deposits for an unknown rollup: rejected.
        let mut bad3 = good.clone();
        bad3["deposits"]["rollup_ghost"] = serde_json::json!({"mallory": "1"});
        assert!(svc2.restore(bad3).is_err());
    }

    /// Regression: GET /rollups/stats must reach the stats handler, not
    /// be captured by GET /rollups/{id} as a lookup for id="stats"
    /// (which would return success=false, "rollup not found").
    #[tokio::test]
    async fn stats_route_not_shadowed_by_rollup_id_route() {
        let state = Arc::new(WorldState::new_in_memory());
        let svc = Arc::new(RollupService::new(state));
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::Optimistic, "op".to_string())
            .unwrap();
        let routes = rollup_routes(svc);

        let resp = warp::test::request()
            .method("GET")
            .path("/rollups/stats")
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["success"], true, "stats body: {body}");
        assert_eq!(body["data"]["total_rollups"], 1, "stats body: {body}");
        assert!(body["data"].get("active_rollups").is_some());

        // The {id} route still serves real rollup ids.
        let resp = warp::test::request()
            .method("GET")
            .path(&format!("/rollups/{rid}"))
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["success"], true, "rollup body: {body}");
    }
}
