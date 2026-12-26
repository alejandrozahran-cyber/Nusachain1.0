//! Phase 4: module-state replication via a deterministic ordered log.
//!
//! A signed mutating module request (phase 3 envelope) is no longer
//! executed locally on the node that received it. Instead it becomes a
//! [`ModuleOp`] log entry: gossiped to peers, included by the BFT
//! proposer in a block alongside native txs (native txs execute first,
//! then module ops in block order), and executed in identical order on
//! every node when the block finalizes or syncs. Single-node dev mode
//! uses the same path: the local producer puts pending module ops into
//! its next block and executes them there.
//!
//! Semantics:
//! - **Auth on every node.** Admission (fresh submission / gossip)
//!   enforces the phase 3 signature, actor binding and ±window
//!   timestamp. Proposal validation and block execution re-verify the
//!   signature and actor binding but *not* the timestamp window
//!   (proposal validation instead bounds the op timestamp relative to
//!   the proposal timestamp), so a finalized log entry stays executable
//!   during a later sync/rejoin long after its timestamp aged out.
//! - **Nonce claimed at execution, deterministically.** Admission does
//!   not claim the nonce; execution claims `(signer, nonce)` in
//!   `auth_nonces` on every node before dispatching the handler. A
//!   replayed op (same signer+nonce, in a later block or resubmitted
//!   after finalization) therefore cannot double-execute anywhere:
//!   fresh resubmission is rejected at admission because the nonce is
//!   already claimed, and a duplicate inside the log produces a failed
//!   receipt without running the handler.
//! - **Failed ops do not halt the chain.** A handler failure
//!   (insufficient balance, duplicate token, ...) yields a failed
//!   receipt with the handler's error response, identical on every
//!   node given identical prior state; the block still finalizes. The
//!   nonce is consumed even on handler failure (retry needs a fresh
//!   nonce), matching phase 3 claim-before-handler behaviour.
//! - **Deterministic clock.** While a module op executes, the
//!   execution clock is pinned to the block timestamp
//!   ([`deterministic_now_secs`]). Handlers that stamp state
//!   (bridge/stablecoin/rollups/gamefi timestamps, governance
//!   created/ends/executed, cooldown checks, lootbox rarity) therefore
//!   produce identical state on every node and during replay.
//! - **State hash.** the Merkle root over canonical
//!   JSON of the persisted module snapshots + governance tables +
//!   account balances/nonces/sequences. The hash at the tip is
//!   committed as `module_state_hash_prev` in proposals (voters reject
//!   a proposal building on a diverged state) and the post-execution
//!   hash is stored in the block payload; `GET /module/state-hash`
//!   recomputes it live.
//!
//! Phase 5 additions: proposals commit to the post-execution state
//! hash (speculative execution + rollback, see
//! [`speculative_execute`]), pending ops and receipts are persisted
//! in Postgres, and `validator/` ops (stake/unstake/slash) execute
//! in core while `oracle/` ops dispatch to the RPC handler like
//! other modules.
//!
//! Phase 6: block apply and speculative execution run in ONE
//! ambient Postgres transaction (see [`with_block_tx`] and
//! `WorldState::begin_ambient_tx`), replacing the phase 5
//! O(all-tables) snapshot/restore. Loopback dispatch joins the
//! transaction because handlers' WorldState clones share the
//! ambient transaction; commit/rollback is therefore atomic across
//! block row, txs, payload, receipts/pending removal, balances,
//! module snapshots, nonces and stakes, and a crash mid-apply
//! (kill -9/abort) leaves no partial block. Known limits: raw
//! `pool()` queries in handlers (governance today) bypass the
//! transaction until migrated to `WorldState::with_db_unit`;
//! in-memory handler state is reloaded via the restore hook on
//! rollback (and from DB on restart); concurrent local-only
//! mutations must take [`local_mutation_guard`] or they would join
//! the block transaction.
//!
//! Batch 23: per-op savepoint inside that transaction. Each op's
//! handler runs after its nonce claim inside
//! `WorldState::begin_op_savepoint` (PG `SAVEPOINT` / memory
//! clone); a failed receipt rolls back all of that op's effects
//! (balances, module snapshots incl. nullifiers/registries,
//! stakes) and reloads in-memory handler state via the restore
//! hook, while the nonce stays consumed. A handler that
//! transfers then errors therefore cannot leave a partial
//! commit that a retry would double-pay. Handlers whose error
//! return is a terminal state change (governance rejection +
//! escrow refund) return success instead, so their effects are
//! kept deliberately.
//!
//! Replicated paths: token, nft, marketplace, dex, lending,
//! stablecoin, bridge, governance, rollups, gamefi, oracle,
//! validator, shielded (phase 6 fixed-denomination pool; its
//! snapshot is persisted under module `"shielded"` and escrow
//! moves through account balances, so deposit/withdraw replicate
//! like other modules) — all signed mutating endpoints under those
//! prefixes. Batch 19 adds exactly `wasm/deploy` and
//! `wasm/execute`: the registry (bytecode + host storage)
//! persists in `module_state` under `wasm-rpc-registry`, now
//! bound into the state hash, contract ids are content-derived,
//! and duplicate deploys are idempotent, so replicas applying
//! the same log converge on identical registry + hash. Note the
//! module-op body cap (256 KiB) bounds replicated deploy
//! payloads below the 512 KiB bytecode cap: oversize deploys
//! are rejected deterministically at admission/verification on
//! every node rather than executed locally. Excluded, still
//! executed locally under phase 3 auth only: `wasm/call`
//! (read-only, writes discarded), `v1/wasm/`, `v1/contract/`,
//! `zkvm/` — their state is not part of the replicated module
//! snapshots (`v1/wasm` bytecode lives in a separate table with
//! node-local storage, `v1/contract` is a file-backed registry
//! outside the ambient transaction, zkvm execute/prove/verify/
//! compress are stateless apart from counters), so replicating
//! those requests would not replicate their state and is not
//! claimed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lru::LruCache;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify};

use crate::core::auth;
use crate::core::state::WorldState;

/// Check whether a parsed `serde_json::Value` contains any NUL (`\0`)
/// codepoint in any string value or object key (Postgres JSONB rejects `\u0000`).
fn json_value_contains_nul(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(items) => items.iter().any(json_value_contains_nul),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, val)| k.contains('\0') || json_value_contains_nul(val)),
        _ => false,
    }
}

/// Return `true` if `s` contains a raw NUL byte (`\0`) OR parses as JSON
/// containing any `\u0000` NUL codepoint (which PostgreSQL `JSONB` rejects
/// with SQLSTATE `22P05`).
pub fn contains_nul_or_json_nul(s: &str) -> bool {
    if s.contains('\0') {
        return true;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(s) {
        return json_value_contains_nul(&val);
    }
    false
}

fn default_op_chain_id() -> u32 {
    crate::core::nusa_tx::active_chain_id()
}

/// One signed module operation as a deterministic log entry. `body` is
/// the exact request body (UTF-8 JSON); `query` is the raw query
/// string (possibly empty) and is part of the signed payload when
/// non-empty (sign `path?query`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleOp {
    pub path: String,
    #[serde(default)]
    pub query: String,
    pub body: String,
    pub signer: String,
    pub pubkey: String,
    pub nonce: u64,
    pub timestamp: i64,
    pub signature: String,
    #[serde(default = "default_op_chain_id")]
    pub chain_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

impl ModuleOp {
    /// True if any field (or any JSON string/key inside `body`) contains `\0`.
    pub fn contains_nul(&self) -> bool {
        self.path.contains('\0')
            || self.query.contains('\0')
            || self.signer.contains('\0')
            || self.pubkey.contains('\0')
            || self.signature.contains('\0')
            || self.pq_pubkey.as_deref().is_some_and(|s| s.contains('\0'))
            || self
                .pq_signature
                .as_deref()
                .is_some_and(|s| s.contains('\0'))
            || contains_nul_or_json_nul(&self.body)
    }

    /// Content id: sha256 over a domain-separated, length-prefixed
    /// encoding of every field. Committed in the block hash.
    pub fn id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"nusa-module-op:v1");
        for field in [
            self.path.as_str(),
            self.query.as_str(),
            self.body.as_str(),
            self.signer.as_str(),
            self.pubkey.as_str(),
            self.signature.as_str(),
        ] {
            h.update((field.len() as u64).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update(self.nonce.to_be_bytes());
        h.update(self.timestamp.to_be_bytes());
        h.update(self.chain_id.to_be_bytes());
        if let Some(pq_pk) = &self.pq_pubkey {
            h.update(b"\x01");
            h.update((pq_pk.len() as u64).to_be_bytes());
            h.update(pq_pk.as_bytes());
        }
        if let Some(pq_sig) = &self.pq_signature {
            h.update(b"\x02");
            h.update((pq_sig.len() as u64).to_be_bytes());
            h.update(pq_sig.as_bytes());
        }
        format!("0x{:x}", h.finalize())
    }

    fn signed_path(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }

    fn headers(&self) -> HashMap<String, String> {
        let mut out = HashMap::from([
            (auth::HEADER_SIGNER.to_string(), self.signer.clone()),
            (auth::HEADER_PUBKEY.to_string(), self.pubkey.clone()),
            (auth::HEADER_NONCE.to_string(), self.nonce.to_string()),
            (
                auth::HEADER_TIMESTAMP.to_string(),
                self.timestamp.to_string(),
            ),
            (auth::HEADER_CHAIN_ID.to_string(), self.chain_id.to_string()),
            (auth::HEADER_SIGNATURE.to_string(), self.signature.clone()),
        ]);
        if let Some(pq_pk) = &self.pq_pubkey {
            out.insert(auth::HEADER_PQ_PUBKEY.to_string(), pq_pk.clone());
        }
        if let Some(pq_sig) = &self.pq_signature {
            out.insert(auth::HEADER_PQ_SIGNATURE.to_string(), pq_sig.clone());
        }
        out
    }

    /// Verify signature + signer/pubkey binding + actor binding.
    /// `window` = `Some((now, window_secs))` enforces the timestamp
    /// freshness window (fresh admission); `None` skips it (proposal
    /// validation / execution / sync replay of finalized entries).
    pub fn verify(&self, window: Option<(i64, i64)>) -> Result<(), String> {
        if self.body.len() > MAX_MODULE_OP_BODY_BYTES {
            return Err(format!(
                "module op body {} bytes exceeds limit {} bytes",
                self.body.len(),
                MAX_MODULE_OP_BODY_BYTES
            ));
        }
        if self.contains_nul() {
            return Err("module op contains NUL (\\u0000) character".to_string());
        }
        if !is_replicated_path(&self.path) {
            return Err(format!(
                "path {} is not a replicated module path",
                self.path
            ));
        }
        let (now, window_secs) = match window {
            Some((now, w)) => (now, w),
            // now == timestamp, window 0: signature still fully checked.
            None => (self.timestamp, 0),
        };
        let verified = auth::verify_signed_request(
            "POST",
            &self.signed_path(),
            self.body.as_bytes(),
            &self.headers(),
            now,
            window_secs,
        )
        .map_err(|e| e.message)?;
        if verified.address != self.signer || verified.nonce != self.nonce {
            return Err("signer/nonce mismatch in module op".to_string());
        }
        let body_json: serde_json::Value =
            serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null);
        if let Some(actor) = auth::actor_for_path(&self.path, &body_json) {
            if actor != self.signer {
                return Err(format!(
                    "signer {} does not match account {} for {}",
                    self.signer, actor, self.path
                ));
            }
        }
        Ok(())
    }
}

/// Verify a slice of module ops in parallel via `rayon`, preserving index alignment.
pub fn verify_module_ops_parallel(
    ops: &[ModuleOp],
    window: Option<(i64, i64)>,
) -> Vec<Result<(), String>> {
    ops.par_iter().map(|op| op.verify(window)).collect()
}

/// Persisted `module_state` key(s) that a module endpoint path can mutate.
pub fn affected_modules_for_path(path: &str) -> &'static [&'static str] {
    let trimmed = path.trim_start_matches('/');
    if trimmed.starts_with("token/") || trimmed.starts_with("nft/") {
        &["token"]
    } else if trimmed.starts_with("marketplace/") {
        &["marketplace", "token"]
    } else if trimmed.starts_with("dex/") {
        &["dex", "token"]
    } else if trimmed.starts_with("lending/") {
        &["lending", "token"]
    } else if trimmed.starts_with("stablecoin/") {
        &["stablecoin", "token"]
    } else if trimmed.starts_with("bridge/") {
        &["bridge", "token"]
    } else if trimmed.starts_with("oracle/") {
        &["oracle"]
    } else if trimmed.starts_with("rollups/") {
        &["rollups"]
    } else if trimmed.starts_with("gamefi/") {
        &["gamefi", "token"]
    } else if trimmed.starts_with("shielded/") {
        &["shielded"]
    } else if trimmed.starts_with("private-contracts/") {
        &["private-contracts"]
    } else if trimmed == "wasm/deploy" || trimmed == "wasm/execute" {
        &[crate::core::state::WASM_RPC_REGISTRY_STATE_KEY]
    } else {
        &[]
    }
}

/// Deduplicated, sorted list of persisted module keys affected by `ops`.
#[allow(dead_code)]
pub fn affected_modules_for_ops(ops: &[ModuleOp]) -> Vec<&'static str> {
    let mut set = std::collections::BTreeSet::new();
    for op in ops {
        for m in affected_modules_for_path(&op.path) {
            set.insert(*m);
        }
    }
    set.into_iter().collect()
}

/// Whether a POST path is replicated through the module log. See the
/// module docs for the excluded prefixes and why.
pub fn is_replicated_path(path: &str) -> bool {
    let p = path
        .split('?')
        .next()
        .unwrap_or("")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if p == "bridge/fee/estimate" {
        return false; // read-only estimate, unprotected in phase 3 too
    }
    // Batch 19: only the two state-mutating /wasm endpoints
    // replicate; wasm/call is read-only and stays local.
    if p == "wasm/deploy" || p == "wasm/execute" {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "token/",
        "nft/",
        "marketplace/",
        "dex/",
        "lending/",
        "stablecoin/",
        "bridge/",
        "governance/",
        "rollups/",
        "gamefi/",
        "oracle/",
        "validator/",
        "shielded/",
        "private-contracts/",
        "ubi/",
        "vesting/",
    ];
    PREFIXES.iter().any(|prefix| p.starts_with(prefix))
}

/// Outcome of executing one module op in a block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModuleReceipt {
    pub op_id: String,
    pub height: u64,
    pub index: usize,
    pub success: bool,
    /// HTTP status the handler produced (200 for most handler-level
    /// errors, matching phase 3 response shapes).
    pub http_status: u16,
    /// Handler response JSON (or `{"error": ...}` for log-level
    /// failures such as duplicate nonce / bad signature).
    pub response: serde_json::Value,
}

/// Dispatches one module op to the local module handlers (loopback
/// HTTP in production). `block_timestamp` is the deterministic
/// execution clock for this op.
pub type ModuleDispatch = Arc<
    dyn Fn(
            ModuleOp,
            i64,
        )
            -> Pin<Box<dyn Future<Output = Result<(u16, serde_json::Value), String>> + Send>>
        + Send
        + Sync,
>;

/// Pending module ops + finalized receipts for this node. Shared by
/// RPC admission, P2P gossip/proposer, and block execution.
///
/// Phase 5: when a [`WorldState`] is attached via
/// [`ModuleMempool::attach_state`] (done by the producer/P2P
/// `set_module_runtime` wiring), admission persists the op to
/// `module_ops_pending` before returning (hence before any gossip
/// ack), finalization persists receipts to `module_receipts` and
/// deletes the pending rows, and receipt lookup falls back to the
/// DB — so pending ops and receipts survive restart. Without an
/// attached state (unit tests) it is purely in-memory, as phase 4.
pub const DEFAULT_MAX_PENDING_MODULE_OPS: usize = 5_000;
pub const DEFAULT_MAX_PENDING_PER_SIGNER: usize = 64;
pub const MAX_MODULE_OP_BODY_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_RECEIPTS_CACHE: usize = 10_000;

/// Phase 7 proposer batching: window + per-block caps (env).
#[derive(Clone, Copy, Debug)]
pub struct BatchConfig {
    pub window: Duration,
    pub max_module_ops: usize,
    pub max_txs: usize,
}

impl BatchConfig {
    pub fn from_env() -> Self {
        fn env_usize(key: &str, default: usize) -> usize {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(default)
        }
        Self {
            window: Duration::from_millis(env_usize("BLOCK_BATCH_WINDOW_MS", 5).min(1_000) as u64),
            // Batch 48: never produce a block peers reject for
            // exceeding MAX_TXS/OPS_PER_BLOCK (2500, p2p.rs).
            max_module_ops: env_usize("BLOCK_MAX_MODULE_OPS", 500).min(2_500),
            max_txs: env_usize("BLOCK_MAX_TXS", 500).min(2_500),
        }
    }
}

pub struct ModuleMempool {
    inner: Mutex<ModuleMempoolInner>,
    notify: Notify,
    state: std::sync::Mutex<Option<Arc<WorldState>>>,
    max_pending: usize,
    max_per_signer: usize,
}

struct ModuleMempoolInner {
    pending: VecDeque<ModuleOp>,
    pending_ids: HashSet<String>,
    pending_nonces: HashSet<(String, u64)>,
    pending_per_signer: HashMap<String, usize>,
    receipts: LruCache<String, ModuleReceipt>,
}

impl Default for ModuleMempool {
    fn default() -> Self {
        Self::new()
    }
}

pub enum AdmitOutcome {
    /// Newly admitted to the pending queue.
    New,
    /// Same op already pending (idempotent resubmission).
    AlreadyPending,
    /// Same op already finalized here; carries its receipt.
    AlreadyFinalized(ModuleReceipt),
    /// A different op with the same (signer, nonce) is pending.
    NonceConflict,
    /// Op failed pre-persistence validation (e.g. NUL bytes).
    Rejected(String),
    /// Persistent backing store error; op was NOT admitted.
    StorageError(String),
}

impl ModuleMempool {
    pub fn new() -> Self {
        Self::with_limits(
            DEFAULT_MAX_PENDING_MODULE_OPS,
            DEFAULT_MAX_PENDING_PER_SIGNER,
            DEFAULT_MAX_RECEIPTS_CACHE,
        )
    }

    pub fn with_limits(max_pending: usize, max_per_signer: usize, max_receipts: usize) -> Self {
        let cap = NonZeroUsize::new(max_receipts.max(1)).unwrap();
        Self {
            inner: Mutex::new(ModuleMempoolInner {
                pending: VecDeque::new(),
                pending_ids: HashSet::new(),
                pending_nonces: HashSet::new(),
                pending_per_signer: HashMap::new(),
                receipts: LruCache::new(cap),
            }),
            notify: Notify::new(),
            state: std::sync::Mutex::new(None),
            max_pending: max_pending.max(1),
            max_per_signer: max_per_signer.max(1),
        }
    }

    /// Phase 5: attach persistence. Idempotent; called from the
    /// producer/P2P module-runtime wiring with the node's state.
    pub fn attach_state(&self, state: Arc<WorldState>) {
        *self.state.lock().unwrap() = Some(state);
    }

    fn attached_state(&self) -> Option<Arc<WorldState>> {
        self.state.lock().unwrap().clone()
    }

    pub async fn admit(&self, op: ModuleOp) -> AdmitOutcome {
        if op.body.len() > MAX_MODULE_OP_BODY_BYTES {
            return AdmitOutcome::Rejected(format!(
                "module op body {} bytes exceeds limit {} bytes",
                op.body.len(),
                MAX_MODULE_OP_BODY_BYTES
            ));
        }
        if op.contains_nul() {
            return AdmitOutcome::Rejected(
                "module op contains NUL (\\u0000) character".to_string(),
            );
        }
        let id = op.id();
        // Phase 5: a receipt persisted before a restart means this
        // op already finalized; a pending row means it was admitted
        // pre-restart (recovery may not have loaded it yet).
        if let Some(state) = self.attached_state() {
            match state.load_receipt(&id).await {
                Ok(Some(receipt)) => {
                    let mut inner = self.inner.lock().await;
                    inner.receipts.put(id.clone(), receipt.clone());
                    return AdmitOutcome::AlreadyFinalized(receipt);
                }
                Ok(None) => {}
                Err(e) => eprintln!("⚠️ Module receipt lookup failed: {}", e),
            }
        }
        {
            let mut inner = self.inner.lock().await;
            if let Some(receipt) = inner.receipts.get(&id).cloned() {
                return AdmitOutcome::AlreadyFinalized(receipt);
            }
            if inner.pending_ids.contains(&id) {
                return AdmitOutcome::AlreadyPending;
            }
            if inner
                .pending_nonces
                .contains(&(op.signer.clone(), op.nonce))
            {
                return AdmitOutcome::NonceConflict;
            }
            if inner.pending.len() >= self.max_pending {
                return AdmitOutcome::Rejected(format!(
                    "module mempool full (max {} pending ops)",
                    self.max_pending
                ));
            }
            let signer_count = inner
                .pending_per_signer
                .get(&op.signer)
                .copied()
                .unwrap_or(0);
            if signer_count >= self.max_per_signer {
                return AdmitOutcome::Rejected(format!(
                    "signer {} exceeded max pending module ops ({})",
                    op.signer, self.max_per_signer
                ));
            }
        }
        // Persist before acknowledging admission / gossiping. Propagate
        // any storage error so invalid/unpersisted ops never enter RAM.
        if let Some(state) = self.attached_state() {
            if let Err(e) = state.persist_pending_op(&op).await {
                eprintln!("⚠️ Persist pending module op {} failed: {}", id, e);
                return AdmitOutcome::StorageError(e);
            }
        }
        let mut inner = self.inner.lock().await;
        if inner.pending_ids.contains(&id) {
            return AdmitOutcome::AlreadyPending;
        }
        if inner
            .pending_nonces
            .contains(&(op.signer.clone(), op.nonce))
        {
            return AdmitOutcome::NonceConflict;
        }
        let signer_count = inner
            .pending_per_signer
            .get(&op.signer)
            .copied()
            .unwrap_or(0);
        if inner.pending.len() >= self.max_pending || signer_count >= self.max_per_signer {
            let reason = if inner.pending.len() >= self.max_pending {
                format!("module mempool full (max {} pending ops)", self.max_pending)
            } else {
                format!(
                    "signer {} exceeded max pending module ops ({})",
                    op.signer, self.max_per_signer
                )
            };
            drop(inner);
            if let Some(state) = self.attached_state() {
                let _ = state.delete_pending_ops(&[id]).await;
            }
            return AdmitOutcome::Rejected(reason);
        }
        inner.pending_ids.insert(id);
        inner.pending_nonces.insert((op.signer.clone(), op.nonce));
        *inner
            .pending_per_signer
            .entry(op.signer.clone())
            .or_insert(0) += 1;
        inner.pending.push_back(op);
        AdmitOutcome::New
    }

    /// Phase 5 restart recovery: load persisted pending ops into the
    /// in-memory queue (dedupe by id and (signer, nonce); ops whose
    /// nonce is already claimed without a receipt are dropped — they
    /// executed pre-crash or were finalized elsewhere and will arrive
    /// via block sync; re-queueing them could only produce a failed
    /// replay receipt). Returns the recovered ops so the caller can
    /// re-gossip them.
    pub async fn recover_pending(&self) -> Vec<ModuleOp> {
        let state = match self.attached_state() {
            Some(s) => s,
            None => return Vec::new(),
        };
        let persisted = match state.load_pending_ops().await {
            Ok(ops) => ops,
            Err(e) => {
                eprintln!("⚠️ Recover pending module ops failed: {}", e);
                return Vec::new();
            }
        };
        let mut recovered = Vec::new();
        let mut drop_ids = Vec::new();
        for op in persisted {
            if let Ok(Some(_)) = state.load_receipt(&op.id()).await {
                drop_ids.push(op.id());
                continue;
            }
            match state.auth_nonce_claimed(&op.signer, op.nonce).await {
                Ok(true) => {
                    drop_ids.push(op.id());
                    continue;
                }
                Ok(false) => {}
                Err(_) => continue,
            }
            let mut inner = self.inner.lock().await;
            if inner.pending_ids.contains(&op.id())
                || inner
                    .pending_nonces
                    .contains(&(op.signer.clone(), op.nonce))
            {
                continue;
            }
            let signer_count = inner
                .pending_per_signer
                .get(&op.signer)
                .copied()
                .unwrap_or(0);
            if inner.pending.len() >= self.max_pending || signer_count >= self.max_per_signer {
                continue;
            }
            inner.pending_ids.insert(op.id());
            inner.pending_nonces.insert((op.signer.clone(), op.nonce));
            *inner
                .pending_per_signer
                .entry(op.signer.clone())
                .or_insert(0) += 1;
            inner.pending.push_back(op.clone());
            recovered.push(op);
        }
        if !drop_ids.is_empty() {
            let _ = state.delete_pending_ops(&drop_ids).await;
        }
        if !recovered.is_empty() {
            println!(
                "🧩 Recovered {} pending module op(s) from DB",
                recovered.len()
            );
        }
        recovered
    }

    /// Drop pending ops (e.g. expired beyond the proposal timestamp
    /// bound) from memory and DB. Clients may resubmit fresh.
    pub async fn remove_pending(&self, ops: &[ModuleOp]) {
        if ops.is_empty() {
            return;
        }
        let ids: HashSet<String> = ops.iter().map(|op| op.id()).collect();
        {
            let mut inner = self.inner.lock().await;
            inner.pending.retain(|op| !ids.contains(&op.id()));
            for op in ops {
                if inner.pending_ids.remove(&op.id()) {
                    inner.pending_nonces.remove(&(op.signer.clone(), op.nonce));
                    if let Some(cnt) = inner.pending_per_signer.get_mut(&op.signer) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            inner.pending_per_signer.remove(&op.signer);
                        }
                    }
                }
            }
        }
        if let Some(state) = self.attached_state() {
            let id_vec: Vec<String> = ids.into_iter().collect();
            if let Err(e) = state.delete_pending_ops(&id_vec).await {
                eprintln!("⚠️ Delete pending module ops failed: {}", e);
            }
        }
    }

    /// Local gossip duplicate rejection only. The id is not evidence of
    /// signature validity or finality. Admission still checks the pending
    /// index under its mutation lock and persists new operations.
    pub async fn contains_pending_id(&self, id: &str) -> bool {
        self.inner.lock().await.pending_ids.contains(id)
    }

    pub async fn peek(&self, count: usize) -> Vec<ModuleOp> {
        let inner = self.inner.lock().await;
        inner.pending.iter().take(count).cloned().collect()
    }

    pub async fn size(&self) -> usize {
        self.inner.lock().await.pending.len()
    }

    /// Record finalized receipts and drop those ops from pending.
    /// Phase 5: receipts are persisted (and pending rows deleted)
    /// before waiters are notified, so a receipt a client observed
    /// is queryable after restart via `GET /module/op/<id>`.
    pub async fn record_finalized(&self, ops: &[ModuleOp], receipts: &[ModuleReceipt]) {
        if let Some(state) = self.attached_state() {
            if let Err(e) = state.persist_receipts(ops, receipts).await {
                eprintln!("⚠️ Persist module receipts failed: {}", e);
            }
        }
        let mut inner = self.inner.lock().await;
        for receipt in receipts {
            inner.receipts.put(receipt.op_id.clone(), receipt.clone());
        }
        let done: HashSet<String> = ops.iter().map(|op| op.id()).collect();
        inner.pending.retain(|op| !done.contains(&op.id()));
        for op in ops {
            if inner.pending_ids.remove(&op.id()) {
                inner.pending_nonces.remove(&(op.signer.clone(), op.nonce));
                if let Some(cnt) = inner.pending_per_signer.get_mut(&op.signer) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        inner.pending_per_signer.remove(&op.signer);
                    }
                }
            }
        }
        drop(inner);
        self.notify.notify_waiters();
    }

    pub async fn receipt(&self, op_id: &str) -> Option<ModuleReceipt> {
        if let Some(receipt) = self.inner.lock().await.receipts.get(op_id).cloned() {
            return Some(receipt);
        }
        // Phase 5: fall back to the persisted receipt (post-restart).
        if let Some(state) = self.attached_state() {
            if let Ok(Some(receipt)) = state.load_receipt(op_id).await {
                self.inner
                    .lock()
                    .await
                    .receipts
                    .put(op_id.to_string(), receipt.clone());
                return Some(receipt);
            }
        }
        None
    }

    /// Wait until `op_id` finalizes on this node or `timeout` passes.
    pub async fn wait_receipt(&self, op_id: &str, timeout: Duration) -> Option<ModuleReceipt> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before probing so a finalize cannot be missed.
            let _ = notified.as_mut().enable();
            // Never read a persisted receipt inside speculative execution:
            // a rollback would otherwise leave a false finalized cache hit.
            if self.attached_state().is_none() {
                // Pure in-memory pool has no WorldState ambient transaction.
                if let Some(receipt) = self.receipt(op_id).await {
                    return Some(receipt);
                }
            } else if let Some(_read) = try_committed_read_guard() {
                if let Some(receipt) = self.receipt(op_id).await {
                    return Some(receipt);
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            // A notification can arrive just before execution releases
            // its guard. Retry briefly, but never hold it while waiting.
            let probe = (now + Duration::from_millis(50)).min(deadline);
            let _ = tokio::time::timeout_at(probe, notified).await;
        }
    }
}

/// Execute a block's module ops in order. Every op is re-verified
/// (signature + actor, no timestamp window), its nonce is claimed
/// deterministically, and only then is the handler dispatched with
/// the execution clock pinned to `block_timestamp`. Handler-level
/// failures become failed receipts; execution continues with the
/// next op. Phase 5: a dispatch *transport* failure (loopback
/// unreachable — a node-local transient, not deterministic) aborts
/// with `Err` instead of finalizing a failed receipt, so the
/// caller's transaction rollback undoes nonce claims/effects and
/// the block can be retried; finalizing it would diverge from nodes
/// whose dispatch succeeded.
pub async fn execute_module_ops(
    state: &WorldState,
    dispatch: &ModuleDispatch,
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
) -> Result<Vec<ModuleReceipt>, String> {
    execute_module_ops_with_hook(state, dispatch, None, ops, height, block_timestamp).await
}

/// [`execute_module_ops`] with the in-memory module restore hook
/// wired (production apply/speculation). Batch 23 per-op
/// savepoint: after the nonce claim, each handler runs inside a
/// savepoint (`WorldState::begin_op_savepoint`); a failed
/// receipt (status >= 400, `error` set, or `success:false`)
/// rolls back ALL of that op's WorldState effects — balances,
/// module_state snapshots (nullifiers, registries), stakes —
/// and reloads in-memory handler state via `hook` from the
/// post-rollback snapshots, so a multi-transfer handler that
/// errors midway cannot leave the first transfer committed
/// (double-pay on retry). The auth nonce stays consumed:
/// same-op retry is a replay rejection, fresh-nonce retry
/// re-executes from rolled-back state. Without a hook the DB
/// rollback still happens, but in-memory handler state may keep
/// the failed op's effects (logged; production wires the hook).
/// A savepoint/rollback failure aborts with `Err` (caller rolls
/// back the whole block) rather than finalizing a receipt whose
/// atomicity could not be guaranteed.
pub async fn execute_module_ops_with_hook(
    state: &WorldState,
    dispatch: &ModuleDispatch,
    hook: Option<&ModuleRestoreHook>,
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
) -> Result<Vec<ModuleReceipt>, String> {
    let verifications = verify_module_ops_parallel(ops, None);
    let mut receipts = Vec::with_capacity(ops.len());
    for (index, (op, verification)) in ops.iter().zip(verifications).enumerate() {
        let op_id = op.id();
        let failed = |status: u16, msg: String| ModuleReceipt {
            op_id: op_id.clone(),
            height,
            index,
            success: false,
            http_status: status,
            response: serde_json::json!({"error": msg}),
        };
        if let Err(e) = verification {
            eprintln!(
                "⚠️ Module op {} at h{}#{} failed verification: {}",
                op_id, height, index, e
            );
            receipts.push(failed(401, format!("module op verification failed: {}", e)));
            continue;
        }
        match state.claim_auth_nonce(&op.signer, op.nonce).await {
            Ok(true) => {}
            Ok(false) => {
                // Duplicate in the log / replay after finalization:
                // identical no-op failure on every node.
                receipts.push(failed(
                    401,
                    "replayed nonce: module op already executed".to_string(),
                ));
                continue;
            }
            Err(e) => {
                receipts.push(failed(500, format!("nonce store error: {}", e)));
                continue;
            }
        }
        // Batch 23: savepoint AFTER the nonce claim (nonce stays
        // consumed on handler failure) and BEFORE the handler.
        let savepoint = state.begin_op_savepoint().await.map_err(|e| {
            format!(
                "module op savepoint failed for op {} at h{}#{}: {}",
                op_id, height, index, e
            )
        })?;
        let result = {
            let _clock_guard = ExecutionClockGuard::enter(block_timestamp, height);
            // Phase 5: validator/* ops execute in core (staking tables
            // live in WorldState); everything else, including oracle/*,
            // dispatches to the RPC module handlers via loopback.
            if is_validator_path(&op.path) {
                Ok(execute_validator_op(state, op, height).await)
            } else if is_core_path(&op.path) {
                Ok(execute_vesting_op(state, op, block_timestamp).await)
            } else {
                dispatch(op.clone(), block_timestamp).await
            }
        };
        match result {
            Ok((status, response)) => {
                let success = status < 400
                    && response.get("error").map(|e| e.is_null()).unwrap_or(true)
                    && response.get("success").and_then(|v| v.as_bool()) != Some(false);
                if success {
                    state.release_op_savepoint(savepoint).await.map_err(|e| {
                        format!(
                            "module op savepoint release failed for op {} at h{}#{}: {}",
                            op_id, height, index, e
                        )
                    })?;
                } else {
                    rollback_failed_op(state, savepoint, hook, op)
                        .await
                        .map_err(|e| {
                            format!(
                                "module op rollback failed for op {} at h{}#{}: {}",
                                op_id, height, index, e
                            )
                        })?;
                }
                receipts.push(ModuleReceipt {
                    op_id,
                    height,
                    index,
                    success,
                    http_status: status,
                    response,
                });
            }
            Err(e) => {
                // Transport failure: roll this op back, then abort
                // so the caller's block transaction rolls back too.
                let _ = rollback_failed_op(state, savepoint, hook, op).await;
                return Err(format!(
                    "module dispatch failed for op {} at h{}#{}: {}",
                    op_id, height, index, e
                ));
            }
        }
    }
    Ok(receipts)
}

/// Batch 23: undo a failed op — DB savepoint rollback first
/// (module_state rows return to their pre-op values, including
/// any snapshot the handler persisted before erroring), then
/// reload in-memory handler state from those post-rollback
/// snapshots via the restore hook. Validator ops touch no
/// in-memory service and skip the hook.
async fn rollback_failed_op(
    state: &WorldState,
    savepoint: crate::core::state::OpSavepoint,
    hook: Option<&ModuleRestoreHook>,
    op: &ModuleOp,
) -> Result<(), String> {
    state.rollback_op_savepoint(savepoint).await?;
    if !is_core_path(&op.path) {
        match hook {
            Some(hook) => {
                let snapshots = state.load_all_module_states().await?;
                hook(snapshots).await?;
            }
            None => eprintln!(
                "⛔ Module restore hook not wired: failed op {} rolled back in DB                  but in-memory module handler state may keep its effects.",
                op.id()
            ),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Phase 5: validator ops, speculative execution, atomic apply helpers
// ---------------------------------------------------------------------

/// Default unjail cooldown blocks for auto-jailed validators (`UNJAIL_COOLDOWN_BLOCKS`).
pub fn resolve_unjail_cooldown_blocks(raw: Option<&str>, production: bool) -> u64 {
    let v = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(1_000_000))
        .unwrap_or(crate::core::state::DEFAULT_UNJAIL_COOLDOWN_BLOCKS);
    if production {
        v.max(crate::core::state::DEFAULT_UNJAIL_COOLDOWN_BLOCKS)
    } else {
        v
    }
}
pub fn unjail_cooldown_blocks() -> u64 {
    resolve_unjail_cooldown_blocks(
        std::env::var("UNJAIL_COOLDOWN_BLOCKS").ok().as_deref(),
        crate::core::auth::production_env(),
    )
}

pub fn is_validator_path(path: &str) -> bool {
    path.trim_start_matches('/').starts_with("validator/")
}

/// Batch 66: ops executed in core (no loopback dispatch, no
/// in-memory module service to reload on rollback):
/// `validator/*` staking and `vesting/release` genesis
/// multisig releases (state lives in WorldState accounts +
/// tokenomics module_state row, both ambient-tx bound).
pub fn is_core_path(path: &str) -> bool {
    let p = path.trim_start_matches('/');
    p.starts_with("validator/") || p == "vesting/release"
}

/// Batch 43: single `EPOCH_BLOCKS` resolver (default 100, cap
/// 1_000_000) shared by module execution, producer and p2p so
/// the three can never disagree; an unbounded epoch would
/// effectively disable validator rotation / unbonding math.
pub fn resolve_epoch_blocks(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(1_000_000))
        .unwrap_or(100)
}

pub fn epoch_blocks() -> u64 {
    resolve_epoch_blocks(std::env::var("EPOCH_BLOCKS").ok().as_deref())
}

/// Env-tunable staking parameters. Must be identical on all
/// validators (they affect replicated execution / set derivation).
/// Must span at least 2 epochs (`>= 2 * epoch_blocks()`, default 200)
/// so a validator cannot unstake and exit before equivocation slashing
/// completes across epoch boundaries.
pub fn resolve_unbonding_blocks(raw: Option<&str>, epoch_blocks: u64) -> u64 {
    let min_safe = epoch_blocks.saturating_mul(2);
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(min_safe)
        .clamp(min_safe, min_safe.max(1_000_000))
}
pub fn unbonding_blocks() -> u64 {
    resolve_unbonding_blocks(
        std::env::var("UNBONDING_BLOCKS").ok().as_deref(),
        epoch_blocks(),
    )
}

pub fn resolve_slash_percent(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(50)
        .min(100)
}
pub fn slash_percent() -> u64 {
    resolve_slash_percent(std::env::var("SLASH_PERCENT").ok().as_deref())
}

/// Phase 6: blocks a validator must stay suspended before an
/// operator may unsuspend it. Env `UNSUSPEND_COOLDOWN_BLOCKS`,
/// default 1000. Must be identical on all validators.
pub fn resolve_unsuspend_cooldown_blocks(raw: Option<&str>, production: bool) -> u64 {
    let v = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(1_000_000))
        .unwrap_or(1000);
    if production {
        v.max(1000)
    } else {
        v
    }
}
pub fn unsuspend_cooldown_blocks() -> u64 {
    resolve_unsuspend_cooldown_blocks(
        std::env::var("UNSUSPEND_COOLDOWN_BLOCKS").ok().as_deref(),
        crate::core::auth::production_env(),
    )
}

/// Minimum locked stake to (re)join the active set / unsuspend.
/// Env `MIN_VALIDATOR_STAKE`, batch-22 default 1000 ZRAX
/// (1_000_000_000_000_000 base units, production floor = default)
/// — same env, default and floor as
/// `ConsensusConfig::min_validator_stake`
/// (`consensus::p2p::resolve_min_validator_stake`, mirrored here
/// because core does not import consensus); the two must agree
/// or unsuspend and epoch derivation diverge.
pub fn min_validator_stake() -> u128 {
    const DEFAULT_MIN_VALIDATOR_STAKE: u128 = 1_000_000_000_000_000;
    let production = std::env::var("NUSA_NETWORK")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
        })
        .unwrap_or(false)
        || std::env::var("NUSA_PRODUCTION")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false);
    let v = std::env::var("MIN_VALIDATOR_STAKE")
        .ok()
        .and_then(|v| v.trim().parse::<u128>().ok())
        .unwrap_or(DEFAULT_MIN_VALIDATOR_STAKE);
    if production {
        v.max(DEFAULT_MIN_VALIDATOR_STAKE)
    } else {
        v
    }
}

/// Oracle deviation threshold, mirroring `rpc::oracle::
/// max_deviation_pct` (core cannot import rpc): env
/// `ORACLE_MAX_DEVIATION_PCT`, default 10.
fn oracle_max_deviation_pct() -> f64 {
    // Batch 43: same 100% cap as rpc::oracle::resolve_max_deviation_pct.
    std::env::var("ORACLE_MAX_DEVIATION_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(|n| n.min(100.0))
        .unwrap_or(10.0)
}

/// Oracle deviation minimum observations, mirroring
/// `rpc::oracle::deviation_min_observations`: env
/// `ORACLE_DEVIATION_MIN_OBSERVATIONS`, default 2.
fn oracle_deviation_min_observations() -> usize {
    // Batch 43: same cap as rpc::oracle::resolve_deviation_min_observations.
    std::env::var("ORACLE_DEVIATION_MIN_OBSERVATIONS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(32))
        .unwrap_or(2)
}

fn body_amount(body: &serde_json::Value) -> Option<u128> {
    match body.get("amount") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(|v| v as u128)
            .or_else(|| n.to_string().parse().ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

/// One parsed equivocation evidence message. Self-contained in
/// core (the lib crate does not include consensus): signature
/// payloads are byte-identical to `consensus::bft::vote_payload` /
/// `proposal_payload_v3`, and the evidence hash matches
/// `bft::check_equivocation`.
#[derive(Clone, Debug)]
pub enum EvidenceMessage {
    Vote {
        chain_id: u32,
        phase: String,
        height: u64,
        round: u64,
        block_hash: String,
        validator: String,
        pubkey: String,
        signature: String,
        state_hash: String,
    },
    Proposal {
        chain_id: u32,
        height: u64,
        round: u64,
        prev_hash: String,
        block_hash: String,
        timestamp: i64,
        proposer: String,
        pubkey: String,
        signature: String,
        txs: Vec<String>,
        module_ops: Vec<ModuleOp>,
        module_state_hash_prev: String,
        module_state_hash_post: String,
        valid_round: Option<u64>,
        block_proposer: Option<String>,
        last_commit_signers: Vec<String>,
    },
}

impl EvidenceMessage {
    fn signer(&self) -> &str {
        match self {
            EvidenceMessage::Vote { validator, .. } => validator,
            EvidenceMessage::Proposal { proposer, .. } => proposer,
        }
    }
    fn height(&self) -> u64 {
        match self {
            EvidenceMessage::Vote { height, .. } => *height,
            EvidenceMessage::Proposal { height, .. } => *height,
        }
    }
    fn round(&self) -> u64 {
        match self {
            EvidenceMessage::Vote { round, .. } => *round,
            EvidenceMessage::Proposal { round, .. } => *round,
        }
    }
    fn block_hash(&self) -> &str {
        match self {
            EvidenceMessage::Vote { block_hash, .. } => block_hash,
            EvidenceMessage::Proposal { block_hash, .. } => block_hash,
        }
    }
    fn kind(&self) -> &str {
        match self {
            // bft VotePhase serializes as "Prevote"/"Precommit";
            // kind names match bft::VotePhase::as_str.
            EvidenceMessage::Vote { phase, .. } => {
                if phase.eq_ignore_ascii_case("prevote") {
                    "prevote"
                } else if phase.eq_ignore_ascii_case("precommit") {
                    "precommit"
                } else {
                    "unknown"
                }
            }
            EvidenceMessage::Proposal { .. } => "proposal",
        }
    }
    fn verify_signature(&self) -> Result<(), String> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let expected_chain = crate::core::nusa_tx::active_chain_id();
        let msg_chain = match self {
            EvidenceMessage::Vote { chain_id, .. } | EvidenceMessage::Proposal { chain_id, .. } => {
                *chain_id
            }
        };
        if msg_chain != expected_chain {
            return Err(format!(
                "evidence chain_id mismatch: expected {}, got {}",
                expected_chain, msg_chain
            ));
        }
        let (pubkey_hex, signature_hex, payload) = match self {
            EvidenceMessage::Vote {
                chain_id,
                phase,
                height,
                round,
                block_hash,
                pubkey,
                signature,
                state_hash,
                ..
            } => {
                let phase_str = if phase.eq_ignore_ascii_case("prevote") {
                    "prevote"
                } else if phase.eq_ignore_ascii_case("precommit") {
                    "precommit"
                } else {
                    return Err(format!("unknown vote phase {}", phase));
                };
                let vote_bytes = if state_hash.is_empty() {
                    format!(
                        "nusa-bft-vote:v2\n{}\n{}\n{}\n{}\n{}",
                        chain_id, phase_str, height, round, block_hash
                    )
                    .into_bytes()
                } else {
                    format!(
                        "nusa-bft-vote:v3\n{}\n{}\n{}\n{}\n{}\n{}",
                        chain_id, phase_str, height, round, block_hash, state_hash
                    )
                    .into_bytes()
                };
                (pubkey, signature, vote_bytes)
            }
            EvidenceMessage::Proposal {
                chain_id,
                height,
                round,
                prev_hash,
                block_hash,
                timestamp,
                pubkey,
                signature,
                txs,
                module_ops,
                module_state_hash_prev,
                module_state_hash_post,
                valid_round,
                block_proposer,
                last_commit_signers,
                ..
            } => {
                let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
                let payload = if !last_commit_signers.is_empty() {
                    let vr_str = valid_round
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| "none".to_string());
                    let bp_str = block_proposer.as_deref().unwrap_or("");
                    format!(
                        "nusa-bft-proposal:v4\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                        chain_id,
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(","),
                        op_ids.join(","),
                        module_state_hash_prev,
                        module_state_hash_post,
                        vr_str,
                        bp_str,
                        last_commit_signers.join(",")
                    )
                } else if !module_state_hash_post.is_empty()
                    || valid_round.is_some()
                    || block_proposer.is_some()
                {
                    let vr_str = valid_round
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| "none".to_string());
                    let bp_str = block_proposer.as_deref().unwrap_or("");
                    format!(
                        "nusa-bft-proposal:v3\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                        chain_id,
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(","),
                        op_ids.join(","),
                        module_state_hash_prev,
                        module_state_hash_post,
                        vr_str,
                        bp_str
                    )
                } else if module_ops.is_empty() && module_state_hash_prev.is_empty() {
                    format!(
                        "nusa-bft-proposal:v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                        chain_id,
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(",")
                    )
                } else {
                    format!(
                        "nusa-bft-proposal:v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                        chain_id,
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(","),
                        op_ids.join(","),
                        module_state_hash_prev
                    )
                };
                (pubkey, signature, payload.into_bytes())
            }
        };
        let pubkey_bytes = hex::decode(pubkey_hex.trim_start_matches("0x"))
            .map_err(|_| "evidence pubkey is not valid hex".to_string())?;
        let pubkey_arr: [u8; 32] = pubkey_bytes
            .try_into()
            .map_err(|_| "evidence pubkey must be 32 bytes".to_string())?;
        if crate::core::NusaTxV1::address_from_pubkey(&pubkey_arr) != self.signer() {
            return Err("evidence pubkey does not match signer address".to_string());
        }
        let sig_bytes = hex::decode(signature_hex.trim_start_matches("0x"))
            .map_err(|_| "evidence signature is not valid hex".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "evidence signature must be 64 bytes".to_string())?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey_arr)
            .map_err(|_| "invalid evidence public key".to_string())?;
        verifying_key
            .verify_strict(&payload, &Signature::from_bytes(&sig_arr))
            .map_err(|_| "invalid evidence signature".to_string())
    }
}

/// Parse one equivocation evidence message. Accepted shapes: the raw
/// signed vote JSON (`{phase,height,round,block_hash,validator,
/// pubkey,signature}`, phase "Prevote"/"Precommit"), the raw signed
/// proposal JSON (`{height,round,prev_hash,block_hash,timestamp,
/// proposer,pubkey,signature,txs,module_ops,...}`), or wrapped
/// (`{"kind":"vote","vote":{...}}` / `{"kind":"proposal",
/// "proposal":{...}}`).
pub fn parse_evidence_message(value: &serde_json::Value) -> Result<EvidenceMessage, String> {
    let inner = value
        .get("vote")
        .or_else(|| value.get("proposal"))
        .unwrap_or(value);
    let get_str = |field: &str| -> Result<String, String> {
        inner
            .get(field)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("evidence missing {}", field))
    };
    let get_u64 = |field: &str| -> Result<u64, String> {
        inner
            .get(field)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("evidence missing {}", field))
    };
    let parsed_chain_id: u32 = inner
        .get("chain_id")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or_else(crate::core::nusa_tx::active_chain_id);
    if inner.get("phase").is_some() {
        Ok(EvidenceMessage::Vote {
            chain_id: parsed_chain_id,
            phase: get_str("phase")?,
            height: get_u64("height")?,
            round: get_u64("round")?,
            block_hash: get_str("block_hash")?,
            validator: get_str("validator")?,
            pubkey: get_str("pubkey")?,
            signature: get_str("signature")?,
            state_hash: inner
                .get("state_hash")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        })
    } else if inner.get("proposer").is_some() {
        let txs: Vec<String> = inner
            .get("txs")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let module_ops: Vec<ModuleOp> = inner
            .get("module_ops")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let last_commit_signers: Vec<String> = inner
            .get("last_commit_signers")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        Ok(EvidenceMessage::Proposal {
            chain_id: parsed_chain_id,
            height: get_u64("height")?,
            round: get_u64("round")?,
            prev_hash: get_str("prev_hash")?,
            block_hash: get_str("block_hash")?,
            timestamp: inner
                .get("timestamp")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| "evidence missing timestamp".to_string())?,
            proposer: get_str("proposer")?,
            pubkey: get_str("pubkey")?,
            signature: get_str("signature")?,
            txs,
            module_ops,
            module_state_hash_prev: inner
                .get("module_state_hash_prev")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            module_state_hash_post: inner
                .get("module_state_hash_post")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            valid_round: inner.get("valid_round").and_then(|v| v.as_u64()),
            block_proposer: inner
                .get("block_proposer")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            last_commit_signers,
        })
    } else {
        Err("evidence message is neither a vote nor a proposal".to_string())
    }
}

/// Validate equivocation evidence against `accused` (same rules and
/// evidence hash as `consensus::bft::check_equivocation`): two
/// messages of the same kind, same height/round, different block
/// hashes, both validly signed by the accused.
pub fn check_equivocation(
    accused: &str,
    a: &EvidenceMessage,
    b: &EvidenceMessage,
) -> Result<String, String> {
    if a.kind() != b.kind() || a.kind() == "unknown" {
        return Err(format!(
            "evidence messages are different kinds ({} vs {})",
            a.kind(),
            b.kind()
        ));
    }
    if a.height() != b.height() || a.round() != b.round() {
        return Err(format!(
            "evidence height/round differ (h{} r{} vs h{} r{})",
            a.height(),
            a.round(),
            b.height(),
            b.round()
        ));
    }
    if a.block_hash() == b.block_hash() {
        return Err("evidence block hashes are identical: no equivocation".to_string());
    }
    for msg in [a, b] {
        if msg.signer() != accused {
            return Err(format!(
                "evidence signer {} is not the accused validator {}",
                msg.signer(),
                accused
            ));
        }
        msg.verify_signature()
            .map_err(|e| format!("evidence signature invalid: {}", e))?;
    }
    let (first, second) = if a.block_hash() < b.block_hash() {
        (a.block_hash(), b.block_hash())
    } else {
        (b.block_hash(), a.block_hash())
    };
    let mut h = Sha256::new();
    h.update(b"nusa-equivocation:v1\n");
    h.update(accused.as_bytes());
    h.update(b"\n");
    h.update(a.kind().as_bytes());
    h.update(b"\n");
    h.update(a.height().to_be_bytes());
    h.update(a.round().to_be_bytes());
    h.update(first.as_bytes());
    h.update(b"\n");
    h.update(second.as_bytes());
    Ok(format!("0x{:x}", h.finalize()))
}

/// Mirror of `rpc::oracle::normalize_asset` (core cannot import
/// rpc): trim, upper-case, `0xTOKEN_DEMO` -> `DEMO`.
fn normalize_oracle_asset(asset: &str) -> String {
    let mut a = asset.trim().to_uppercase();
    if let Some(rest) = a.strip_prefix("0XTOKEN_") {
        a = rest.to_string();
    }
    a
}

/// Phase 6: verify oracle-deviation slash evidence for
/// `validator/slash-oracle`. Evidence shape (the
/// `OracleSlashEvidence` record from the oracle snapshot plus the
/// original submission envelope):
///
/// ```json
/// {"evidence_id":"0x..","oracle":"nusa1..","asset":"ZRAX",
///  "submitted_price_usd":3.0,"median_price_usd":2.0,
///  "deviation_pct":50.0,"max_deviation_pct":10.0,
///  "observations":2,"timestamp":123,"judged_at":124,
///  "envelope":{"signer":"nusa1..","pubkey":"0x..","nonce":7,
///    "timestamp":123,"signature":"0x..",
///    "body":"<exact original POST /oracle/price JSON string>",
///    "path":"/oracle/price"}}
/// ```
///
/// What is verified, in order:
/// 1. `evidence.oracle == validator` and `envelope.signer ==
///    validator`.
/// 2. The envelope signature verifies over the canonical
///    signed-request payload for `POST /oracle/price` with the
///    exact envelope body/nonce/timestamp (no freshness window:
///    the submission is historical). This binds the oracle to the
///    submitted body. The exact original body string is required
///    because the signature covers its hash; a re-serialized body
///    object cannot be verified and is rejected.
/// 3. Body binding: body `oracle` == validator, body `asset`
///    (normalized, default ZRAX) == evidence asset, body
///    `price_usd` == evidence submitted price (exact f64 bits),
///    and body `timestamp` present and == evidence timestamp
///    (a submission that omitted `timestamp` was judged against
///    the block clock, which the envelope does not bind, so it is
///    not slashable — fail closed).
/// 4. Deviation math: recomputed `|submitted-median|/median*100`
///    matches `deviation_pct`, exceeds both the evidence's
///    recorded `max_deviation_pct` and the current
///    `ORACLE_MAX_DEVIATION_PCT`, and `observations` meets
///    `ORACLE_DEVIATION_MIN_OBSERVATIONS`.
/// 5. `evidence_id` recomputes from (oracle, asset, price bits,
///    median bits, timestamp) with the oracle module's formula.
/// 6. The evidence record exists, field-for-field, in the
///    replicated oracle module snapshot (`slash_evidence` /
///    `deviations`). This is what binds the median: it is the
///    median the oracle handler computed from fresh observations
///    at judging time, persisted in replicated state — a reporter
///    cannot fabricate a median that was never recorded.
///
/// What is NOT verified: that the recorded median was economically
/// "correct" (a genuine >threshold market move produces the same
/// evidence; see oracle module docs), and oracle-role membership
/// at submission time (the handler checked it when recording).
/// Dedupe is by `evidence_id` in `slashed_evidence`, applied by
/// the caller via `validator_slash_apply`.
async fn verify_oracle_slash_evidence(
    state: &WorldState,
    validator: &str,
    evidence: &serde_json::Value,
) -> Result<(String, String, f64), String> {
    let get_str = |obj: &serde_json::Value, field: &str| -> Result<String, String> {
        obj.get(field)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("oracle evidence missing {}", field))
    };
    let get_f64 = |obj: &serde_json::Value, field: &str| -> Result<f64, String> {
        obj.get(field)
            .and_then(|v| v.as_f64())
            .filter(|n| n.is_finite())
            .ok_or_else(|| format!("oracle evidence {} must be a finite number", field))
    };
    let evidence_id = get_str(evidence, "evidence_id")?;
    let oracle = get_str(evidence, "oracle")?;
    if oracle != validator {
        return Err(format!(
            "oracle evidence oracle {} is not the accused validator {}",
            oracle, validator
        ));
    }
    let asset = normalize_oracle_asset(&get_str(evidence, "asset")?);
    if asset.is_empty() {
        return Err("oracle evidence asset is empty".to_string());
    }
    let submitted = get_f64(evidence, "submitted_price_usd")?;
    let median = get_f64(evidence, "median_price_usd")?;
    let deviation = get_f64(evidence, "deviation_pct")?;
    let evidence_max_deviation = get_f64(evidence, "max_deviation_pct")?;
    let observations = evidence
        .get("observations")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "oracle evidence missing observations".to_string())?
        as usize;
    let timestamp = evidence
        .get("timestamp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "oracle evidence missing timestamp".to_string())?;
    if submitted <= 0.0 || median <= 0.0 {
        return Err("oracle evidence prices must be positive".to_string());
    }

    // Envelope: original signed /oracle/price submission.
    let envelope = evidence
        .get("envelope")
        .ok_or_else(|| "oracle evidence missing envelope".to_string())?;
    let signer = get_str(envelope, "signer")?;
    if signer != validator {
        return Err(format!(
            "oracle evidence envelope signer {} is not the accused validator {}",
            signer, validator
        ));
    }
    if let Some(path) = envelope.get("path").and_then(|v| v.as_str()) {
        if path != "/oracle/price" {
            return Err(format!(
                "oracle evidence envelope path {:?} is not /oracle/price",
                path
            ));
        }
    }
    let body = match envelope.get("body") {
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => {
            return Err("oracle evidence envelope.body must be the exact original \
                 POST /oracle/price JSON string (the signature covers its hash)"
                .to_string())
        }
    };
    let nonce = envelope
        .get("nonce")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "oracle evidence envelope missing nonce".to_string())?;
    let envelope_timestamp = envelope
        .get("timestamp")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "oracle evidence envelope missing timestamp".to_string())?;
    let envelope_chain_id: u32 = envelope
        .get("chain_id")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or_else(crate::core::nusa_tx::active_chain_id);
    let mut headers: HashMap<String, String> = HashMap::from([
        (auth::HEADER_SIGNER.to_string(), signer),
        (
            auth::HEADER_PUBKEY.to_string(),
            get_str(envelope, "pubkey")?,
        ),
        (auth::HEADER_NONCE.to_string(), nonce.to_string()),
        (
            auth::HEADER_TIMESTAMP.to_string(),
            envelope_timestamp.to_string(),
        ),
        (
            auth::HEADER_CHAIN_ID.to_string(),
            envelope_chain_id.to_string(),
        ),
        (
            auth::HEADER_SIGNATURE.to_string(),
            get_str(envelope, "signature")?,
        ),
    ]);
    if let Some(pq_pk) = envelope.get("pq_pubkey").and_then(|v| v.as_str()) {
        headers.insert(auth::HEADER_PQ_PUBKEY.to_string(), pq_pk.to_string());
    }
    if let Some(pq_sig) = envelope.get("pq_signature").and_then(|v| v.as_str()) {
        headers.insert(auth::HEADER_PQ_SIGNATURE.to_string(), pq_sig.to_string());
    }
    // now == envelope timestamp, window 0: historical submission,
    // signature + signer/pubkey binding fully checked.
    let verified = auth::verify_signed_request(
        "POST",
        "/oracle/price",
        body.as_bytes(),
        &headers,
        envelope_timestamp,
        0,
    )
    .map_err(|e| format!("oracle evidence envelope signature invalid: {}", e.message))?;
    if verified.address != validator || verified.nonce != nonce {
        return Err("oracle evidence envelope signer/nonce mismatch".to_string());
    }

    // Body binding to the evidence record.
    let body_json: serde_json::Value = serde_json::from_str(&body)
        .map_err(|e| format!("oracle evidence envelope body is not JSON: {}", e))?;
    if body_json.get("oracle").and_then(|v| v.as_str()) != Some(validator) {
        return Err("oracle evidence body oracle does not match validator".to_string());
    }
    let body_asset = normalize_oracle_asset(
        body_json
            .get("asset")
            .and_then(|v| v.as_str())
            .unwrap_or("ZRAX"),
    );
    if body_asset != asset {
        return Err(format!(
            "oracle evidence body asset {} does not match evidence asset {}",
            body_asset, asset
        ));
    }
    let body_price = match body_json.get("price_usd") {
        Some(serde_json::Value::Number(n)) => n.as_f64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|n| n.is_finite())
    .ok_or_else(|| "oracle evidence body price_usd missing/invalid".to_string())?;
    if body_price.to_bits() != submitted.to_bits() {
        return Err(format!(
            "oracle evidence body price {} does not match submitted_price_usd {}",
            body_price, submitted
        ));
    }
    match body_json.get("timestamp").and_then(|v| v.as_i64()) {
        Some(ts) if ts == timestamp => {}
        Some(ts) => {
            return Err(format!(
                "oracle evidence body timestamp {} does not match evidence timestamp {}",
                ts, timestamp
            ))
        }
        None => {
            return Err("oracle evidence body has no timestamp; submissions judged \
                 against the block clock are not slashable (timestamp not \
                 bound by the envelope signature)"
                .to_string())
        }
    }

    // Deviation math rechecked against the evidence median.
    let recomputed = ((submitted - median) / median * 100.0).abs();
    if (recomputed - deviation).abs() > 1e-9 {
        return Err(format!(
            "oracle evidence deviation_pct {} does not match recomputed {}",
            deviation, recomputed
        ));
    }
    let current_max = oracle_max_deviation_pct();
    if recomputed <= evidence_max_deviation || recomputed <= current_max {
        return Err(format!(
            "oracle deviation {:.4}% does not exceed max deviation \
             (evidence {}%, current {}%)",
            recomputed, evidence_max_deviation, current_max
        ));
    }
    if observations < oracle_deviation_min_observations() {
        return Err(format!(
            "oracle evidence observations {} below minimum {}",
            observations,
            oracle_deviation_min_observations()
        ));
    }

    // Evidence id binds oracle/asset/price/median/timestamp
    // (formula mirrors rpc::oracle::slash_evidence_id).
    let material = format!(
        "nusa-oracle-deviation:v1:{}:{}:{:016x}:{:016x}:{}",
        oracle,
        asset,
        submitted.to_bits(),
        median.to_bits(),
        timestamp
    );
    let recomputed_id = format!("0x{:x}", Sha256::digest(material.as_bytes()));
    if recomputed_id != evidence_id {
        return Err(format!(
            "oracle evidence_id {} does not recompute ({})",
            evidence_id, recomputed_id
        ));
    }

    // The record must exist in the replicated oracle snapshot:
    // this binds the median to what the handler actually computed.
    // Batch 81: oracle state persists as per-entity rows;
    // reassemble (legacy blob still loads).
    let snapshot = crate::core::module_rows::load_module_snapshot(state, "oracle")
        .await?
        .ok_or_else(|| "oracle evidence not found: no oracle module snapshot".to_string())?;
    let recorded = ["slash_evidence", "deviations"]
        .iter()
        .filter_map(|key| snapshot.get(key).and_then(|v| v.as_array()))
        .flatten()
        .find(|entry| {
            entry.get("evidence_id").and_then(|v| v.as_str()) == Some(evidence_id.as_str())
        })
        .ok_or_else(|| {
            format!(
                "oracle evidence {} not found in replicated oracle snapshot",
                evidence_id
            )
        })?;
    let recorded_matches = recorded.get("oracle").and_then(|v| v.as_str()) == Some(oracle.as_str())
        && recorded
            .get("asset")
            .and_then(|v| v.as_str())
            .map(normalize_oracle_asset)
            == Some(asset.clone())
        && recorded
            .get("submitted_price_usd")
            .and_then(|v| v.as_f64())
            .map(|n| n.to_bits())
            == Some(submitted.to_bits())
        && recorded
            .get("median_price_usd")
            .and_then(|v| v.as_f64())
            .map(|n| n.to_bits())
            == Some(median.to_bits())
        && recorded.get("timestamp").and_then(|v| v.as_i64()) == Some(timestamp)
        && recorded.get("observations").and_then(|v| v.as_u64()) == Some(observations as u64);
    if !recorded_matches {
        return Err("oracle evidence does not match the recorded snapshot entry".to_string());
    }
    Ok((evidence_id, asset, recomputed))
}

/// Batch 66: execute `POST /vesting/release` in core.
/// Body: `{"submitter": <signer>, "bucket": "dev"|"founder",
/// "release_id": "<unique>", "recipient": "nusa1...",
/// "amount": <base units>, "signatures": [{signer,pubkey,
/// signature}, ...]}`. The submitter only relays; authority is
/// the bucket multisig co-signatures over the canonical
/// release message (config from env, bound into config_hash;
/// unconfigured = fail closed). Vesting clock = deterministic
/// block timestamp. Transfer of already-counted genesis units
/// only — never a mint.
pub async fn execute_vesting_op(
    state: &WorldState,
    op: &ModuleOp,
    block_timestamp: i64,
) -> (u16, serde_json::Value) {
    let err = |msg: String| (200, serde_json::json!({"error": msg}));
    let body: serde_json::Value = match serde_json::from_str(&op.body) {
        Ok(v) => v,
        Err(e) => return err(format!("invalid JSON body: {}", e)),
    };
    let field = |name: &str| {
        body.get(name)
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let submitter = match field("submitter") {
        Some(v) => v,
        None => return err("missing submitter field".to_string()),
    };
    if op.signer != submitter {
        return (
            403,
            serde_json::json!({"error": format!(
                "signer {} does not match submitter {}",
                op.signer, submitter
            )}),
        );
    }
    let bucket = match field("bucket") {
        Some(v) if v == "dev" || v == "founder" || v == "community" => v,
        _ => return err("bucket must be \"dev\", \"founder\" or \"community\"".to_string()),
    };
    let release_id = match field("release_id") {
        Some(v) => v,
        None => return err("missing release_id field".to_string()),
    };
    let recipient = match field("recipient") {
        Some(v) => v,
        None => return err("missing recipient field".to_string()),
    };
    if crate::core::nusa_tx::NusaTxV1::address_to_bytes(&recipient).is_err() {
        return err("recipient must be a valid nusa1 address".to_string());
    }
    let amount = match body_amount(&body) {
        Some(a) if a > 0 => a,
        _ => return err("amount must be a positive integer (base units)".to_string()),
    };
    let signatures: Vec<auth::ClaimSignature> =
        match body.get("signatures").cloned().map(serde_json::from_value) {
            Some(Ok(v)) => v,
            _ => return err("missing/invalid signatures array".to_string()),
        };
    let cfg = match auth::vesting_multisig_config(&bucket) {
        Ok(c) => c,
        Err(e) => return err(e),
    };
    if let Err(e) =
        auth::verify_vesting_release(&bucket, &release_id, &recipient, amount, &signatures, &cfg)
    {
        return err(e);
    }
    match state
        .release_vested_allocation(&bucket, &release_id, &recipient, amount, block_timestamp)
        .await
    {
        Ok(mut receipt) => {
            receipt["success"] = serde_json::json!(true);
            (200, receipt)
        }
        Err(e) => err(e),
    }
}

/// Execute a `validator/*` op in core. Endpoint shapes (all signed
/// module ops, replicated):
/// - `POST /validator/stake`   `{"validator": "nusa1...", "amount": N}`
///   signer must be the validator; debits the account into locked
///   stake. Amount is base units, JSON number or decimal string.
/// - `POST /validator/unstake` `{"validator": ..., "amount": N}`
///   signer must be the validator; moves stake to unbonding,
///   credited back when a block at `height + UNBONDING_BLOCKS`
///   (default 10) applies.
/// - `POST /validator/slash`   `{"validator": <accused>,
///   "reporter": <signer, optional>, "evidence": {"a":
///   <vote|proposal>, "b": <vote|proposal>}}`
///   any signer may report (if `reporter` is present it must be
///   the signer, per auth actor binding); evidence must be two conflicting signed
///   messages of the same kind/height/round from the accused (see
///   `check_equivocation`). Slashes SLASH_PERCENT (default 50)
///   of stake to `system:treasury` and suspends the validator.
/// - `POST /validator/slash-oracle` `{"validator": <accused
///   oracle>, "reporter": <signer, optional>, "evidence":
///   {<OracleSlashEvidence fields>, "envelope": {signer, pubkey,
///   nonce, timestamp, signature, body}}}` (phase 6; see
///   `verify_oracle_slash_evidence` for exactly what is checked).
///   Any signer may report; same slash/suspend as equivocation,
///   deduped by `evidence_id`.
/// - `POST /validator/delegate`   `{"validator": ...,
///   "delegator": <signer>, "amount": N}` (batch 76) signer
///   must be the delegator; funds enter the validator's
///   locked stake, ownership/rewards/slash share stay with
///   the delegator pro-rata. Self-delegation rejected.
/// - `POST /validator/undelegate` same shape; moves the
///   delegation to unbonding, credited back to the delegator
///   after `UNBONDING_BLOCKS`.
/// - `POST /validator/unsuspend` `{"validator": ...,
///   "operator": <signer>}` (phase 6) operator-only (admission
///   role check + core re-check); requires suspended status,
///   `UNSUSPEND_COOLDOWN_BLOCKS` (default 1000) since suspension,
///   and stake >= `MIN_VALIDATOR_STAKE`. Active again from the
///   next epoch boundary. Unstake while suspended is rejected
///   (stake locked).
///
/// Failures return `(200, {"error": ...})` like other module
/// handlers, producing a failed receipt without halting the block.
pub async fn execute_validator_op(
    state: &WorldState,
    op: &ModuleOp,
    height: u64,
) -> (u16, serde_json::Value) {
    let err = |msg: String| (200, serde_json::json!({"error": msg}));
    let body: serde_json::Value = match serde_json::from_str(&op.body) {
        Ok(v) => v,
        Err(e) => return err(format!("invalid JSON body: {}", e)),
    };
    let path = op.path.trim_start_matches('/').trim_end_matches('/');
    let validator = match body.get("validator").and_then(|v| v.as_str()) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => return err("missing validator field".to_string()),
    };
    match path {
        "validator/stake" | "validator/unstake" => {
            if op.signer != validator {
                return (
                    403,
                    serde_json::json!({"error": format!(
                        "signer {} does not match validator {}",
                        op.signer, validator
                    )}),
                );
            }
            let amount = match body_amount(&body) {
                Some(a) if a > 0 => a,
                _ => return err("amount must be a positive integer (base units)".to_string()),
            };
            if path == "validator/stake" {
                match state
                    .validator_stake_apply(&validator, amount, height)
                    .await
                {
                    Ok(total) => (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "staked": amount.to_string(),
                            "total_stake": total.to_string(), "height": height,
                        }),
                    ),
                    Err(e) => err(e),
                }
            } else {
                // Batch 76: delegated stake belongs to the
                // delegators; the validator may only unstake
                // its own remainder.
                let delegated = match state.delegated_active_total(&validator).await {
                    Ok(d) => d,
                    Err(e) => return err(e),
                };
                if delegated > 0 {
                    let total = match state.validator_stake_record(&validator).await {
                        Ok(Some((stake, _))) => stake,
                        Ok(None) => 0,
                        Err(e) => return err(e),
                    };
                    let own = total.saturating_sub(delegated);
                    if amount > own {
                        return err(format!(
                            "unstake {amount} exceeds validator own stake {own} \
                             (total {total}, delegated {delegated})"
                        ));
                    }
                }
                match state
                    .validator_unstake_apply(&validator, amount, height, unbonding_blocks())
                    .await
                {
                    Ok((remaining, release_height)) => (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "unbonding": amount.to_string(),
                            "remaining_stake": remaining.to_string(),
                            "release_height": release_height, "height": height,
                        }),
                    ),
                    Err(e) => err(e),
                }
            }
        }
        "validator/delegate" | "validator/undelegate" => {
            let delegator = match body.get("delegator").and_then(|v| v.as_str()) {
                Some(d) if !d.is_empty() => d.to_string(),
                _ => return err("missing delegator field".to_string()),
            };
            if op.signer != delegator {
                return (
                    403,
                    serde_json::json!({"error": format!(
                        "signer {} does not match delegator {}",
                        op.signer, delegator
                    )}),
                );
            }
            let amount = match body_amount(&body) {
                Some(a) if a > 0 => a,
                _ => return err("amount must be a positive integer (base units)".to_string()),
            };
            if path == "validator/delegate" {
                match state
                    .delegate_stake_apply(&validator, &delegator, amount, height)
                    .await
                {
                    Ok(total_stake) => (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "delegator": delegator,
                            "delegated": amount.to_string(),
                            "total_stake": total_stake.to_string(),
                            "height": height,
                        }),
                    ),
                    Err(e) => err(e),
                }
            } else {
                match state
                    .undelegate_stake_apply(
                        &validator,
                        &delegator,
                        amount,
                        height,
                        unbonding_blocks(),
                    )
                    .await
                {
                    Ok(release_height) => (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "delegator": delegator,
                            "unbonding": amount.to_string(),
                            "release_height": release_height,
                            "height": height,
                        }),
                    ),
                    Err(e) => err(e),
                }
            }
        }
        "validator/slash" => {
            let evidence = match body.get("evidence") {
                Some(e) => e,
                None => return err("missing evidence field".to_string()),
            };
            let (a, b) = match (evidence.get("a"), evidence.get("b")) {
                (Some(a), Some(b)) => (a, b),
                _ => return err("evidence must have a and b messages".to_string()),
            };
            let msg_a = match parse_evidence_message(a) {
                Ok(m) => m,
                Err(e) => return err(e),
            };
            let msg_b = match parse_evidence_message(b) {
                Ok(m) => m,
                Err(e) => return err(e),
            };
            let evidence_hash = match check_equivocation(&validator, &msg_a, &msg_b) {
                Ok(h) => h,
                Err(e) => return err(format!("invalid equivocation evidence: {}", e)),
            };
            let stake_before = state
                .validator_stake_record(&validator)
                .await
                .ok()
                .flatten()
                .map(|(stake, _)| stake)
                .unwrap_or(0);
            match state
                .validator_slash_apply(&validator, slash_percent(), height, &evidence_hash)
                .await
            {
                Ok((slashed, remaining)) => {
                    // Batch 76: delegation records share the slash.
                    let stake_slashed = stake_before.saturating_sub(remaining);
                    if let Err(e) = state
                        .slash_delegations_apply(
                            &validator,
                            slash_percent(),
                            stake_before,
                            stake_slashed,
                        )
                        .await
                    {
                        return err(e);
                    }
                    (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "slashed": slashed.to_string(),
                            "remaining_stake": remaining.to_string(),
                            "status": "suspended",
                            "evidence_hash": evidence_hash, "height": height,
                        }),
                    )
                }
                Err(e) => err(e),
            }
        }
        "validator/slash-oracle" => {
            if let Some(reporter) = body.get("reporter").and_then(|v| v.as_str()) {
                if reporter != op.signer {
                    return (
                        403,
                        serde_json::json!({"error": format!(
                            "signer {} does not match reporter {}",
                            op.signer, reporter
                        )}),
                    );
                }
            }
            let evidence = match body.get("evidence") {
                Some(e) => e,
                None => return err("missing evidence field".to_string()),
            };
            let (evidence_id, asset, deviation) =
                match verify_oracle_slash_evidence(state, &validator, evidence).await {
                    Ok(v) => v,
                    Err(e) => return err(format!("invalid oracle slash evidence: {}", e)),
                };
            let stake_before = state
                .validator_stake_record(&validator)
                .await
                .ok()
                .flatten()
                .map(|(stake, _)| stake)
                .unwrap_or(0);
            match state
                .validator_slash_apply(&validator, slash_percent(), height, &evidence_id)
                .await
            {
                Ok((slashed, remaining)) => {
                    let stake_slashed = stake_before.saturating_sub(remaining);
                    if let Err(e) = state
                        .slash_delegations_apply(
                            &validator,
                            slash_percent(),
                            stake_before,
                            stake_slashed,
                        )
                        .await
                    {
                        return err(e);
                    }
                    (
                        200,
                        serde_json::json!({
                            "success": true, "validator": validator,
                            "slashed": slashed.to_string(),
                            "remaining_stake": remaining.to_string(),
                            "status": "suspended",
                            "evidence_id": evidence_id,
                            "asset": asset,
                            "deviation_pct": deviation,
                            "height": height,
                        }),
                    )
                }
                Err(e) => err(e),
            }
        }
        "validator/unsuspend" => {
            let operator = match body.get("operator").and_then(|v| v.as_str()) {
                Some(o) if !o.trim().is_empty() => o.trim().to_string(),
                _ => return err("missing operator field".to_string()),
            };
            if op.signer != operator {
                return (
                    403,
                    serde_json::json!({"error": format!(
                        "signer {} does not match operator {}",
                        op.signer, operator
                    )}),
                );
            }
            // Deterministic execution-time role re-check (admission
            // already checked; a proposer cannot smuggle this op).
            if let Err(e) = auth::require_operator(Some(&operator)) {
                return (403, serde_json::json!({"error": e}));
            }
            let cooldown = unsuspend_cooldown_blocks();
            match state
                .validator_unsuspend_apply(&validator, height, cooldown, min_validator_stake())
                .await
            {
                Ok((stake, suspended_at)) => (
                    200,
                    serde_json::json!({
                        "success": true, "validator": validator,
                        "operator": operator,
                        "stake": stake.to_string(),
                        "status": "active",
                        "effective": "next_epoch",
                        "suspended_at_height": suspended_at,
                        "cooldown_blocks": cooldown,
                        "height": height,
                    }),
                ),
                Err(e) => err(e),
            }
        }
        "validator/unjail" => {
            if op.signer != validator {
                return (
                    403,
                    serde_json::json!({"error": format!(
                        "signer {} does not match validator {}",
                        op.signer, validator
                    )}),
                );
            }
            let cooldown = unjail_cooldown_blocks();
            match state
                .validator_unjail_apply(&validator, height, cooldown, min_validator_stake())
                .await
            {
                Ok((stake, jailed_at)) => (
                    200,
                    serde_json::json!({
                        "success": true,
                        "validator": validator,
                        "stake": stake.to_string(),
                        "jailed": false,
                        "effective": "next_epoch",
                        "jailed_at_height": jailed_at,
                        "cooldown_blocks": cooldown,
                        "height": height,
                    }),
                ),
                Err(e) => err(e),
            }
        }
        _ => (
            404,
            serde_json::json!({"error": format!("unknown validator endpoint {}", path)}),
        ),
    }
}

/// Restores in-memory module handler state from persisted snapshots
/// after a rollback. The RPC server owns those services, so it must
/// wire this hook: given the pre-execution `module_state` rows,
/// reload each service from the DB (which, post-rollback, holds
/// exactly the pre-execution snapshots). Without it, DB state rolls
/// back but in-memory handler state (token/dex/... shadow ledgers)
/// would keep speculative effects — logged loudly wherever that
/// matters. On commit no hook is needed (in-memory state is the
/// committed state); on crash the process restarts and reloads
/// from the DB, which never saw the uncommitted transaction.
pub type ModuleRestoreHook = Arc<
    dyn Fn(
            Vec<(String, serde_json::Value)>,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// Serializes speculative execution and block apply (the
/// deterministic execution clock and the ambient block transaction
/// are process-global, so executions must not interleave).
static EXECUTION_LOCK: Mutex<()> = Mutex::const_new(());

pub async fn execution_guard() -> tokio::sync::MutexGuard<'static, ()> {
    EXECUTION_LOCK.lock().await
}

/// Phase 6: guard for LOCAL-ONLY mutations (dev faucet, wasm/zkvm
/// local execution, mining-mode module execution, and
/// the RPC server's persist-module-states-after-request for
/// non-internal requests). It is the same lock as
/// [`execution_guard`]: while a block apply/speculation holds it, a
/// local mutation waits instead of joining the ambient block
/// transaction (where a rollback would silently undo a mutation
/// the client was told succeeded, and a commit would smuggle a
/// non-replicated effect into the block). The RPC server must hold
/// this only around the actual local mutation — never across the
/// replicated-op admission wait for a receipt (that would deadlock
/// against the producer applying the block), and never for internal
/// loopback dispatch (that IS the block execution). External reads
/// that need strict isolation from speculative state may take it
/// too; without it they can briefly observe uncommitted speculative
/// in-memory/DB state, as in phase 5.
pub async fn local_mutation_guard() -> tokio::sync::MutexGuard<'static, ()> {
    EXECUTION_LOCK.lock().await
}

/// Short non-queuing committed read guard. Background watchers and
/// receipt waiters must never join an ambient speculative transaction.
pub fn try_committed_read_guard() -> Option<tokio::sync::MutexGuard<'static, ()>> {
    EXECUTION_LOCK.try_lock().ok()
}

/// Whether a proposal's committed post-state hash matches the hash
/// this node computed by speculative execution. Empty committed hash
/// (legacy proposal) is not a match — callers decide whether to
/// accept legacy proposals; phase 5 proposers always commit.
pub fn post_state_hash_matches(committed: &str, computed: &str) -> bool {
    !committed.is_empty() && committed == computed
}

/// Test-only failure injection for atomic-apply acceptance:
/// `NUSA_FAIL_APPLY_AT=after_ops` (or `after_block_insert`) makes
/// execution fail at that point, proving transaction rollback
/// leaves no partial state. Default off; never set in production.
pub fn fail_point(point: &str) -> Result<(), String> {
    match std::env::var("NUSA_FAIL_APPLY_AT") {
        Ok(v) if v.trim() == point => Err(format!(
            "injected apply failure at {} (NUSA_FAIL_APPLY_AT, test-only)",
            point
        )),
        _ => Ok(()),
    }
}

/// Which kind of execution is running (for crash/pause hooks and
/// timing logs). Set by [`with_block_tx`]/[`speculative_execute`]
/// while the execution guard is held; 0 = none, 1 = apply,
/// 2 = speculative.
static EXECUTION_KIND: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxKind {
    Apply,
    Speculative,
}

fn set_execution_kind(kind: Option<TxKind>) {
    EXECUTION_KIND.store(
        match kind {
            None => 0,
            Some(TxKind::Apply) => 1,
            Some(TxKind::Speculative) => 2,
        },
        Ordering::SeqCst,
    );
}

struct ExecutionKindGuard;

impl ExecutionKindGuard {
    fn enter(kind: TxKind) -> Self {
        set_execution_kind(Some(kind));
        Self
    }
}

impl Drop for ExecutionKindGuard {
    fn drop(&mut self) {
        set_execution_kind(None);
    }
}

struct ExecutionClockGuard;

impl ExecutionClockGuard {
    fn enter(ts: i64, height: u64) -> Self {
        set_execution_time(Some(ts));
        set_execution_height(Some(height));
        Self
    }
}

impl Drop for ExecutionClockGuard {
    fn drop(&mut self) {
        set_execution_time(None);
        set_execution_height(None);
    }
}

fn current_execution_kind() -> Option<TxKind> {
    match EXECUTION_KIND.load(Ordering::SeqCst) {
        1 => Some(TxKind::Apply),
        2 => Some(TxKind::Speculative),
        _ => None,
    }
}

/// Pure matcher for the crash/pause hooks (unit-tested without
/// touching process env): env value is a comma-separated point
/// list, e.g. `after_ops` or `after_block_insert,before_commit`.
fn hook_point_matches(env_value: Option<&str>, point: &str) -> bool {
    env_value
        .map(|v| v.split(',').any(|p| p.trim() == point))
        .unwrap_or(false)
}

/// Test-only crash/pause injection, default off. Points:
/// `after_ops` (txs+ops executed, before post-state hash),
/// `after_block_insert` (block row inserted in the tx, before
/// txs/payload/receipts), `before_commit`, `after_commit`
/// (apply only; block fully committed, before mempool/receipt
/// notification).
///
/// - `NUSA_CRASH_APPLY_AT=<point>` / `NUSA_CRASH_SPECULATIVE_AT=
///   <point>`: abort the process at that point (no destructors, DB
///   connection drops — equivalent to kill -9 for transaction
///   purposes). Acceptance: start a node with the env set, let it
///   apply/speculate a block with module ops, it dies mid-apply;
///   restart WITHOUT the env and verify tip/state hash/balances/
///   receipts show the full block (`after_commit`) or none of it
///   (any earlier point), pending ops recover, and the node
///   reconverges with peers.
/// - `NUSA_PAUSE_APPLY_AT=<point>` + `NUSA_PAUSE_APPLY_MS=<ms>`:
///   sleep at the point so acceptance can kill -9 externally
///   mid-apply instead. Same for `NUSA_PAUSE_SPECULATIVE_AT`.
pub async fn crash_point(point: &str) {
    let kind = current_execution_kind();
    let (crash_env, pause_env) = match kind {
        Some(TxKind::Apply) => ("NUSA_CRASH_APPLY_AT", "NUSA_PAUSE_APPLY_AT"),
        Some(TxKind::Speculative) => ("NUSA_CRASH_SPECULATIVE_AT", "NUSA_PAUSE_SPECULATIVE_AT"),
        None => return,
    };
    if hook_point_matches(std::env::var(pause_env).ok().as_deref(), point) {
        let ms: u64 = std::env::var("NUSA_PAUSE_APPLY_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(5_000);
        eprintln!(
            "🧪 {}={} : pausing {}ms inside {:?} (test-only; kill -9 now to simulate crash)",
            pause_env, point, ms, kind
        );
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    if hook_point_matches(std::env::var(crash_env).ok().as_deref(), point) {
        eprintln!(
            "🧪 {}={} : aborting process inside {:?} before commit completes (test-only crash injection)",
            crash_env, point, kind
        );
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        std::process::abort();
    }
}

/// Outcome of executing one block's txs + module ops.
pub struct BlockExecution {
    pub tx_receipts: Vec<crate::core::NusaTxReceipt>,
    pub module_receipts: Vec<ModuleReceipt>,
    pub post_state_hash: String,
}

/// Execute a block's effects in deterministic order: matured
/// unbonding releases, native txs, then module ops. Does NOT insert
/// the block row / tx rows / payload / receipts — the caller does
/// that inside the same ambient transaction (see [`with_block_tx`]).
/// `dispatch` may be `None` only when there are no non-validator ops.
pub async fn execute_block_effects(
    state: &WorldState,
    dispatch: Option<&ModuleDispatch>,
    txs: &[crate::core::NusaTxV1],
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
) -> Result<BlockExecution, String> {
    execute_block_effects_with_context(
        state,
        dispatch,
        txs,
        ops,
        height,
        block_timestamp,
        None,
        None,
    )
    .await
}

/// Deterministic block execution with optional proposer economics (block reward
/// 98%/2% + tx fee split 30% UBI / deflation burn) and deterministic parent
/// commit liveness tracking (`last_commit_signers` for `height - 1`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_block_effects_with_context(
    state: &WorldState,
    dispatch: Option<&ModuleDispatch>,
    txs: &[crate::core::NusaTxV1],
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
    proposer: Option<&str>,
    last_commit_liveness: Option<(&[String], &std::collections::HashSet<String>)>,
) -> Result<BlockExecution, String> {
    execute_block_effects_with_context_and_hook(
        state,
        dispatch,
        None,
        txs,
        ops,
        height,
        block_timestamp,
        proposer,
        last_commit_liveness,
    )
    .await
}

/// [`execute_block_effects_with_context`] with the in-memory
/// module restore hook wired for batch-23 per-op savepoint
/// rollback (production apply/speculation pass it; the hookless
/// wrapper remains for tests/bench).
#[allow(clippy::too_many_arguments)]
pub async fn execute_block_effects_with_context_and_hook(
    state: &WorldState,
    dispatch: Option<&ModuleDispatch>,
    hook: Option<&ModuleRestoreHook>,
    txs: &[crate::core::NusaTxV1],
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
    proposer: Option<&str>,
    last_commit_liveness: Option<(&[String], &std::collections::HashSet<String>)>,
) -> Result<BlockExecution, String> {
    // Reject a block whose aggregate declared EVM gas exceeds the
    // consensus resource budget before unbonding or any other effects.
    crate::core::nusa_tx::validate_evm_block_gas(txs)?;
    // Batch 7: native txs execute through the configured executor
    // mode (NUSA_EXECUTOR_MODE, default sequential). All modes are
    // sequential-equivalent except `extreme` (rejects invalid
    // signatures); see core::executor docs. Receipt order = tx order.
    let executor = crate::core::TransactionExecutor::new(Arc::new(state.clone()));
    state.process_unbonding(height).await?;
    let tx_receipts = executor
        .execute_batch_at(txs.to_vec(), height, block_timestamp)
        .await;
    let mut total_tx_fees: u128 = 0;
    for (tx, receipt) in txs.iter().zip(tx_receipts.iter()) {
        // Batch 73: reverted EVM txs also charged their fee;
        // distribute exactly what was debited.
        if receipt.fee_charged {
            total_tx_fees = total_tx_fees.saturating_add(tx.fee);
        }
    }
    let module_receipts = if ops.is_empty() {
        Vec::new()
    } else {
        match dispatch {
            Some(dispatch) => {
                execute_module_ops_with_hook(state, dispatch, hook, ops, height, block_timestamp)
                    .await?
            }
            None => {
                // Validator-only ops need no loopback dispatch; give
                // execute_module_ops a dispatch that errors if used.
                if ops.iter().all(|op| is_core_path(&op.path)) {
                    let unreachable: ModuleDispatch = Arc::new(|op, _ts| {
                        Box::pin(async move { Err(format!("no dispatch wired for {}", op.path)) })
                    });
                    execute_module_ops_with_hook(
                        state,
                        &unreachable,
                        hook,
                        ops,
                        height,
                        block_timestamp,
                    )
                    .await?
                } else {
                    return Err(
                        "module dispatch not wired; cannot execute block with module ops"
                            .to_string(),
                    );
                }
            }
        }
    };
    if let Some((active_prev, signers_prev)) = last_commit_liveness {
        if height > 1 && !active_prev.is_empty() && !signers_prev.is_empty() {
            let newly_jailed = state
                .record_block_liveness(
                    active_prev,
                    signers_prev,
                    height - 1,
                    crate::core::state::liveness_window_blocks(),
                    crate::core::state::liveness_max_missed_pct(),
                )
                .await?;
            for jailed_val in newly_jailed {
                println!(
                    "⛓️‍💥 Auto-jailed validator {} at h{} for downtime (> {}% missed blocks)",
                    jailed_val,
                    height - 1,
                    crate::core::state::liveness_max_missed_pct()
                );
            }
        }
    }
    if let Some(prop) = proposer {
        if height > 0 && !prop.trim().is_empty() {
            state
                .apply_block_economics(height, block_timestamp, prop, total_tx_fees)
                .await?;
        }
    }
    fail_point("after_ops")?;
    crash_point("after_ops").await;
    // Read inside the ambient transaction: sees this block's
    // uncommitted effects, which is exactly the post-state.
    let post_state_hash = state.module_state_hash().await?;
    Ok(BlockExecution {
        tx_receipts,
        module_receipts,
        post_state_hash,
    })
}

/// Reload in-memory module handler state after a transaction
/// rollback. The DB already holds the pre-execution snapshots
/// (the transaction never committed), so the hook reloads from
/// there; `pre_module_states` is passed for hooks that restore
/// from values instead. Only needed when non-validator ops ran
/// (native txs / validator ops touch no in-memory service).
async fn reload_hook_after_rollback(
    pre_module_states: Vec<(String, serde_json::Value)>,
    hook: Option<&ModuleRestoreHook>,
    ops: &[ModuleOp],
) -> Result<(), String> {
    let needs_hook = ops.iter().any(|op| !is_core_path(&op.path));
    if needs_hook {
        match hook {
            Some(hook) => hook(pre_module_states).await?,
            None => eprintln!(
                "⛔ Module restore hook not wired: DB transaction rolled back but \
                 in-memory module handler state may keep speculative effects. \
                 RPC server must call set_module_state_restore_hook."
            ),
        }
    }
    Ok(())
}

fn log_apply_timing(kind: TxKind, ops: usize, started: std::time::Instant, outcome: &str) {
    if std::env::var("NUSA_LOG_APPLY_TIMING")
        .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        eprintln!(
            "⏱️ block_tx kind={:?} ops={} outcome={} elapsed_ms={:.3}",
            kind,
            ops,
            outcome,
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
}

/// Phase 6 atomic block execution: run `f` inside ONE ambient
/// Postgres transaction (see `WorldState::begin_ambient_tx`).
/// Everything `f` and loopback-dispatched module handlers write
/// through WorldState — block row, tx rows, payload, receipts +
/// pending removal, balances, module snapshots, auth nonces,
/// stakes/unbonding/epochs — commits together on success and
/// rolls back together on any error, including the test-only
/// `NUSA_FAIL_APPLY_AT` injection. A crash (kill -9/abort, see
/// [`crash_point`]) before commit leaves none of it; after commit,
/// all of it. Speculative execution is the same transaction
/// always rolled back, so post-state-hash voting leaks no writes.
///
/// On rollback, in-memory module handler state is reloaded via
/// `hook` (DB holds pre-execution snapshots). On commit, in-memory
/// state already matches the committed snapshots (dispatch
/// persists them inside the transaction before responding).
///
/// Caller must hold [`execution_guard`]. Known non-atomic edges:
/// handler raw `pool()` queries (governance, pending migration to
/// `WorldState::with_db_unit`), and local-only mutations that do
/// not take [`local_mutation_guard`].
pub async fn with_block_tx<T, F, Fut>(
    state: &WorldState,
    hook: Option<&ModuleRestoreHook>,
    ops: &[ModuleOp],
    kind: TxKind,
    f: F,
) -> Result<T, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    with_tx_mode(state, hook, ops, kind, true, f).await
}

/// `commit_on_ok=false` is speculative execution: same transaction,
/// always rolled back, outcome still returned.
async fn with_tx_mode<T, F, Fut>(
    state: &WorldState,
    hook: Option<&ModuleRestoreHook>,
    ops: &[ModuleOp],
    kind: TxKind,
    commit_on_ok: bool,
    f: F,
) -> Result<T, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let started = std::time::Instant::now();
    // Pre-execution snapshots for the reload hook, read before the
    // transaction opens (committed state).
    let pre_module_states = state.load_all_module_states().await?;
    let tx_guard = state.begin_ambient_tx_guard().await?;
    let kind_guard = ExecutionKindGuard::enter(kind);
    let result = f().await;
    let outcome = match result {
        Ok(value) if !commit_on_ok => {
            drop(kind_guard);
            let rollback = tx_guard.rollback().await;
            log_apply_timing(kind, ops.len(), started, "speculative_rolled_back");
            // Always invoke the restore hook even if DB rollback errored so
            // in-memory module handlers never retain dirty speculative state.
            let hook_res = reload_hook_after_rollback(pre_module_states, hook, ops).await;
            match (rollback, hook_res) {
                (Ok(()), Ok(())) => Ok(value),
                (Err(rb_err), Ok(())) => Err(format!("speculative rollback failed: {}", rb_err)),
                (Ok(()), Err(hk_err)) => {
                    Err(format!("speculative in-memory reload failed: {}", hk_err))
                }
                (Err(rb_err), Err(hk_err)) => Err(format!(
                    "speculative rollback failed: {} (additionally in-memory reload failed: {})",
                    rb_err, hk_err
                )),
            }
        }
        Ok(value) => {
            crash_point("before_commit").await;
            match tx_guard.commit().await {
                Ok(()) => {
                    crash_point("after_commit").await;
                    drop(kind_guard);
                    log_apply_timing(kind, ops.len(), started, "committed");
                    Ok(value)
                }
                Err(e) => {
                    // Ambiguous: commit may have landed. Resync
                    // in-memory state from the DB either way; the
                    // caller re-checks the tip before retrying
                    // (apply is idempotent by height).
                    drop(kind_guard);
                    let _ = reload_hook_after_rollback(pre_module_states, hook, ops).await;
                    log_apply_timing(kind, ops.len(), started, "commit_error");
                    Err(e)
                }
            }
        }
        Err(e) => {
            drop(kind_guard);
            let rollback = tx_guard.rollback().await;
            log_apply_timing(kind, ops.len(), started, "rolled_back");
            // Always invoke restore hook even if rollback returned an error.
            let hook_res = reload_hook_after_rollback(pre_module_states, hook, ops).await;
            match (rollback, hook_res) {
                (Ok(()), Ok(())) => Err(e),
                (Ok(()), Err(hk_err)) => Err(format!(
                    "{} (additionally in-memory reload failed: {})",
                    e, hk_err
                )),
                (Err(rb_err), Ok(())) => Err(format!(
                    "{} (additionally transaction rollback failed: {})",
                    e, rb_err
                )),
                (Err(rb_err), Err(hk_err)) => Err(format!(
                    "{} (additionally transaction rollback failed: {}; in-memory reload failed: {})",
                    e, rb_err, hk_err
                )),
            }
        }
    };
    outcome
}

/// Speculatively execute txs+ops inside an ambient transaction,
/// compute the post-execution state hash, then always roll back
/// (DB transaction + in-memory module services via the restore
/// hook): speculation leaves no writes, even on crash (the
/// uncommitted transaction dies with the connection). Used by the
/// proposer to commit the post-state hash and by validators to
/// verify it before prevoting. Caller must hold
/// [`execution_guard`].
pub async fn speculative_execute(
    state: &WorldState,
    dispatch: Option<&ModuleDispatch>,
    hook: Option<&ModuleRestoreHook>,
    txs: &[crate::core::NusaTxV1],
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
) -> Result<BlockExecution, String> {
    speculative_execute_with_context(
        state,
        dispatch,
        hook,
        txs,
        ops,
        height,
        block_timestamp,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn speculative_execute_with_context(
    state: &WorldState,
    dispatch: Option<&ModuleDispatch>,
    hook: Option<&ModuleRestoreHook>,
    txs: &[crate::core::NusaTxV1],
    ops: &[ModuleOp],
    height: u64,
    block_timestamp: i64,
    proposer: Option<&str>,
    last_commit_liveness: Option<(&[String], &std::collections::HashSet<String>)>,
) -> Result<BlockExecution, String> {
    with_tx_mode(state, hook, ops, TxKind::Speculative, false, || async {
        execute_block_effects_with_context_and_hook(
            state,
            dispatch,
            hook,
            txs,
            ops,
            height,
            block_timestamp,
            proposer,
            last_commit_liveness,
        )
        .await
    })
    .await
}

/// Legacy phase 5 name, kept for callers not yet migrated: now an
/// atomic apply transaction ([`with_block_tx`], TxKind::Apply),
/// not snapshot rollback.
pub async fn with_rollback<T, F, Fut>(
    state: &WorldState,
    hook: Option<&ModuleRestoreHook>,
    ops: &[ModuleOp],
    f: F,
) -> Result<T, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    with_block_tx(state, hook, ops, TxKind::Apply, f).await
}

// ---------------------------------------------------------------------
// Deterministic execution clock
// ---------------------------------------------------------------------

/// Module execution is serialized by the block-apply lock / producer lock,
/// so a process-global override is safe here; it is only set for the duration
/// of one op dispatch. Explicit `EXECUTION_TIME_SET` distinguishes a pinned
/// timestamp of `0` from unset.
static EXECUTION_TIME: AtomicI64 = AtomicI64::new(0);
static EXECUTION_TIME_SET: AtomicBool = AtomicBool::new(false);
// Batch 44: height is u64; the old AtomicI64 cast wrapped
// heights above i64::MAX to negative, so deterministic height
// silently read as unset and handlers fell back to latest_block
// (divergent execution). Same SET-flag pattern as EXECUTION_TIME.
static EXECUTION_HEIGHT: AtomicU64 = AtomicU64::new(0);
static EXECUTION_HEIGHT_SET: AtomicBool = AtomicBool::new(false);

pub fn set_execution_time(ts: Option<i64>) {
    match ts {
        Some(t) => {
            EXECUTION_TIME.store(t, Ordering::SeqCst);
            EXECUTION_TIME_SET.store(true, Ordering::SeqCst);
        }
        None => {
            EXECUTION_TIME_SET.store(false, Ordering::SeqCst);
            EXECUTION_TIME.store(0, Ordering::SeqCst);
        }
    }
}

pub fn set_execution_height(height: Option<u64>) {
    match height {
        Some(h) => {
            EXECUTION_HEIGHT.store(h, Ordering::SeqCst);
            EXECUTION_HEIGHT_SET.store(true, Ordering::SeqCst);
        }
        None => {
            EXECUTION_HEIGHT_SET.store(false, Ordering::SeqCst);
            EXECUTION_HEIGHT.store(0, Ordering::SeqCst);
        }
    }
}

/// Deterministic block height while a module op executes; `None`
/// outside replicated op execution (callers fall back to `latest_block`).
pub fn deterministic_block_height() -> Option<u64> {
    if EXECUTION_HEIGHT_SET.load(Ordering::SeqCst) {
        Some(EXECUTION_HEIGHT.load(Ordering::SeqCst))
    } else {
        None
    }
}

/// Current time for module handlers: the block timestamp while a
/// module op executes, wall clock otherwise.
/// Pinned block timestamp during module execution, if any
/// (batch 57: lending accrual clock must never fall back to
/// wall clock, unlike `deterministic_now_secs`).
pub fn deterministic_execution_time() -> Option<i64> {
    if EXECUTION_TIME_SET.load(Ordering::SeqCst) {
        Some(EXECUTION_TIME.load(Ordering::SeqCst))
    } else {
        None
    }
}

pub fn deterministic_now_secs() -> i64 {
    if EXECUTION_TIME_SET.load(Ordering::SeqCst) {
        EXECUTION_TIME.load(Ordering::SeqCst)
    } else {
        chrono::Utc::now().timestamp()
    }
}

// ---------------------------------------------------------------------
// Canonical state hash
// ---------------------------------------------------------------------

/// Canonical JSON encoding: object keys sorted, arrays in order,
/// floats by exact bit pattern, strings JSON-escaped. Two states
/// hash equal iff their canonical encodings are byte-identical.
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// Perf (20 Dec): write a JSON string literal directly into `out`
/// instead of allocating via serde_json::to_string per string/key.
/// Escaping is byte-identical to serde_json (quote, backslash,
/// \b \t \n \f \r, other control chars as \u00xx lowercase);
/// unit-tested against serde_json below. Hash input unchanged.
fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            use std::fmt::Write as _;
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{}", i);
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{}", u);
            } else if let Some(f) = n.as_f64() {
                // Exact bits: 1.0 and 1 hash differently only if the
                // stored JSON really differed in kind; snapshots are
                // produced by the same code on every node, and the
                // hash is computed from the persisted JSONB form.
                let _ = write!(out, "f{:016x}", f.to_bits());
            } else {
                let _ = write!(out, "{}", n);
            }
        }
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // serde_json's default Map is a BTreeMap (keys already
            // sorted); only collect+sort if that ever changes.
            out.push('{');
            if map.keys().is_sorted() {
                for (i, (key, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    write_canonical(v, out);
                }
            } else {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (i, key) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(key, out);
                    out.push(':');
                    write_canonical(&map[*key], out);
                }
            }
            out.push('}');
        }
    }
}

/// Module state hash over persisted snapshots + governance + accounts.
/// Inputs must already be sorted by the caller (module name, account
/// address); governance is a canonical JSON value built by
/// `WorldState::module_state_hash`.
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn signed_op(path: &str, body: &str, nonce: u64, ts: i64) -> ModuleOp {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let headers: HashMap<String, String> =
            auth::sign_request(&key, "POST", path, body.as_bytes(), nonce, ts)
                .into_iter()
                .collect();
        ModuleOp {
            path: path.to_string(),
            query: String::new(),
            body: body.to_string(),
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            nonce,
            timestamp: ts,
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: headers.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: headers.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        }
    }

    fn signed_op_with_key(
        key: &SigningKey,
        path: &str,
        body: &str,
        nonce: u64,
        ts: i64,
    ) -> ModuleOp {
        let headers: HashMap<String, String> =
            auth::sign_request(key, "POST", path, body.as_bytes(), nonce, ts)
                .into_iter()
                .collect();
        ModuleOp {
            path: path.to_string(),
            query: String::new(),
            body: body.to_string(),
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            nonce,
            timestamp: ts,
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: headers.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: headers.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        }
    }

    fn addr_of(key: &SigningKey) -> String {
        crate::core::NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes())
    }

    #[test]
    fn op_id_is_deterministic_and_field_sensitive() {
        let a = signed_op("/token/create", "{}", 1, 100);
        let b = signed_op("/token/create", "{}", 1, 100);
        assert_eq!(a.id(), b.id());
        // Encode/decode round trip preserves id.
        let decoded: ModuleOp = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(decoded.id(), a.id());
        // Any field change changes the id.
        let mut c = a.clone();
        c.nonce = 2;
        assert_ne!(c.id(), a.id());
        let mut d = a.clone();
        d.body = "{\"x\":1}".to_string();
        assert_ne!(d.id(), a.id());
    }

    #[test]
    fn verify_window_vs_replay() {
        let op = signed_op("/token/create", "{}", 1, 1_000);
        // Fresh admission inside window ok, outside rejected.
        assert!(op.verify(Some((1_100, 300))).is_ok());
        assert!(op.verify(Some((9_999, 300))).is_err());
        // Finalized-log replay ignores age but not tampering.
        assert!(op.verify(None).is_ok());
        let mut tampered = op.clone();
        tampered.body = "{\"evil\":true}".to_string();
        assert!(tampered.verify(None).is_err());
    }

    #[test]
    fn verify_actor_binding() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let me = crate::core::NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes());
        let body = format!("{{\"from\":\"{}\",\"to\":\"nusa1x\",\"amount\":1}}", me);
        assert!(signed_op("/token/transfer", &body, 1, 100)
            .verify(None)
            .is_ok());
        let other = "{\"from\":\"nusa1someoneelse\",\"to\":\"nusa1x\",\"amount\":1}";
        assert!(signed_op("/token/transfer", other, 1, 100)
            .verify(None)
            .is_err());
    }

    #[test]
    fn replicated_path_scope() {
        for p in [
            "/token/create",
            "/nft/mint",
            "/marketplace/buy",
            "/dex/swap",
            "/lending/borrow",
            "/stablecoin/mint",
            "/bridge/lock",
            "/governance/vote",
            "/rollups/bridge/deposit",
            "/gamefi/player/register",
            "/oracle/price/submit",
            "/validator/stake",
            "/validator/unstake",
            "/validator/slash",
            "/validator/slash-oracle",
            "/validator/unsuspend",
            "/shielded/deposit",
            "/shielded/withdraw",
            "/wasm/deploy",
            "/wasm/execute",
        ] {
            assert!(is_replicated_path(p), "{p}");
        }
        for p in [
            "/wasm/call",
            "/wasm/contracts",
            "/v1/wasm/deploy",
            "/v1/wasm/execute",
            "/v1/contract/call",
            "/privacy/tx/create",
            "/zkvm/execute",
            "/bridge/fee/estimate",
            "/health",
            "/",
        ] {
            assert!(!is_replicated_path(p), "{p}");
        }
    }

    #[test]
    fn canonical_json_sorts_keys() {
        let a = json!({"b": 1, "a": {"d": [1, 2], "c": "x"}});
        let b = json!({"a": {"c": "x", "d": [1, 2]}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        // Array order still matters.
        let c = json!({"a": {"c": "x", "d": [2, 1]}, "b": 1});
        assert_ne!(canonical_json(&a), canonical_json(&c));
    }

    #[tokio::test]
    async fn receipt_wait_does_not_publish_a_rolled_back_receipt() {
        let state = Arc::new(WorldState::new_in_memory());
        let pool = ModuleMempool::new();
        pool.attach_state(state.clone());
        let op = signed_op("/token/create", "{}", 5, 100);
        let op_id = op.id();
        let _guard = execution_guard().await;
        state.begin_ambient_tx().await.unwrap();
        let receipt = ModuleReceipt {
            op_id: op_id.clone(),
            height: 1,
            index: 0,
            success: true,
            http_status: 200,
            response: json!({"ok":true}),
        };
        state.persist_receipts(&[], &[receipt]).await.unwrap();
        assert!(pool
            .wait_receipt(&op_id, Duration::from_millis(20))
            .await
            .is_none());
        state.rollback_ambient_tx().await.unwrap();
        drop(_guard);
        assert!(pool.receipt(&op_id).await.is_none());
    }

    #[tokio::test]
    async fn mempool_dedupe_and_receipt_wait() {
        let pool = ModuleMempool::new();
        let op = signed_op("/token/create", "{}", 5, 100);
        assert!(matches!(pool.admit(op.clone()).await, AdmitOutcome::New));
        assert!(matches!(
            pool.admit(op.clone()).await,
            AdmitOutcome::AlreadyPending
        ));
        // Different op, same signer+nonce: conflict.
        let other = signed_op("/token/create", "{\"x\":1}", 5, 100);
        assert!(matches!(
            pool.admit(other).await,
            AdmitOutcome::NonceConflict
        ));
        let receipt = ModuleReceipt {
            op_id: op.id(),
            height: 3,
            index: 0,
            success: true,
            http_status: 200,
            response: json!({"ok": true}),
        };
        pool.record_finalized(std::slice::from_ref(&op), &[receipt])
            .await;
        assert_eq!(pool.size().await, 0);
        let waited = pool
            .wait_receipt(&op.id(), Duration::from_millis(50))
            .await
            .expect("receipt present");
        assert_eq!(waited.height, 3);
        assert!(matches!(
            pool.admit(op).await,
            AdmitOutcome::AlreadyFinalized(_)
        ));
    }

    #[tokio::test]
    async fn execute_dedupes_replayed_nonce() {
        let state = WorldState::new_in_memory();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls2 = calls.clone();
        let dispatch: ModuleDispatch = Arc::new(move |_op, _ts| {
            let calls = calls2.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((200, json!({"ok": true})))
            })
        });
        let op = signed_op("/token/create", "{}", 9, 100);
        // Same op twice in one block: handler runs once.
        let receipts = execute_module_ops(
            &state,
            &dispatch,
            &[op.clone(), op.clone()],
            1,
            chrono::Utc::now().timestamp(),
        )
        .await
        .unwrap();
        assert!(receipts[0].success);
        assert!(!receipts[1].success);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // And again in a later block (replay after finalization).
        let receipts =
            execute_module_ops(&state, &dispatch, &[op], 2, chrono::Utc::now().timestamp())
                .await
                .unwrap();
        assert!(!receipts[0].success);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn execute_failed_op_does_not_halt() {
        let state = WorldState::new_in_memory();
        let dispatch: ModuleDispatch = Arc::new(move |op, _ts| {
            Box::pin(async move {
                if op.body.contains("bad") {
                    Ok((200, json!({"error": "insufficient balance"})))
                } else {
                    Ok((200, json!({"ok": true})))
                }
            })
        });
        let bad = signed_op("/token/create", "{\"bad\":1}", 1, 100);
        let good = signed_op("/token/create", "{}", 2, 100);
        let receipts = execute_module_ops(
            &state,
            &dispatch,
            &[bad, good],
            1,
            chrono::Utc::now().timestamp(),
        )
        .await
        .unwrap();
        assert!(!receipts[0].success);
        assert!(receipts[1].success);
    }
    /// Batch 23: per-op savepoint atomicity. A handler that
    /// performs two transfers, writes a registry/nullifier
    /// snapshot and mutates in-memory registry state, then
    /// errors, leaves NOTHING behind; the nonce stays consumed
    /// so the same op cannot be retried into a double-pay, and
    /// a fresh-nonce retry pays exactly once.
    #[tokio::test]
    async fn batch23_failed_op_savepoint_rolls_back_all_effects_no_double_pay() {
        let state = WorldState::new_in_memory();
        state.create_account("alice".to_string(), 1_000).await;
        state.create_account("bob".to_string(), 0).await;
        state.create_account("carol".to_string(), 0).await;

        // In-memory registry shadow, restored via the hook from
        // post-rollback snapshots (production wiring shape).
        let registry = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let hook: ModuleRestoreHook = {
            let registry = registry.clone();
            Arc::new(move |snapshots| {
                let registry = registry.clone();
                Box::pin(async move {
                    let entries = snapshots
                        .iter()
                        .find(|(name, _)| name == "token")
                        .and_then(|(_, v)| v.get("registry"))
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    *registry.lock().unwrap() = entries;
                    Ok(())
                })
            })
        };

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dispatch: ModuleDispatch = {
            let state = state.clone();
            let registry = registry.clone();
            let calls = calls.clone();
            Arc::new(move |op, _ts| {
                let state = state.clone();
                let registry = registry.clone();
                let calls = calls.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    // Multi-transfer + nullifier/registry write,
                    // THEN error (the audit's double-pay shape).
                    state.transfer_balance("alice", "bob", 300).await.unwrap();
                    state.transfer_balance("alice", "carol", 200).await.unwrap();
                    state
                        .save_module_state("token", &json!({"registry": ["nullifier-1"]}))
                        .await
                        .unwrap();
                    registry.lock().unwrap().push("nullifier-1".to_string());
                    if op.body.contains("fail") {
                        Ok((
                            200,
                            json!({"success": false, "error": "boom after transfers"}),
                        ))
                    } else {
                        Ok((200, json!({"success": true})))
                    }
                })
            })
        };

        let failing = signed_op("/token/create", "{\"fail\":1}", 1, 100);
        let receipts = execute_module_ops_with_hook(
            &state,
            &dispatch,
            Some(&hook),
            std::slice::from_ref(&failing),
            1,
            100,
        )
        .await
        .unwrap();
        assert!(!receipts[0].success);
        // All effects rolled back: balances, snapshot, registry.
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        assert_eq!(state.get_balance("bob").await, Some(0));
        assert_eq!(state.get_balance("carol").await, Some(0));
        assert_eq!(state.load_module_state("token").await.unwrap(), None);
        assert!(
            registry.lock().unwrap().is_empty(),
            "in-memory registry restored"
        );
        // Nonce stays consumed (savepoint opened after claim).
        assert!(state.auth_nonce_claimed(&failing.signer, 1).await.unwrap());

        // Same-op retry: replay rejection, handler not re-run,
        // no double-pay.
        let receipts = execute_module_ops_with_hook(
            &state,
            &dispatch,
            Some(&hook),
            std::slice::from_ref(&failing),
            2,
            100,
        )
        .await
        .unwrap();
        assert!(!receipts[0].success);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.get_balance("bob").await, Some(0));

        // Fresh-nonce retry executes from rolled-back state and
        // pays exactly once.
        let retry = signed_op("/token/create", "{}", 2, 100);
        let receipts =
            execute_module_ops_with_hook(&state, &dispatch, Some(&hook), &[retry], 3, 100)
                .await
                .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(state.get_balance("alice").await, Some(500));
        assert_eq!(state.get_balance("bob").await, Some(300));
        assert_eq!(state.get_balance("carol").await, Some(200));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(json!({"registry": ["nullifier-1"]}))
        );
        assert_eq!(registry.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn speculative_execute_rolls_back_and_hash_mismatch_detected() {
        let state = WorldState::new_in_memory();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let me = crate::core::NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes());
        state.create_account(me.clone(), 10_000).await;
        let body = format!("{{\"validator\":\"{}\",\"amount\":4000}}", me);
        let op = signed_op("/validator/stake", &body, 1, 100);
        let hash_before = state.module_state_hash().await.unwrap();
        let _guard = execution_guard().await;
        let outcome =
            speculative_execute(&state, None, None, &[], std::slice::from_ref(&op), 1, 100)
                .await
                .unwrap();
        assert!(outcome.module_receipts[0].success);
        // Post hash differs from prev, and matches itself; a tampered
        // commitment does not match the computed hash.
        assert_ne!(outcome.post_state_hash, hash_before);
        assert!(post_state_hash_matches(
            &outcome.post_state_hash,
            &outcome.post_state_hash
        ));
        assert!(!post_state_hash_matches(
            "0xtampered",
            &outcome.post_state_hash
        ));
        assert!(!post_state_hash_matches("", &outcome.post_state_hash));
        // Full rollback: balance, stake, nonce claim, hash restored.
        assert_eq!(state.get_balance(&me).await, Some(10_000));
        assert!(state.list_validator_stakes().await.unwrap().is_empty());
        assert!(!state.auth_nonce_claimed(&me, 1).await.unwrap());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        // Real execution after speculation applies exactly once.
        let outcome = execute_block_effects(&state, None, &[], &[op], 1, 100)
            .await
            .unwrap();
        assert!(outcome.module_receipts[0].success);
        assert_eq!(state.get_balance(&me).await, Some(6_000));
        assert_eq!(
            state.get_validator_stake(&me).await.unwrap().unwrap().stake,
            4_000
        );
    }

    #[tokio::test]
    async fn with_rollback_injected_failure_then_successful_reapply() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 1000).await;
        let hash_before = state.module_state_hash().await.unwrap();
        let _guard = execution_guard().await;
        // Simulate mid-apply failure after mutating balance, module
        // state, nonce and inserting a block.
        let failed: Result<(), String> = with_rollback(&state, None, &[], || async {
            state.set_balance("nusa1alice", 1).await;
            state
                .save_module_state("token", &json!({"evil": true}))
                .await?;
            state.claim_auth_nonce("nusa1alice", 9).await?;
            state
                .insert_block(
                    1,
                    "0xpartial",
                    &crate::core::state::genesis_block_hash(),
                    10,
                    0,
                )
                .await?;
            Err("injected mid-apply failure".to_string())
        })
        .await;
        assert!(failed.is_err());
        // No partial state survives.
        assert_eq!(state.get_balance("nusa1alice").await, Some(1000));
        assert!(state.load_module_state("token").await.unwrap().is_none());
        assert!(!state.auth_nonce_claimed("nusa1alice", 9).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        // Successful re-apply of the same block works.
        let ok: Result<(), String> = with_rollback(&state, None, &[], || async {
            state.set_balance("nusa1alice", 900).await;
            state
                .insert_block(
                    1,
                    "0xpartial",
                    &crate::core::state::genesis_block_hash(),
                    10,
                    0,
                )
                .await
        })
        .await;
        assert!(ok.is_ok());
        assert_eq!(state.latest_block().await.unwrap().height, 1);
        assert_eq!(state.get_balance("nusa1alice").await, Some(900));
    }

    #[test]
    fn crash_hook_point_matching() {
        assert!(hook_point_matches(Some("after_ops"), "after_ops"));
        assert!(hook_point_matches(
            Some("after_block_insert, before_commit"),
            "before_commit"
        ));
        assert!(!hook_point_matches(Some("after_ops"), "before_commit"));
        assert!(!hook_point_matches(Some(""), "after_ops"));
        assert!(!hook_point_matches(None, "after_ops"));
    }

    #[tokio::test]
    async fn local_mutation_guard_serializes_with_execution() {
        let _exec = execution_guard().await;
        // Same lock: a local mutation cannot sneak into the block tx.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), local_mutation_guard())
                .await
                .is_err()
        );
        drop(_exec);
        let _local = tokio::time::timeout(Duration::from_millis(500), local_mutation_guard())
            .await
            .expect("local guard free after execution");
    }

    #[tokio::test]
    async fn speculative_dispatch_writes_leave_no_trace_and_hook_reloads() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 1000).await;
        state
            .save_module_state("token", &json!({"v": 1}))
            .await
            .unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        // Dispatch simulates a loopback handler: mutates balance +
        // module snapshot through WorldState.
        let dispatch_state = state.clone();
        let dispatch: ModuleDispatch = Arc::new(move |_op, _ts| {
            let st = dispatch_state.clone();
            Box::pin(async move {
                st.set_balance("nusa1alice", 1).await;
                st.save_module_state("token", &json!({"v": 2})).await?;
                Ok((200, json!({"ok": true})))
            })
        });
        let hook_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hook_calls2 = hook_calls.clone();
        let hook: ModuleRestoreHook = Arc::new(move |pre| {
            let calls = hook_calls2.clone();
            Box::pin(async move {
                calls.lock().unwrap().push(pre);
                Ok(())
            })
        });
        let op = signed_op("/token/create", "{}", 21, 100);
        let _guard = execution_guard().await;
        let outcome = speculative_execute(
            &state,
            Some(&dispatch),
            Some(&hook),
            &[],
            std::slice::from_ref(&op),
            1,
            100,
        )
        .await
        .unwrap();
        assert!(outcome.module_receipts[0].success);
        assert_ne!(outcome.post_state_hash, hash_before);
        // No writes leaked: balance, snapshot, nonce, hash restored,
        // and the in-memory reload hook ran with pre-state.
        assert_eq!(state.get_balance("nusa1alice").await, Some(1000));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(json!({"v": 1}))
        );
        assert!(!state.auth_nonce_claimed(&op.signer, 21).await.unwrap());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        let calls = hook_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0]
            .iter()
            .any(|(m, v)| m == "token" && *v == json!({"v": 1})));
    }

    #[tokio::test]
    async fn block_tx_transport_failure_rolls_back_then_reapply_succeeds() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 1000).await;
        let hash_before = state.module_state_hash().await.unwrap();
        let op = signed_op("/token/create", "{}", 31, 100);
        let _guard = execution_guard().await;
        // Handler mutates state, then dispatch transport fails:
        // whole block tx rolls back, nonce claim included.
        let dispatch_state = state.clone();
        let bad_dispatch: ModuleDispatch = Arc::new(move |_op, _ts| {
            let st = dispatch_state.clone();
            Box::pin(async move {
                st.set_balance("nusa1alice", 1).await;
                st.save_module_state("token", &json!({"evil": true}))
                    .await?;
                Err("loopback unreachable".to_string())
            })
        });
        let hook_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook_calls2 = hook_calls.clone();
        let hook: ModuleRestoreHook = Arc::new(move |_pre| {
            let calls = hook_calls2.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        });
        let ops = vec![op.clone()];
        let failed = with_block_tx(&state, Some(&hook), &ops, TxKind::Apply, || async {
            let outcome =
                execute_block_effects(&state, Some(&bad_dispatch), &[], &ops, 1, 100).await?;
            state
                .insert_block(
                    1,
                    "0xpartial",
                    &crate::core::state::genesis_block_hash(),
                    10,
                    0,
                )
                .await?;
            Ok::<_, String>(outcome)
        })
        .await;
        assert!(failed.is_err());
        assert_eq!(state.get_balance("nusa1alice").await, Some(1000));
        assert!(state.load_module_state("token").await.unwrap().is_none());
        assert!(!state.auth_nonce_claimed(&op.signer, 31).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        // Re-apply the same block with a working dispatch: succeeds
        // exactly once and commits block + effects together.
        let dispatch_state = state.clone();
        let good_dispatch: ModuleDispatch = Arc::new(move |_op, _ts| {
            let st = dispatch_state.clone();
            Box::pin(async move {
                st.set_balance("nusa1alice", 900).await;
                Ok((200, json!({"ok": true})))
            })
        });
        let applied = with_block_tx(&state, Some(&hook), &ops, TxKind::Apply, || async {
            let outcome =
                execute_block_effects(&state, Some(&good_dispatch), &[], &ops, 1, 100).await?;
            state
                .insert_block(
                    1,
                    "0xfull",
                    &crate::core::state::genesis_block_hash(),
                    10,
                    0,
                )
                .await?;
            state
                .persist_receipts(&ops, &outcome.module_receipts)
                .await?;
            Ok::<_, String>(outcome)
        })
        .await
        .unwrap();
        assert!(applied.module_receipts[0].success);
        assert_eq!(state.get_balance("nusa1alice").await, Some(900));
        assert_eq!(state.latest_block().await.unwrap().height, 1);
        assert!(state.load_receipt(&op.id()).await.unwrap().is_some());
        // No reload hook on commit.
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn validator_stake_unstake_slash_via_ops() {
        use ed25519_dalek::Signer as _;
        // Build signed vote evidence JSON matching bft::sign_vote
        // (phase "Prevote", payload nusa-bft-vote:v2 with chain_id).
        fn vote_json(
            key: &SigningKey,
            height: u64,
            round: u64,
            block_hash: &str,
        ) -> serde_json::Value {
            let chain_id = crate::core::nusa_tx::active_chain_id();
            let payload = format!(
                "nusa-bft-vote:v2\n{}\nprevote\n{}\n{}\n{}",
                chain_id, height, round, block_hash
            );
            serde_json::json!({
                "chain_id": chain_id,
                "phase": "Prevote",
                "height": height,
                "round": round,
                "block_hash": block_hash,
                "validator": crate::core::NusaTxV1::address_from_pubkey(
                    &key.verifying_key().to_bytes()
                ),
                "pubkey": format!("0x{}", hex::encode(key.verifying_key().to_bytes())),
                "signature": format!(
                    "0x{}",
                    hex::encode(key.sign(payload.as_bytes()).to_bytes())
                ),
            })
        }
        let state = WorldState::new_in_memory();
        // Accused validator key seed 1; reporter is seed 7 signer.
        let val_key = SigningKey::from_bytes(&[1u8; 32]);
        let validator =
            crate::core::NusaTxV1::address_from_pubkey(&val_key.verifying_key().to_bytes());
        state.create_account(validator.clone(), 10_000).await;
        let dispatch: ModuleDispatch = Arc::new(|_op, _ts| {
            Box::pin(async { Err("dispatch must not be used for validator ops".to_string()) })
        });
        // Stake signed by the validator itself (sign with val key).
        let stake_body = format!("{{\"validator\":\"{}\",\"amount\":4000}}", validator);
        let headers: HashMap<String, String> = auth::sign_request(
            &val_key,
            "POST",
            "/validator/stake",
            stake_body.as_bytes(),
            1,
            100,
        )
        .into_iter()
        .collect();
        let stake_op = ModuleOp {
            path: "/validator/stake".to_string(),
            query: String::new(),
            body: stake_body,
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            nonce: 1,
            timestamp: 100,
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        };
        let receipts = execute_module_ops(&state, &dispatch, &[stake_op], 1, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(state.get_balance(&validator).await, Some(6_000));
        // Stake by a different signer for the validator: rejected.
        let body = format!("{{\"validator\":\"{}\",\"amount\":100}}", validator);
        let forged = signed_op("/validator/stake", &body, 2, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[forged], 2, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success);
        // Slash with valid equivocation evidence (two prevotes).
        let a = vote_json(&val_key, 5, 0, "hashA");
        let b = vote_json(&val_key, 5, 0, "hashB");
        let slash_body = serde_json::json!({
            "validator": validator,
            "evidence": {"a": a, "b": b},
        })
        .to_string();
        let slash_op = signed_op("/validator/slash", &slash_body, 3, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[slash_op], 6, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        // Default SLASH_PERCENT=50 of 4000.
        assert_eq!(receipts[0].response["slashed"], "2000");
        let stake = state
            .get_validator_stake(&validator)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.stake, 2_000);
        assert_eq!(stake.status, "suspended");
        // Same evidence again (fresh nonce): rejected, no double slash.
        let slash_op2 = signed_op("/validator/slash", &slash_body, 4, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[slash_op2], 7, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success);
        assert_eq!(
            state
                .get_validator_stake(&validator)
                .await
                .unwrap()
                .unwrap()
                .stake,
            2_000
        );
        // Invalid evidence (identical hashes) rejected.
        let bad_body = serde_json::json!({
            "validator": validator,
            "evidence": {"a": a, "b": a},
        })
        .to_string();
        let bad_op = signed_op("/validator/slash", &bad_body, 5, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[bad_op], 8, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success);
    }

    #[tokio::test]
    async fn validator_unsuspend_via_op_operator_and_cooldown() {
        // Operator = seed 11, same env value bridge/gamefi tests
        // install (env is process-global).
        let operator_key = SigningKey::from_bytes(&[11u8; 32]);
        let operator = addr_of(&operator_key);
        let operator12 = addr_of(&SigningKey::from_bytes(&[12u8; 32]));
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", operator, operator12));
        std::env::set_var("UNSUSPEND_COOLDOWN_BLOCKS", "10");
        std::env::set_var("MIN_VALIDATOR_STAKE", "1000");
        let state = WorldState::new_in_memory();
        let val_key = SigningKey::from_bytes(&[2u8; 32]);
        let validator = addr_of(&val_key);
        state.create_account(validator.clone(), 10_000).await;
        let dispatch: ModuleDispatch = Arc::new(|_op, _ts| {
            Box::pin(async { Err("dispatch must not be used for validator ops".to_string()) })
        });
        let stake_body = format!("{{\"validator\":\"{}\",\"amount\":4000}}", validator);
        let op = signed_op_with_key(&val_key, "/validator/stake", &stake_body, 1, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 1, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        // Slash directly in state at height 20 (equivocation path
        // covered elsewhere): stake 2000, suspended.
        state
            .validator_slash_apply(&validator, 50, 20, "0xev-unsuspend")
            .await
            .unwrap();
        // Non-operator unsuspend: rejected at execution.
        let body = serde_json::json!({
            "validator": validator,
            "operator": addr_of(&SigningKey::from_bytes(&[7u8; 32])),
        })
        .to_string();
        let op = signed_op("/validator/unsuspend", &body, 2, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 31, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
        // Operator before cooldown (20+10 > 29): rejected.
        let body = serde_json::json!({
            "validator": validator,
            "operator": operator,
        })
        .to_string();
        let op = signed_op_with_key(&operator_key, "/validator/unsuspend", &body, 3, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 29, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
        // Operator at/after cooldown, stake 2000 >= min 1000: ok.
        let op = signed_op_with_key(&operator_key, "/validator/unsuspend", &body, 4, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 30, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(receipts[0].response["status"], "active");
        assert_eq!(receipts[0].response["effective"], "next_epoch");
        let stake = state
            .get_validator_stake(&validator)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "active");
        assert_eq!(stake.suspended_at_height, None);
    }

    #[tokio::test]
    async fn validator_slash_oracle_via_op() {
        std::env::set_var("ORACLE_MAX_DEVIATION_PCT", "10");
        std::env::set_var("ORACLE_DEVIATION_MIN_OBSERVATIONS", "2");
        let state = WorldState::new_in_memory();
        let oracle_key = SigningKey::from_bytes(&[3u8; 32]);
        let validator = addr_of(&oracle_key);
        state.create_account(validator.clone(), 10_000).await;
        state
            .validator_stake_apply(&validator, 4_000, 1)
            .await
            .unwrap();
        // Original deviant submission: price 3.0 vs median 2.0.
        let submit_body = serde_json::json!({
            "oracle": validator,
            "asset": "ZRAX",
            "price_usd": 3.0,
            "timestamp": 1000,
        })
        .to_string();
        let envelope_headers: HashMap<String, String> = auth::sign_request(
            &oracle_key,
            "POST",
            "/oracle/price",
            submit_body.as_bytes(),
            9,
            1000,
        )
        .into_iter()
        .collect();
        let material = format!(
            "nusa-oracle-deviation:v1:{}:ZRAX:{:016x}:{:016x}:1000",
            validator,
            3.0f64.to_bits(),
            2.0f64.to_bits()
        );
        let evidence_id = format!("0x{:x}", Sha256::digest(material.as_bytes()));
        let evidence = serde_json::json!({
            "evidence_id": evidence_id,
            "oracle": validator,
            "asset": "ZRAX",
            "submitted_price_usd": 3.0,
            "median_price_usd": 2.0,
            "deviation_pct": 50.0,
            "max_deviation_pct": 10.0,
            "observations": 2,
            "timestamp": 1000,
            "judged_at": 1001,
            "envelope": {
                "signer": envelope_headers[auth::HEADER_SIGNER],
                "pubkey": envelope_headers[auth::HEADER_PUBKEY],
                "nonce": 9,
                "timestamp": 1000,
                "signature": envelope_headers[auth::HEADER_SIGNATURE],
                "body": submit_body,
                "path": "/oracle/price",
            },
        });
        let dispatch: ModuleDispatch = Arc::new(|_op, _ts| {
            Box::pin(async { Err("dispatch must not be used for validator ops".to_string()) })
        });
        let reporter = addr_of(&SigningKey::from_bytes(&[7u8; 32]));
        let slash_body = serde_json::json!({
            "validator": validator,
            "reporter": reporter,
            "evidence": evidence,
        })
        .to_string();
        // Before the evidence is recorded in the oracle snapshot:
        // rejected (median not bound).
        let op = signed_op("/validator/slash-oracle", &slash_body, 1, 2000);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 10, 2000)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
        // Record evidence in replicated oracle snapshot, then slash.
        let mut recorded = evidence.clone();
        recorded.as_object_mut().unwrap().remove("envelope");
        state
            .save_module_state(
                "oracle",
                &serde_json::json!({
                    "v": 1,
                    "submissions": {},
                    "slash_evidence": [recorded],
                }),
            )
            .await
            .unwrap();
        let op = signed_op("/validator/slash-oracle", &slash_body, 2, 2000);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 11, 2000)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(receipts[0].response["slashed"], "2000");
        assert_eq!(receipts[0].response["evidence_id"], evidence_id);
        let stake = state
            .get_validator_stake(&validator)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "suspended");
        assert_eq!(stake.suspended_at_height, Some(11));
        // Replay same evidence: deduped.
        let op = signed_op("/validator/slash-oracle", &slash_body, 3, 2000);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 12, 2000)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
        // Tampered envelope body (price changed): signature fails.
        let mut tampered = evidence.clone();
        tampered["envelope"]["body"] = serde_json::json!(serde_json::json!({
            "oracle": validator, "asset": "ZRAX",
            "price_usd": 2.05, "timestamp": 1000,
        })
        .to_string());
        let tampered_body = serde_json::json!({
            "validator": validator,
            "reporter": reporter,
            "evidence": tampered,
        })
        .to_string();
        let op = signed_op("/validator/slash-oracle", &tampered_body, 4, 2000);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 13, 2000)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
    }

    #[tokio::test]
    async fn mempool_persistence_and_recovery() {
        let state = Arc::new(WorldState::new_in_memory());
        let pool = ModuleMempool::new();
        pool.attach_state(state.clone());
        let op = signed_op("/token/create", "{}", 11, 100);
        assert!(matches!(pool.admit(op.clone()).await, AdmitOutcome::New));
        // Persisted before ack: visible in DB pending.
        assert_eq!(state.load_pending_ops().await.unwrap().len(), 1);
        // Simulated restart: fresh mempool recovers the pending op.
        let pool2 = ModuleMempool::new();
        pool2.attach_state(state.clone());
        let recovered = pool2.recover_pending().await;
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id(), op.id());
        assert_eq!(pool2.size().await, 1);
        // Finalize: receipt persisted, pending deleted, receipt
        // queryable from a fresh mempool (post-restart).
        let receipt = ModuleReceipt {
            op_id: op.id(),
            height: 3,
            index: 0,
            success: true,
            http_status: 200,
            response: json!({"ok": true}),
        };
        pool2
            .record_finalized(std::slice::from_ref(&op), &[receipt])
            .await;
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        let pool3 = ModuleMempool::new();
        pool3.attach_state(state.clone());
        assert_eq!(pool3.receipt(&op.id()).await.unwrap().height, 3);
        assert!(pool3.recover_pending().await.is_empty());
        // Re-admitting the finalized op returns its receipt.
        assert!(matches!(
            pool3.admit(op).await,
            AdmitOutcome::AlreadyFinalized(_)
        ));
    }

    #[tokio::test]
    async fn module_op_rejects_raw_and_escaped_nul() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = ModuleMempool::new();
        mempool.attach_state(state.clone());
        let now = chrono::Utc::now().timestamp();

        // Raw NUL byte in body -> rejected by verify() and admit().
        let op_raw = signed_op("/token/create", "{\"name\":\"bad\0\"}", 101, now);
        assert!(op_raw.verify(Some((now, 300))).is_err());
        assert!(matches!(
            mempool.admit(op_raw).await,
            AdmitOutcome::Rejected(_)
        ));
        assert_eq!(mempool.size().await, 0);

        // JSON \u0000 escape in body -> rejected by verify() and admit().
        let op_json_nul = signed_op("/token/create", "{\"name\":\"bad\\u0000\"}", 102, now);
        assert!(op_json_nul.verify(Some((now, 300))).is_err());
        assert!(matches!(
            mempool.admit(op_json_nul).await,
            AdmitOutcome::Rejected(_)
        ));
        assert!(state.load_pending_ops().await.unwrap().is_empty());

        // Literal backslash-u-0000 text (not a NUL codepoint) -> allowed.
        let op_ok = signed_op("/token/create", "{\"name\":\"ok\\\\u0000\"}", 103, now);
        assert!(op_ok.verify(Some((now, 300))).is_ok());
        assert!(matches!(mempool.admit(op_ok).await, AdmitOutcome::New));
    }

    #[tokio::test]
    async fn with_block_tx_raii_guards_cleanup_on_panic_and_abort() {
        // The crash hooks and deterministic execution clock are process-wide
        // by design (a production node has one execution domain). Other unit
        // tests use separate in-memory WorldStates concurrently. Assert the
        // original process-global cleanup invariants in an isolated copy of
        // this exact test instead of racing unrelated executions.
        const ISOLATED: &str = "ZARAX_TEST_ISOLATED_BLOCK_RAII";
        if std::env::var_os(ISOLATED).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "core::module_log::tests::with_block_tx_raii_guards_cleanup_on_panic_and_abort",
                    "--exact",
                    "--test-threads=1",
                ])
                .env(ISOLATED, "1")
                .output()
                .expect("run isolated process-global guard test");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed; 0 failed"),
                "isolated guard test failed: {}\n{}",
                stdout,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let state = WorldState::new_in_memory();
        state.set_balance("nusa1alice", 1_000).await;

        let s2 = state.clone();
        let panic_res = tokio::spawn(async move {
            with_block_tx::<(), _, _>(&s2, None, &[], TxKind::Apply, || async {
                let _clock = ExecutionClockGuard::enter(1_700_000_000, 42);
                assert_eq!(deterministic_block_height(), Some(42));
                s2.set_balance("nusa1alice", 10).await;
                panic!("simulated panic in block execution");
            })
            .await
        })
        .await;
        assert!(panic_res.is_err());
        assert!(!state.ambient_tx_active());
        assert!(current_execution_kind().is_none());
        assert!(deterministic_block_height().is_none());
        assert_eq!(state.get_balance("nusa1alice").await, Some(1_000));

        // Node is NOT wedged: next block tx runs and commits cleanly.
        with_block_tx(&state, None, &[], TxKind::Apply, || async {
            state.set_balance("nusa1alice", 800).await;
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(800));
    }

    #[tokio::test]
    async fn with_block_tx_invokes_restore_hook_even_when_rollback_errors() {
        let state = WorldState::new_in_memory();
        let hook_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_called_clone = hook_called.clone();
        let hook: ModuleRestoreHook = Arc::new(move |_snaps| {
            let flag = hook_called_clone.clone();
            Box::pin(async move {
                flag.store(true, Ordering::SeqCst);
                Ok(())
            })
        });
        let op = signed_op("/token/create", "{}", 200, 100);
        // Force inner rollback error by rolling back early inside the closure.
        let err = with_block_tx(&state, Some(&hook), &[op], TxKind::Apply, || async {
            state.rollback_ambient_tx().await.unwrap();
            Err::<(), String>("handler failed".to_string())
        })
        .await
        .unwrap_err();
        assert!(err.contains("handler failed"));
        assert!(err.contains("rollback failed"));
        assert!(
            hook_called.load(Ordering::SeqCst),
            "restore hook must still run when rollback errors"
        );
    }

    #[test]
    fn merkle_committed_root_is_order_independent_utf8_byte_order() {
        // Batch 34: the committed state hash is the Merkle root
        // over canonical entries; entry insertion order (HashMap
        // iteration differs per node) must not move the root.
        let entries_a: Vec<(String, Vec<u8>)> = vec![
            (
                "module/system:ubi".into(),
                canonical_json(&json!({"v": 1})).into_bytes(),
            ),
            (
                "module/0xabc".into(),
                canonical_json(&json!({"v": 2})).into_bytes(),
            ),
            ("account/system:dev-fund".into(), b"10|0|1".to_vec()),
            ("account/0x123".into(), b"30|0|3".to_vec()),
        ];
        let mut entries_b = entries_a.clone();
        entries_b.reverse();
        assert_eq!(
            crate::core::merkle::MerkleTree::build(&entries_a).root_hex(),
            crate::core::merkle::MerkleTree::build(&entries_b).root_hex(),
        );
        // Sensitivity: one balance digit moves the root.
        let mut entries_c = entries_a.clone();
        entries_c[2].1 = b"11|0|1".to_vec();
        assert_ne!(
            crate::core::merkle::MerkleTree::build(&entries_a).root_hex(),
            crate::core::merkle::MerkleTree::build(&entries_c).root_hex(),
        );
    }

    #[tokio::test]
    async fn c1_7_module_mempool_bounds_signer_body_and_lru_receipts() {
        let pool = ModuleMempool::with_limits(3, 2, 2);
        // Oversized body (> 256 KiB) rejected by both verify and admit.
        let big_body = format!("{{\"pad\":\"{}\"}}", "a".repeat(MAX_MODULE_OP_BODY_BYTES));
        let big_op = signed_op("/token/create", &big_body, 1, 100);
        assert!(big_op.verify(None).is_err());
        assert!(matches!(
            pool.admit(big_op).await,
            AdmitOutcome::Rejected(_)
        ));

        // Per-signer limit (2) enforced cleanly.
        let op1 = signed_op("/token/create", "{}", 10, 100);
        let op2 = signed_op("/token/create", "{}", 11, 100);
        let op3 = signed_op("/token/create", "{}", 12, 100);
        assert!(matches!(pool.admit(op1.clone()).await, AdmitOutcome::New));
        assert!(matches!(pool.admit(op2.clone()).await, AdmitOutcome::New));
        assert!(matches!(
            pool.admit(op3.clone()).await,
            AdmitOutcome::Rejected(_)
        ));

        // Different signer hits global max_pending (3), then 4th rejected.
        let k2 = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let mk_k2_op = |nonce: u64| {
            let hdrs =
                crate::core::auth::sign_request(&k2, "POST", "/token/create", b"{}", nonce, 100);
            let h: HashMap<String, String> = hdrs.into_iter().collect();
            ModuleOp {
                path: "/token/create".to_string(),
                query: String::new(),
                body: "{}".to_string(),
                signer: h[crate::core::auth::HEADER_SIGNER].clone(),
                pubkey: h[crate::core::auth::HEADER_PUBKEY].clone(),
                nonce,
                timestamp: 100,
                signature: h[crate::core::auth::HEADER_SIGNATURE].clone(),
                chain_id: crate::core::nusa_tx::active_chain_id(),
                pq_pubkey: None,
                pq_signature: None,
            }
        };
        let signer2 = mk_k2_op(1);
        let signer2_b = mk_k2_op(2);
        assert!(matches!(
            pool.admit(signer2.clone()).await,
            AdmitOutcome::New
        ));
        assert!(matches!(
            pool.admit(signer2_b).await,
            AdmitOutcome::Rejected(_)
        ));

        // Finalizing frees pending slots and evicts oldest receipt beyond capacity (2).
        let mk_receipt = |op: &ModuleOp, idx: usize| ModuleReceipt {
            op_id: op.id(),
            height: 1,
            index: idx,
            success: true,
            http_status: 200,
            response: json!({"ok": true}),
        };
        pool.record_finalized(
            &[op1.clone(), op2.clone(), signer2.clone()],
            &[
                mk_receipt(&op1, 0),
                mk_receipt(&op2, 1),
                mk_receipt(&signer2, 2),
            ],
        )
        .await;
        assert_eq!(pool.size().await, 0);
        // Receipt cache capacity = 2 -> op1 was evicted; op2 & signer2 remain.
        assert!(pool.receipt(&op1.id()).await.is_none());
        assert!(pool.receipt(&op2.id()).await.is_some());
        assert!(pool.receipt(&signer2.id()).await.is_some());
        // Original signer slot was freed, so op3 can now be admitted.
        assert!(matches!(pool.admit(op3).await, AdmitOutcome::New));
    }

    #[test]
    fn c1_8_unbonding_blocks_minimum_two_epochs() {
        assert!(unbonding_blocks() >= 2 * epoch_blocks());
        assert!(unbonding_blocks() >= 200);
    }

    #[test]
    fn batch48_staking_param_resolvers_capped() {
        assert_eq!(resolve_unjail_cooldown_blocks(Some("0"), true), 50);
        assert_eq!(
            resolve_unjail_cooldown_blocks(Some("999999999"), false),
            1_000_000
        );
        assert_eq!(resolve_unbonding_blocks(Some("1"), 100), 200);
        assert_eq!(resolve_unbonding_blocks(Some("999999999"), 100), 1_000_000);
        assert_eq!(resolve_slash_percent(Some("999")), 100);
        assert_eq!(resolve_unsuspend_cooldown_blocks(Some("0"), true), 1000);
    }

    #[test]
    fn c1_9_execution_time_zero_stays_deterministic() {
        set_execution_time(Some(0));
        assert_eq!(deterministic_now_secs(), 0);
        set_execution_time(None);
        assert!(deterministic_now_secs() > 1_000_000_000);
    }

    #[test]
    fn parallel_verify_and_affected_modules() {
        let op1 = signed_op("/oracle/price", "{}", 1, 100);
        let op2 = signed_op("/dex/swap", "{}", 2, 100);
        let mut bad = signed_op("/token/create", "{}", 3, 100);
        bad.body = "{\"tampered\":1}".to_string();

        let results = verify_module_ops_parallel(&[op1.clone(), op2.clone(), bad], None);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert!(results[2].is_err());

        assert_eq!(
            affected_modules_for_ops(&[op1, op2]),
            vec!["dex", "oracle", "token"]
        );
    }

    #[tokio::test]
    async fn validator_unjail_via_op_actor_and_cooldown() {
        std::env::set_var("UNJAIL_COOLDOWN_BLOCKS", "5");
        std::env::set_var("MIN_VALIDATOR_STAKE", "1000");
        let state = WorldState::new_in_memory();
        let val_key = SigningKey::from_bytes(&[4u8; 32]);
        let validator = addr_of(&val_key);
        state.create_account(validator.clone(), 10_000).await;
        let dispatch: ModuleDispatch = Arc::new(|_op, _ts| {
            Box::pin(async { Err("dispatch must not be used for validator ops".to_string()) })
        });
        let stake_body = format!("{{\"validator\":\"{}\",\"amount\":4000}}", validator);
        let op = signed_op_with_key(&val_key, "/validator/stake", &stake_body, 1, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 1, 100)
            .await
            .unwrap();
        assert!(receipts[0].success);

        // Auto-jail after missing 2 of 2 blocks in a 2-block window.
        for h in 2..=3u64 {
            state
                .record_block_liveness(std::slice::from_ref(&validator), &HashSet::new(), h, 2, 50)
                .await
                .unwrap();
        }
        assert!(
            state
                .get_validator_stake(&validator)
                .await
                .unwrap()
                .unwrap()
                .jailed
        );

        let body = format!("{{\"validator\":\"{}\"}}", validator);
        // Wrong signer rejected (403).
        let wrong_op = signed_op("/validator/unjail", &body, 2, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[wrong_op], 20, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success);

        // Before cooldown (3 + 5 = 8 > 7): rejected.
        let early_op = signed_op_with_key(&val_key, "/validator/unjail", &body, 2, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[early_op], 7, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success);

        // At cooldown height 8: succeeds!
        let ok_op = signed_op_with_key(&val_key, "/validator/unjail", &body, 3, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[ok_op], 8, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(receipts[0].response["jailed"], false);
        assert!(
            !state
                .get_validator_stake(&validator)
                .await
                .unwrap()
                .unwrap()
                .jailed
        );
    }

    #[test]
    fn canonical_json_string_escaping_matches_serde_json() {
        for v in [
            serde_json::json!("plain"),
            serde_json::json!("quote\" backslash\\ tab\t nl\n ctrl\u{1}"),
            serde_json::json!({"k\"ey": ["v\u{8}", 1, true, null]}),
        ] {
            // canonical sorts keys; single-key/flat values compare directly for strings
            if v.is_string() {
                assert_eq!(canonical_json(&v), serde_json::to_string(&v).unwrap());
            } else {
                assert!(canonical_json(&v).contains("\\b"));
            }
        }
    }
}
