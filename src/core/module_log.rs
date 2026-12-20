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
//! - **State hash.** [`compute_module_state_hash`] hashes canonical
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
//! Phase 7: dispatch is in-process (no loopback HTTP) with module
//! snapshots flushed once per block execution instead of after every
//! op, and the epoch validator-weights snapshot is written as a
//! `validator_weights` module-state row inside block execution so
//! the committed post-state hash covers the weights in force.
//!
//! Phase 6: block apply and speculative execution run in ONE
//! ambient Postgres transaction (see [`with_block_tx`] and
//! `WorldState::begin_ambient_tx`), replacing the phase 5
//! O(all-tables) snapshot/restore. Handler dispatch joins the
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
//! Replicated paths: token, nft, marketplace, dex, lending,
//! stablecoin, bridge, governance, rollups, gamefi, oracle,
//! validator, shielded (phase 6 fixed-denomination pool; its
//! snapshot is persisted under module `"shielded"` and escrow
//! moves through account balances, so deposit/withdraw replicate
//! like other modules) — all signed mutating endpoints under those
//! prefixes. Excluded, still executed locally under phase 3 auth
//! only: `wasm/`, `v1/wasm/`, `v1/contract/`, `privacy/`, `zkvm/` —
//! their state is not part of the persisted module snapshots (wasm
//! contracts live in a separate table / in-memory engines, legacy
//! privacy endpoints are 501-gated, zkvm execute/prove/verify are
//! stateless apart from counters), so replicating the requests
//! would not replicate their state and is not claimed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify};

use crate::core::auth;
use crate::core::state::WorldState;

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
}

impl ModuleOp {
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
        HashMap::from([
            (auth::HEADER_SIGNER.to_string(), self.signer.clone()),
            (auth::HEADER_PUBKEY.to_string(), self.pubkey.clone()),
            (auth::HEADER_NONCE.to_string(), self.nonce.to_string()),
            (
                auth::HEADER_TIMESTAMP.to_string(),
                self.timestamp.to_string(),
            ),
            (auth::HEADER_SIGNATURE.to_string(), self.signature.clone()),
        ])
    }

    /// Verify signature + signer/pubkey binding + actor binding.
    /// `window` = `Some((now, window_secs))` enforces the timestamp
    /// freshness window (fresh admission); `None` skips it (proposal
    /// validation / execution / sync replay of finalized entries).
    pub fn verify(&self, window: Option<(i64, i64)>) -> Result<(), String> {
        if !is_replicated_path(&self.path) {
            return Err(format!("path {} is not a replicated module path", self.path));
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

/// Dispatches module ops to the local module handlers.
///
/// Phase 7: execution is in-process (the RPC server calls its own
/// warp route service directly; no loopback HTTP, no per-op client).
/// `execute` runs one op handler; in-memory module state is NOT
/// persisted per op. `flush` persists every module snapshot once
/// and is called by [`execute_block_effects`] after the block's ops
/// run and before the post-state hash is computed, inside the same
/// ambient block transaction — so the committed hash covers the
/// flushed snapshots and a rollback discards them together with
/// every other block effect. A dispatch without a flush hook
/// (unit tests whose handlers write through `WorldState` directly)
/// keeps the pre-phase-7 behaviour.
#[derive(Clone)]
pub struct ModuleDispatch {
    execute: Arc<
        dyn Fn(
                ModuleOp,
                i64,
            ) -> Pin<
                Box<dyn Future<Output = Result<(u16, serde_json::Value), String>> + Send>,
            > + Send
            + Sync,
    >,
    flush: Option<Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>>,
}

impl ModuleDispatch {
    pub fn new<F>(execute: F) -> Self
    where
        F: Fn(
                ModuleOp,
                i64,
            ) -> Pin<
                Box<dyn Future<Output = Result<(u16, serde_json::Value), String>> + Send>,
            > + Send
            + Sync
            + 'static,
    {
        Self { execute: Arc::new(execute), flush: None }
    }

    pub fn with_flush<F, G>(execute: F, flush: G) -> Self
    where
        F: Fn(
                ModuleOp,
                i64,
            ) -> Pin<
                Box<dyn Future<Output = Result<(u16, serde_json::Value), String>> + Send>,
            > + Send
            + Sync
            + 'static,
        G: Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static,
    {
        Self { execute: Arc::new(execute), flush: Some(Arc::new(flush)) }
    }

    /// Run one op handler. `block_timestamp` is the deterministic
    /// execution clock for this op.
    pub async fn execute(
        &self,
        op: ModuleOp,
        block_timestamp: i64,
    ) -> Result<(u16, serde_json::Value), String> {
        (self.execute)(op, block_timestamp).await
    }

    /// Persist in-memory module snapshots once (see type docs).
    pub async fn flush(&self) {
        if let Some(flush) = &self.flush {
            flush().await;
        }
    }
}

/// Phase 7 block batching configuration, env-tunable and identical
/// in effect on every node (batching only affects which pending
/// work a proposer/producer picks up, never execution semantics;
/// voters validate whatever block is proposed):
/// - `BLOCK_BATCH_WINDOW_MS` (default 5): after work first appears,
///   wait up to this long to collect a batch before proposing/
///   producing. Caps added latency for a lone sequential op at the
///   window; a full batch proposes immediately.
/// - `BLOCK_MAX_MODULE_OPS` (default 500), `BLOCK_MAX_TXS`
///   (default 500): per-block caps.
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
            window: Duration::from_millis(
                env_usize("BLOCK_BATCH_WINDOW_MS", 5).min(1_000) as u64,
            ),
            max_module_ops: env_usize("BLOCK_MAX_MODULE_OPS", 500),
            max_txs: env_usize("BLOCK_MAX_TXS", 500),
        }
    }
}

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
#[derive(Default)]
pub struct ModuleMempool {
    inner: Mutex<ModuleMempoolInner>,
    notify: Notify,
    state: std::sync::Mutex<Option<Arc<WorldState>>>,
}

#[derive(Default)]
struct ModuleMempoolInner {
    pending: VecDeque<ModuleOp>,
    pending_ids: HashSet<String>,
    pending_nonces: HashSet<(String, u64)>,
    receipts: HashMap<String, ModuleReceipt>,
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
}

impl ModuleMempool {
    pub fn new() -> Self {
        Self::default()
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
        let id = op.id();
        // Phase 5: a receipt persisted before a restart means this
        // op already finalized; a pending row means it was admitted
        // pre-restart (recovery may not have loaded it yet).
        if let Some(state) = self.attached_state() {
            match state.load_receipt(&id).await {
                Ok(Some(receipt)) => {
                    let mut inner = self.inner.lock().await;
                    inner.receipts.insert(id.clone(), receipt.clone());
                    return AdmitOutcome::AlreadyFinalized(receipt);
                }
                Ok(None) => {}
                Err(e) => eprintln!("⚠️ Module receipt lookup failed: {}", e),
            }
        }
        {
            let inner = self.inner.lock().await;
            if let Some(receipt) = inner.receipts.get(&id) {
                return AdmitOutcome::AlreadyFinalized(receipt.clone());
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
        }
        // Persist before acknowledging admission / gossiping. If the
        // row already existed (admitted pre-restart), this is an
        // idempotent re-admission into the in-memory queue.
        if let Some(state) = self.attached_state() {
            if let Err(e) = state.persist_pending_op(&op).await {
                eprintln!("⚠️ Persist pending module op {} failed: {}", id, e);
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
        inner.pending_ids.insert(id);
        inner
            .pending_nonces
            .insert((op.signer.clone(), op.nonce));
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
            inner.pending_ids.insert(op.id());
            inner
                .pending_nonces
                .insert((op.signer.clone(), op.nonce));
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
                inner.pending_ids.remove(&op.id());
                inner
                    .pending_nonces
                    .remove(&(op.signer.clone(), op.nonce));
            }
        }
        if let Some(state) = self.attached_state() {
            let id_vec: Vec<String> = ids.into_iter().collect();
            if let Err(e) = state.delete_pending_ops(&id_vec).await {
                eprintln!("⚠️ Delete pending module ops failed: {}", e);
            }
        }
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
        self.record_finalized_local(ops, receipts).await;
    }

    /// Phase 7: in-memory half of [`ModuleMempool::record_finalized`]
    /// for callers that already persisted receipts inside the block
    /// transaction (producer / consensus apply): recording them again
    /// would re-upsert every receipt and re-delete pending rows.
    pub async fn record_finalized_local(&self, ops: &[ModuleOp], receipts: &[ModuleReceipt]) {
        let mut inner = self.inner.lock().await;
        for receipt in receipts {
            inner
                .receipts
                .insert(receipt.op_id.clone(), receipt.clone());
        }
        let done: HashSet<String> = ops.iter().map(|op| op.id()).collect();
        inner.pending.retain(|op| !done.contains(&op.id()));
        for op in ops {
            inner.pending_ids.remove(&op.id());
            inner
                .pending_nonces
                .remove(&(op.signer.clone(), op.nonce));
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
                    .insert(op_id.to_string(), receipt.clone());
                return Some(receipt);
            }
        }
        None
    }

    /// Wait until `op_id` finalizes on this node or `timeout` passes.
    pub async fn wait_receipt(
        &self,
        op_id: &str,
        timeout: Duration,
    ) -> Option<ModuleReceipt> {
        // One DB-backed lookup up front (receipt persisted before a
        // restart); the wait loop itself only checks memory, so
        // hundreds of concurrent waiters do not each query Postgres
        // on every wake (phase 7).
        if let Some(receipt) = self.receipt(op_id).await {
            return Some(receipt);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before re-checking so a finalize between the
            // check and the wait cannot be missed.
            let _ = notified.as_mut().enable();
            if let Some(receipt) = self.inner.lock().await.receipts.get(op_id).cloned() {
                return Some(receipt);
            }
            match tokio::time::timeout_at(deadline, notified).await {
                Ok(()) => continue,
                Err(_) => return self.receipt(op_id).await,
            }
        }
    }
}

/// Execute a block's module ops in order. Every op is re-verified
/// (signature + actor, no timestamp window), its nonce is claimed
/// deterministically, and only then is the handler dispatched with
/// the execution clock pinned to `block_timestamp`. Handler-level
/// failures become failed receipts; execution continues with the
/// next op. Phase 5: a dispatch *transport* failure (handler
/// service unavailable — a node-local transient, not deterministic) aborts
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
    let mut receipts = Vec::with_capacity(ops.len());
    for (index, op) in ops.iter().enumerate() {
        let op_id = op.id();
        let failed = |status: u16, msg: String| ModuleReceipt {
            op_id: op_id.clone(),
            height,
            index,
            success: false,
            http_status: status,
            response: serde_json::json!({"error": msg}),
        };
        if let Err(e) = op.verify(None) {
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
        set_execution_time(Some(block_timestamp));
        // Phase 5: validator/* ops execute in core (staking tables
        // live in WorldState); everything else, including oracle/*,
        // dispatches to the RPC module handlers in-process.
        let result = if is_validator_path(&op.path) {
            Ok(execute_validator_op(state, op, height).await)
        } else {
            dispatch.execute(op.clone(), block_timestamp).await
        };
        set_execution_time(None);
        match result {
            Ok((status, response)) => {
                let success = status < 400
                    && response
                        .get("error")
                        .map(|e| e.is_null())
                        .unwrap_or(true)
                    && response.get("success").and_then(|v| v.as_bool()) != Some(false);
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
                return Err(format!(
                    "module dispatch failed for op {} at h{}#{}: {}",
                    op_id, height, index, e
                ))
            }
        }
    }
    Ok(receipts)
}

// ---------------------------------------------------------------------
// Phase 5: validator ops, speculative execution, atomic apply helpers
// ---------------------------------------------------------------------

pub fn is_validator_path(path: &str) -> bool {
    path.trim_start_matches('/').starts_with("validator/")
}

/// Env-tunable staking parameters. Must be identical on all
/// validators (they affect replicated execution / set derivation).
pub fn unbonding_blocks() -> u64 {
    std::env::var("UNBONDING_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10)
}

pub fn slash_percent() -> u64 {
    std::env::var("SLASH_PERCENT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(50)
        .min(100)
}

/// Phase 6: blocks a validator must stay suspended before an
/// operator may unsuspend it. Env `UNSUSPEND_COOLDOWN_BLOCKS`,
/// default 1000. Must be identical on all validators.
pub fn unsuspend_cooldown_blocks() -> u64 {
    std::env::var("UNSUSPEND_COOLDOWN_BLOCKS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(1000)
}

/// Minimum locked stake to (re)join the active set / unsuspend.
/// Env `MIN_VALIDATOR_STAKE`, default 1 NUSA — same env and
/// default as `ConsensusConfig::min_validator_stake`; the two
/// must agree or unsuspend and epoch derivation diverge.
pub fn min_validator_stake() -> u128 {
    std::env::var("MIN_VALIDATOR_STAKE")
        .ok()
        .and_then(|v| v.trim().parse::<u128>().ok())
        .unwrap_or(1_000_000_000_000)
}

/// Oracle deviation threshold, mirroring `rpc::oracle::
/// max_deviation_pct` (core cannot import rpc): env
/// `ORACLE_MAX_DEVIATION_PCT`, default 10.
fn oracle_max_deviation_pct() -> f64 {
    std::env::var("ORACLE_MAX_DEVIATION_PCT")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite() && *n > 0.0)
        .unwrap_or(10.0)
}

/// Oracle deviation minimum observations, mirroring
/// `rpc::oracle::deviation_min_observations`: env
/// `ORACLE_DEVIATION_MIN_OBSERVATIONS`, default 2.
fn oracle_deviation_min_observations() -> usize {
    std::env::var("ORACLE_DEVIATION_MIN_OBSERVATIONS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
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
        phase: String,
        height: u64,
        round: u64,
        block_hash: String,
        validator: String,
        pubkey: String,
        signature: String,
    },
    Proposal {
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
        let (pubkey_hex, signature_hex, payload) = match self {
            EvidenceMessage::Vote {
                phase,
                height,
                round,
                block_hash,
                pubkey,
                signature,
                ..
            } => {
                let phase_str = if phase.eq_ignore_ascii_case("prevote") {
                    "prevote"
                } else if phase.eq_ignore_ascii_case("precommit") {
                    "precommit"
                } else {
                    return Err(format!("unknown vote phase {}", phase));
                };
                (
                    pubkey,
                    signature,
                    format!(
                        "nusa-bft-vote:v1\n{}\n{}\n{}\n{}",
                        phase_str, height, round, block_hash
                    )
                    .into_bytes(),
                )
            }
            EvidenceMessage::Proposal {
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
                ..
            } => {
                let op_ids: Vec<String> =
                    module_ops.iter().map(|op| op.id()).collect();
                let payload = if !module_state_hash_post.is_empty() {
                    format!(
                        "nusa-bft-proposal:v3\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(","),
                        op_ids.join(","),
                        module_state_hash_prev,
                        module_state_hash_post
                    )
                } else if module_ops.is_empty() && module_state_hash_prev.is_empty() {
                    format!(
                        "nusa-bft-proposal:v1\n{}\n{}\n{}\n{}\n{}\n{}",
                        height,
                        round,
                        prev_hash,
                        block_hash,
                        timestamp,
                        txs.join(",")
                    )
                } else {
                    format!(
                        "nusa-bft-proposal:v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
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
pub fn parse_evidence_message(
    value: &serde_json::Value,
) -> Result<EvidenceMessage, String> {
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
    if inner.get("phase").is_some() {
        Ok(EvidenceMessage::Vote {
            phase: get_str("phase")?,
            height: get_u64("height")?,
            round: get_u64("round")?,
            block_hash: get_str("block_hash")?,
            validator: get_str("validator")?,
            pubkey: get_str("pubkey")?,
            signature: get_str("signature")?,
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
        Ok(EvidenceMessage::Proposal {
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
/// {"evidence_id":"0x..","oracle":"nusa1..","asset":"NUSA",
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
///    (normalized, default NUSA) == evidence asset, body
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
            return Err(
                "oracle evidence envelope.body must be the exact original \
                 POST /oracle/price JSON string (the signature covers its hash)"
                    .to_string(),
            )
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
    let headers: HashMap<String, String> = HashMap::from([
        (auth::HEADER_SIGNER.to_string(), signer),
        (auth::HEADER_PUBKEY.to_string(), get_str(envelope, "pubkey")?),
        (auth::HEADER_NONCE.to_string(), nonce.to_string()),
        (
            auth::HEADER_TIMESTAMP.to_string(),
            envelope_timestamp.to_string(),
        ),
        (
            auth::HEADER_SIGNATURE.to_string(),
            get_str(envelope, "signature")?,
        ),
    ]);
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
            .unwrap_or("NUSA"),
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
            return Err(
                "oracle evidence body has no timestamp; submissions judged \
                 against the block clock are not slashable (timestamp not \
                 bound by the envelope signature)"
                    .to_string(),
            )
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
    let snapshot = state
        .load_module_state("oracle")
        .await?
        .ok_or_else(|| {
            "oracle evidence not found: no oracle module snapshot".to_string()
        })?;
    let recorded = ["slash_evidence", "deviations"]
        .iter()
        .filter_map(|key| snapshot.get(key).and_then(|v| v.as_array()))
        .flatten()
        .find(|entry| {
            entry.get("evidence_id").and_then(|v| v.as_str())
                == Some(evidence_id.as_str())
        })
        .ok_or_else(|| {
            format!(
                "oracle evidence {} not found in replicated oracle snapshot",
                evidence_id
            )
        })?;
    let recorded_matches = recorded.get("oracle").and_then(|v| v.as_str())
        == Some(oracle.as_str())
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
        && recorded.get("observations").and_then(|v| v.as_u64())
            == Some(observations as u64);
    if !recorded_matches {
        return Err(
            "oracle evidence does not match the recorded snapshot entry".to_string(),
        );
    }
    Ok((evidence_id, asset, recomputed))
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
/// - `POST /validator/unsuspend` `{"validator": ...,
///   "operator": <signer>}` (phase 6) operator-only (admission
///   role check + core re-check); requires suspended status,
///   `UNSUSPEND_COOLDOWN_BLOCKS` (default 1000) since suspension,
///   and stake >= `MIN_VALIDATOR_STAKE`. Active again from the
///   next epoch boundary. Unstake while suspended is rejected
///   (stake locked).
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
                match state.validator_stake_apply(&validator, amount, height).await {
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
            let evidence_hash =
                match check_equivocation(&validator, &msg_a, &msg_b) {
                    Ok(h) => h,
                    Err(e) => return err(format!("invalid equivocation evidence: {}", e)),
                };
            match state
                .validator_slash_apply(&validator, slash_percent(), height, &evidence_hash)
                .await
            {
                Ok((slashed, remaining)) => (
                    200,
                    serde_json::json!({
                        "success": true, "validator": validator,
                        "slashed": slashed.to_string(),
                        "remaining_stake": remaining.to_string(),
                        "status": "suspended",
                        "evidence_hash": evidence_hash, "height": height,
                    }),
                ),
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
                    Err(e) => {
                        return err(format!("invalid oracle slash evidence: {}", e))
                    }
                };
            // Phase 7 corroboration grace: a genuine market crash
            // looks like a deviation until a quorum of oracles
            // corroborates the new level (oracle module then
            // retracts the evidence). Slashing inside the grace
            // window would punish the honest first mover, so the
            // slash only executes after
            // ORACLE_CRASH_CORROBORATION_SECS (default 120) from
            // the evidence's judged_at. Compared against the
            // deterministic block clock, so every validator
            // reaches the same verdict for the same block.
            let grace_secs: i64 = std::env::var("ORACLE_CRASH_CORROBORATION_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(120);
            let judged_at = evidence
                .get("judged_at")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let now = deterministic_now_secs();
            if grace_secs > 0 && judged_at > 0 && now - judged_at < grace_secs {
                return err(format!(
                    "oracle slash evidence is inside the {}s market-crash \
                     corroboration window (judged_at {}, block time {}); \
                     retry after the window if no quorum corroborates",
                    grace_secs, judged_at, now
                ));
            }
            match state
                .validator_slash_apply(&validator, slash_percent(), height, &evidence_id)
                .await
            {
                Ok((slashed, remaining)) => (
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
                ),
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
                .validator_unsuspend_apply(
                    &validator,
                    height,
                    cooldown,
                    min_validator_stake(),
                )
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

/// Phase 6: guard for LOCAL-ONLY mutations (dev faucet, wasm/
/// privacy/zkvm local execution, mining-mode module execution, and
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
/// in-process dispatch (that IS the block execution). External reads
/// that need strict isolation from speculative state may take it
/// too; without it they can briefly observe uncommitted speculative
/// in-memory/DB state, as in phase 5.
pub async fn local_mutation_guard() -> tokio::sync::MutexGuard<'static, ()> {
    EXECUTION_LOCK.lock().await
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

/// Whether a block apply/speculation transaction is currently
/// running on this process. Concurrent `WorldState` reads join the
/// ambient transaction and can observe uncommitted speculative
/// state, so consensus must not act on tip/state-hash reads while
/// this is true (phase 7: the event-driven loop made this race
/// reachable in practice — a voter computed its prev-state hash
/// inside another proposal's speculative transaction and rejected
/// an honest proposal as diverged).
pub fn execution_in_progress() -> bool {
    current_execution_kind().is_some()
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
        Some(TxKind::Speculative) => {
            ("NUSA_CRASH_SPECULATIVE_AT", "NUSA_PAUSE_SPECULATIVE_AT")
        }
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

/// Phase 7: write the epoch validator set + weights + suspended
/// snapshot as the `validator_weights` module-state row, inside the
/// caller's ambient block transaction. `WorldState::module_state_hash`
/// hashes every module-state row, so the committed post-execution
/// state hash now covers the exact weights in force at this height
/// (in addition to the stakes they derive from, already hashed, and
/// the proposal-signature weights hash). Epoch 0 is the static
/// `VALIDATORS` set at equal weight; later epochs read the
/// `validator_epochs` row recorded at the boundary. A missing epoch
/// row (EPOCH_BLOCKS changed / pre-recording chain) writes an
/// explicit empty marker — deterministic on every node in that
/// state, and visible rather than silently derived differently.
/// The RPC restore hook ignores this row (it is not handler state)
/// and the snapshot flush never overwrites it.
pub async fn persist_validator_weights_snapshot(
    state: &WorldState,
    height: u64,
) -> Result<(), String> {
    let epoch_blocks: u64 = std::env::var("EPOCH_BLOCKS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(100);
    let epoch = height / epoch_blocks;
    let snapshot = if epoch == 0 {
        let validators: Vec<String> = std::env::var("VALIDATORS")
            .unwrap_or_default()
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        let weights: serde_json::Map<String, serde_json::Value> = validators
            .iter()
            .map(|v| (v.clone(), serde_json::json!("1")))
            .collect();
        serde_json::json!({
            "epoch": 0,
            "validators": validators,
            "weights": weights,
            "suspended": [],
        })
    } else {
        match state.load_validator_epoch(epoch).await? {
            Some(record) => {
                let weights: serde_json::Map<String, serde_json::Value> =
                    if record.weights.is_empty() {
                        record
                            .validators
                            .iter()
                            .map(|v| (v.clone(), serde_json::json!("1")))
                            .collect()
                    } else {
                        record
                            .weights
                            .iter()
                            .map(|(v, w)| (v.clone(), serde_json::json!(w.to_string())))
                            .collect()
                    };
                let mut suspended = record.suspended.clone();
                suspended.sort();
                serde_json::json!({
                    "epoch": epoch,
                    "validators": record.validators,
                    "weights": weights,
                    "suspended": suspended,
                })
            }
            None => serde_json::json!({
                "epoch": epoch,
                "validators": [],
                "weights": {},
                "suspended": [],
                "missing_epoch_row": true,
            }),
        }
    };
    state.save_module_state("validator_weights", &snapshot).await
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
    let executor = crate::core::TransactionExecutor::new(Arc::new(state.clone()));
    state.process_unbonding(height).await?;
    let mut tx_receipts = Vec::with_capacity(txs.len());
    for tx in txs {
        tx_receipts.push(executor.execute(tx, height).await);
    }
    let module_receipts = if ops.is_empty() {
        Vec::new()
    } else {
        match dispatch {
            Some(dispatch) => {
                execute_module_ops(state, dispatch, ops, height, block_timestamp).await?
            }
            None => {
                // Validator-only ops need no handler dispatch; give
                // execute_module_ops a dispatch that errors if used.
                if ops.iter().all(|op| is_validator_path(&op.path)) {
                    let unreachable = ModuleDispatch::new(|op, _ts| {
                        Box::pin(async move {
                            Err(format!("no dispatch wired for {}", op.path))
                        })
                    });
                    execute_module_ops(state, &unreachable, ops, height, block_timestamp)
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
    // Phase 7: persist in-memory module snapshots ONCE per block
    // execution (was: after every dispatched op), still inside the
    // ambient block transaction and before the post-state hash, so
    // the hash commits to the flushed snapshots and rollback
    // discards them atomically. Only needed when a non-validator
    // op may have mutated handler state.
    if let Some(dispatch) = dispatch {
        if ops.iter().any(|op| !is_validator_path(&op.path)) {
            dispatch.flush().await;
        }
    }
    // Phase 7: commit the epoch validator-weights snapshot into
    // module state (hence into the post-state hash) on every block
    // execution, speculative and apply alike.
    persist_validator_weights_snapshot(state, height).await?;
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
    let needs_hook = ops.iter().any(|op| !is_validator_path(&op.path));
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
/// Everything `f` and in-process-dispatched module handlers write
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
    state.begin_ambient_tx().await?;
    set_execution_kind(Some(kind));
    let result = f().await;
    let outcome = match result {
        Ok(value) if !commit_on_ok => {
            set_execution_kind(None);
            let rollback = state.rollback_ambient_tx().await;
            log_apply_timing(kind, ops.len(), started, "speculative_rolled_back");
            match rollback {
                Ok(()) => {
                    reload_hook_after_rollback(pre_module_states, hook, ops).await?;
                    Ok(value)
                }
                Err(e) => Err(format!("speculative rollback failed: {}", e)),
            }
        }
        Ok(value) => {
            crash_point("before_commit").await;
            match state.commit_ambient_tx().await {
                Ok(()) => {
                    crash_point("after_commit").await;
                    set_execution_kind(None);
                    log_apply_timing(kind, ops.len(), started, "committed");
                    Ok(value)
                }
                Err(e) => {
                    // Ambiguous: commit may have landed. Resync
                    // in-memory state from the DB either way; the
                    // caller re-checks the tip before retrying
                    // (apply is idempotent by height).
                    set_execution_kind(None);
                    let _ = reload_hook_after_rollback(pre_module_states, hook, ops).await;
                    log_apply_timing(kind, ops.len(), started, "commit_error");
                    Err(e)
                }
            }
        }
        Err(e) => {
            set_execution_kind(None);
            let rollback = state.rollback_ambient_tx().await;
            log_apply_timing(kind, ops.len(), started, "rolled_back");
            match rollback {
                Ok(()) => {
                    reload_hook_after_rollback(pre_module_states, hook, ops)
                        .await
                        .map_err(|hook_err| {
                            format!("{} (additionally in-memory reload failed: {})", e, hook_err)
                        })?;
                    Err(e)
                }
                Err(rollback_err) => Err(format!(
                    "{} (additionally transaction rollback failed: {})",
                    e, rollback_err
                )),
            }
        }
    };
    set_execution_kind(None);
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
    with_tx_mode(state, hook, ops, TxKind::Speculative, false, || async {
        execute_block_effects(state, dispatch, txs, ops, height, block_timestamp).await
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

/// 0 = unset (wall clock). Module execution is serialized by the
/// block-apply lock / producer lock, so a process-global override is
/// safe here; it is only set for the duration of one op dispatch.
static EXECUTION_TIME: AtomicI64 = AtomicI64::new(0);

pub fn set_execution_time(ts: Option<i64>) {
    EXECUTION_TIME.store(ts.unwrap_or(0), Ordering::SeqCst);
}

/// Current time for module handlers: the block timestamp while a
/// module op executes, wall clock otherwise.
pub fn deterministic_now_secs() -> i64 {
    let pinned = EXECUTION_TIME.load(Ordering::SeqCst);
    if pinned != 0 {
        pinned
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
pub fn compute_module_state_hash(
    snapshots: &[(String, serde_json::Value)],
    governance: &serde_json::Value,
    accounts: &[(String, String, String, i64)],
    validators: &serde_json::Value,
) -> String {
    let mut h = Sha256::new();
    h.update(b"nusa-module-state:v1");
    for (module, state) in snapshots {
        h.update(b"\nmodule:");
        h.update(module.as_bytes());
        h.update(b"\n");
        h.update(canonical_json(state).as_bytes());
    }
    h.update(b"\ngovernance:\n");
    h.update(canonical_json(governance).as_bytes());
    for (address, balance, nonce, sequence) in accounts {
        h.update(b"\naccount:");
        h.update(address.as_bytes());
        h.update(b"=");
        h.update(balance.as_bytes());
        h.update(b":");
        h.update(nonce.as_bytes());
        h.update(b":");
        {
            // Perf: format sequence into a stack buffer.
            let mut buf = [0u8; 20];
            let mut n = *sequence;
            let mut i = buf.len();
            if n == 0 {
                i -= 1;
                buf[i] = b'0';
            } else {
                let neg = n < 0;
                while n != 0 {
                    let digit = (n % 10).unsigned_abs() as u8;
                    i -= 1;
                    buf[i] = b'0' + digit;
                    n /= 10;
                }
                if neg {
                    i -= 1;
                    buf[i] = b'-';
                }
            }
            h.update(&buf[i..]);
        }
    }
    // Phase 5: validator stakes/unbonding/slashed evidence.
    h.update(b"\nvalidators:\n");
    h.update(canonical_json(validators).as_bytes());
    format!("0x{:x}", h.finalize())
}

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
        let decoded: ModuleOp =
            serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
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
        let me = crate::core::NusaTxV1::address_from_pubkey(
            &key.verifying_key().to_bytes(),
        );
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
        ] {
            assert!(is_replicated_path(p), "{p}");
        }
        for p in [
            "/wasm/deploy",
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

    #[test]
    fn canonical_json_string_escaping_matches_serde_json() {
        // Perf rewrite of write_canonical must be byte-identical:
        // the state hash commits to these exact bytes.
        for raw in [
            "plain",
            "quote \" and backslash \\",
            "new\nline\ttab\rcr",
            "ctrl\u{01}\u{08}\u{0c}\u{1f}",
            "unicode \u{1f600} \u{e9} / slash",
            "",
        ] {
            let v = json!({ "k\"ey": raw, "arr": [raw] });
            let mut expected = String::new();
            // Rebuild expected via serde_json for the string parts.
            expected.push_str("{\"arr\":[");
            expected.push_str(&serde_json::to_string(raw).unwrap());
            expected.push_str("],");
            expected.push_str(&serde_json::to_string("k\"ey").unwrap());
            expected.push(':');
            expected.push_str(&serde_json::to_string(raw).unwrap());
            expected.push('}');
            assert_eq!(canonical_json(&v), expected, "raw={raw:?}");
        }
    }

    #[test]
    fn state_hash_determinism_and_sensitivity() {
        let snaps = vec![
            ("dex".to_string(), json!({"pools": {"A-B": {"reserve_a": "10"}}})),
            ("token".to_string(), json!({"erc20": {}})),
        ];
        let gov = json!({"proposals": [], "votes": []});
        let accounts = vec![("nusa1a".to_string(), "100".to_string(), "1".to_string(), 0)];
        let h1 = compute_module_state_hash(&snaps, &gov, &accounts, &json!({"stakes": []}));
        let h2 = compute_module_state_hash(&snaps, &gov, &accounts, &json!({"stakes": []}));
        assert_eq!(h1, h2);
        let mut accounts2 = accounts.clone();
        accounts2[0].1 = "101".to_string();
        assert_ne!(h1, compute_module_state_hash(&snaps, &gov, &accounts2, &json!({"stakes": []})));
        let gov2 = json!({"proposals": [{"id": 1}], "votes": []});
        assert_ne!(h1, compute_module_state_hash(&snaps, &gov2, &accounts, &json!({"stakes": []})));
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
        pool.record_finalized(&[op.clone()], &[receipt]).await;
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
        let dispatch = ModuleDispatch::new(move |_op, _ts| {
            let calls = calls2.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok((200, json!({"ok": true})))
            })
        });
        let op = signed_op("/token/create", "{}", 9, 100);
        // Same op twice in one block: handler runs once.
        let receipts =
            execute_module_ops(&state, &dispatch, &[op.clone(), op.clone()], 1, chrono::Utc::now().timestamp()).await.unwrap();
        assert!(receipts[0].success);
        assert!(!receipts[1].success);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // And again in a later block (replay after finalization).
        let receipts = execute_module_ops(&state, &dispatch, &[op], 2, chrono::Utc::now().timestamp()).await.unwrap();
        assert!(!receipts[0].success);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn execute_failed_op_does_not_halt() {
        let state = WorldState::new_in_memory();
        let dispatch = ModuleDispatch::new(move |op, _ts| {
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
        let receipts =
            execute_module_ops(&state, &dispatch, &[bad, good], 1, chrono::Utc::now().timestamp()).await.unwrap();
        assert!(!receipts[0].success);
        assert!(receipts[1].success);
    }
    #[tokio::test]
    async fn speculative_execute_rolls_back_and_hash_mismatch_detected() {
        let state = WorldState::new_in_memory();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let me = crate::core::NusaTxV1::address_from_pubkey(
            &key.verifying_key().to_bytes(),
        );
        state.create_account(me.clone(), 10_000).await;
        let body = format!("{{\"validator\":\"{}\",\"amount\":4000}}", me);
        let op = signed_op("/validator/stake", &body, 1, 100);
        let hash_before = state.module_state_hash().await.unwrap();
        let _guard = execution_guard().await;
        let outcome = speculative_execute(&state, None, None, &[], &[op.clone()], 1, 100)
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
        // Dispatch simulates a module handler: mutates balance +
        // module snapshot through WorldState.
        let dispatch_state = state.clone();
        let dispatch = ModuleDispatch::new(move |_op, _ts| {
            let st = dispatch_state.clone();
            Box::pin(async move {
                st.set_balance("nusa1alice", 1).await;
                st.save_module_state("token", &json!({"v": 2}))
                    .await
                    .map_err(|e| e)?;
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
        let outcome =
            speculative_execute(&state, Some(&dispatch), Some(&hook), &[], &[op.clone()], 1, 100)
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
        let bad_dispatch = ModuleDispatch::new(move |_op, _ts| {
            let st = dispatch_state.clone();
            Box::pin(async move {
                st.set_balance("nusa1alice", 1).await;
                st.save_module_state("token", &json!({"evil": true}))
                    .await
                    .map_err(|e| e)?;
                Err("handler service unavailable".to_string())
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
        let good_dispatch = ModuleDispatch::new(move |_op, _ts| {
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
        // Build signed vote evidence JSON exactly as bft::sign_vote
        // serializes it (phase "Prevote", payload nusa-bft-vote:v1).
        fn vote_json(
            key: &SigningKey,
            height: u64,
            round: u64,
            block_hash: &str,
        ) -> serde_json::Value {
            let payload = format!(
                "nusa-bft-vote:v1\nprevote\n{}\n{}\n{}",
                height, round, block_hash
            );
            serde_json::json!({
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
        let validator = crate::core::NusaTxV1::address_from_pubkey(
            &val_key.verifying_key().to_bytes(),
        );
        state.create_account(validator.clone(), 10_000).await;
        let dispatch = ModuleDispatch::new(|_op, _ts| {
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
        };
        let receipts =
            execute_module_ops(&state, &dispatch, &[stake_op], 1, 100).await.unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(state.get_balance(&validator).await, Some(6_000));
        // Stake by a different signer for the validator: rejected.
        let body = format!("{{\"validator\":\"{}\",\"amount\":100}}", validator);
        let forged = signed_op("/validator/stake", &body, 2, 100);
        let receipts =
            execute_module_ops(&state, &dispatch, &[forged], 2, 100).await.unwrap();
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
        let receipts =
            execute_module_ops(&state, &dispatch, &[slash_op], 6, 100).await.unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        // Default SLASH_PERCENT=50 of 4000.
        assert_eq!(receipts[0].response["slashed"], "2000");
        let stake = state.get_validator_stake(&validator).await.unwrap().unwrap();
        assert_eq!(stake.stake, 2_000);
        assert_eq!(stake.status, "suspended");
        // Same evidence again (fresh nonce): rejected, no double slash.
        let slash_op2 = signed_op("/validator/slash", &slash_body, 4, 100);
        let receipts =
            execute_module_ops(&state, &dispatch, &[slash_op2], 7, 100).await.unwrap();
        assert!(!receipts[0].success);
        assert_eq!(
            state.get_validator_stake(&validator).await.unwrap().unwrap().stake,
            2_000
        );
        // Invalid evidence (identical hashes) rejected.
        let bad_body = serde_json::json!({
            "validator": validator,
            "evidence": {"a": a, "b": a},
        })
        .to_string();
        let bad_op = signed_op("/validator/slash", &bad_body, 5, 100);
        let receipts =
            execute_module_ops(&state, &dispatch, &[bad_op], 8, 100).await.unwrap();
        assert!(!receipts[0].success);
    }

    #[tokio::test]
    async fn validator_unsuspend_via_op_operator_and_cooldown() {
        // Operator = seed 11, same env value bridge/gamefi tests
        // install (env is process-global).
        let operator_key = SigningKey::from_bytes(&[11u8; 32]);
        let operator = addr_of(&operator_key);
        let operator12 = addr_of(&SigningKey::from_bytes(&[12u8; 32]));
        std::env::set_var(
            "OPERATOR_ADDRESSES",
            format!("{},{}", operator, operator12),
        );
        std::env::set_var("UNSUSPEND_COOLDOWN_BLOCKS", "10");
        std::env::set_var("MIN_VALIDATOR_STAKE", "1000");
        let state = WorldState::new_in_memory();
        let val_key = SigningKey::from_bytes(&[2u8; 32]);
        let validator = addr_of(&val_key);
        state.create_account(validator.clone(), 10_000).await;
        let dispatch = ModuleDispatch::new(|_op, _ts| {
            Box::pin(async { Err("dispatch must not be used for validator ops".to_string()) })
        });
        let stake_body =
            format!("{{\"validator\":\"{}\",\"amount\":4000}}", validator);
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
        let op =
            signed_op_with_key(&operator_key, "/validator/unsuspend", &body, 3, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 29, 100)
            .await
            .unwrap();
        assert!(!receipts[0].success, "{:?}", receipts[0].response);
        // Operator at/after cooldown, stake 2000 >= min 1000: ok.
        let op =
            signed_op_with_key(&operator_key, "/validator/unsuspend", &body, 4, 100);
        let receipts = execute_module_ops(&state, &dispatch, &[op], 30, 100)
            .await
            .unwrap();
        assert!(receipts[0].success, "{:?}", receipts[0].response);
        assert_eq!(receipts[0].response["status"], "active");
        assert_eq!(receipts[0].response["effective"], "next_epoch");
        let stake = state.get_validator_stake(&validator).await.unwrap().unwrap();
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
            "asset": "NUSA",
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
            "nusa-oracle-deviation:v1:{}:NUSA:{:016x}:{:016x}:1000",
            validator,
            3.0f64.to_bits(),
            2.0f64.to_bits()
        );
        let evidence_id = format!("0x{:x}", Sha256::digest(material.as_bytes()));
        let evidence = serde_json::json!({
            "evidence_id": evidence_id,
            "oracle": validator,
            "asset": "NUSA",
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
        let dispatch = ModuleDispatch::new(|_op, _ts| {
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
        recorded
            .as_object_mut()
            .unwrap()
            .remove("envelope");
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
        let stake = state.get_validator_stake(&validator).await.unwrap().unwrap();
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
        tampered["envelope"]["body"] = serde_json::json!(
            serde_json::json!({
                "oracle": validator, "asset": "NUSA",
                "price_usd": 2.05, "timestamp": 1000,
            })
            .to_string()
        );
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
        pool2.record_finalized(&[op.clone()], &[receipt]).await;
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
    async fn flush_once_per_block_and_weights_snapshot_committed() {
        let state = WorldState::new_in_memory();
        let flushes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flushes2 = flushes.clone();
        let dispatch = ModuleDispatch::with_flush(
            |_op, _ts| Box::pin(async { Ok((200, json!({"ok": true}))) }),
            move || {
                let f = flushes2.clone();
                Box::pin(async move {
                    f.fetch_add(1, Ordering::SeqCst);
                })
            },
        );
        let ops: Vec<ModuleOp> = (1..=3u64)
            .map(|n| signed_op("/token/create", "{}", 100 + n, 100))
            .collect();
        let outcome = execute_block_effects(&state, Some(&dispatch), &[], &ops, 1, 100)
            .await
            .unwrap();
        assert!(outcome.module_receipts.iter().all(|r| r.success));
        // One flush for the whole block, not one per op.
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
        // Epoch-0 weights snapshot row exists and is hashed.
        let snap = state
            .load_module_state("validator_weights")
            .await
            .unwrap()
            .expect("validator_weights snapshot");
        assert_eq!(snap["epoch"], json!(0));
        // Epoch-1 snapshot reflects recorded stake weights.
        let validators = vec!["nusa1a".to_string(), "nusa1b".to_string()];
        let weights: HashMap<String, u128> = HashMap::from([
            ("nusa1a".to_string(), 60u128),
            ("nusa1b".to_string(), 20u128),
        ]);
        state
            .save_validator_epoch(1, &validators, &weights, &[], 100)
            .await
            .unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        persist_validator_weights_snapshot(&state, 150).await.unwrap();
        let snap = state.load_module_state("validator_weights").await.unwrap().unwrap();
        assert_eq!(snap["epoch"], json!(1));
        assert_eq!(snap["weights"]["nusa1a"], json!("60"));
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);
    }
}
