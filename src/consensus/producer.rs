#![allow(dead_code)]

use crate::core::module_log::{BatchConfig, ModuleDispatch, ModuleMempool, ModuleRestoreHook};
use crate::core::{Block, Mempool, NusaTxReceipt, NusaTxV1, TransactionExecutor, WorldState};
use reqwest::Client;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::time::Duration;

pub struct BlockProducer {
    mempool: Arc<Mempool>,
    executor: Arc<TransactionExecutor>,
    validator_address: String,
    block_time_ms: u64,
    go_event_url: Option<String>,
    http_client: Client,
    /// False in BFT consensus mode (P2pNode produces); true
    /// for the single-node validator producer. (PoW mining
    /// mode was removed fail-closed in batch 71.)
    enabled: bool,
    /// Serializes interval production vs RPC produce_once calls.
    produce_lock: Mutex<()>,
    /// Phase 4: pending module ops + handler dispatch, injected by
    /// the RPC server. Single-node mode executes module ops through
    /// the same ordered log as consensus mode.
    module_mempool: std::sync::Mutex<Arc<ModuleMempool>>,
    module_dispatch: std::sync::Mutex<Option<ModuleDispatch>>,
    /// Phase 5/6: in-memory module-state restore hook for tx rollback.
    module_restore_hook: std::sync::Mutex<Option<ModuleRestoreHook>>,
    /// Phase 6: epoch length / minimum validator stake (same env
    /// as ConsensusConfig) so single-node mode records the same
    /// epoch set+weights snapshot at boundaries as consensus mode;
    /// a later switch to consensus then finds the epoch row.
    epoch_blocks: u64,
    min_validator_stake: u128,
    batch: BatchConfig,
}

impl BlockProducer {
    pub fn new(
        mempool: Arc<Mempool>,
        state: Arc<WorldState>,
        validator_address: String,
        block_time_ms: u64,
        enabled: bool,
    ) -> Self {
        // GO_EVENT_URL=off (or "none"/empty) disables the Go event push,
        // e.g. when running the Rust node standalone.
        let go_event_url = match std::env::var("GO_EVENT_URL") {
            Ok(v)
                if v.trim().is_empty()
                    || v.eq_ignore_ascii_case("off")
                    || v.eq_ignore_ascii_case("none") =>
            {
                None
            }
            Ok(v) => Some(v),
            Err(_) => Some("http://127.0.0.1:8081".to_string()),
        };
        BlockProducer {
            mempool,
            executor: Arc::new(TransactionExecutor::new(state)),
            validator_address,
            block_time_ms,
            go_event_url,
            http_client: Client::new(),
            enabled,
            produce_lock: Mutex::new(()),
            module_mempool: std::sync::Mutex::new(Arc::new(ModuleMempool::new())),
            module_dispatch: std::sync::Mutex::new(None),
            module_restore_hook: std::sync::Mutex::new(None),
            epoch_blocks: crate::core::module_log::resolve_epoch_blocks(
                std::env::var("EPOCH_BLOCKS").ok().as_deref(),
            ),
            // Batch 22: same resolution (default 1000 ZRAX,
            // production floor) as ConsensusConfig.
            min_validator_stake: crate::consensus::p2p::resolve_min_validator_stake(
                std::env::var("MIN_VALIDATOR_STAKE").ok().as_deref(),
                crate::consensus::p2p::production_network(&|k| std::env::var(k).ok()),
            ),
            batch: BatchConfig::from_env(),
        }
    }

    /// Phase 6: derive epoch set + weights + suspended from stake
    /// state, mirroring `P2pNode::derive_validator_set_and_weights`
    /// (static VALIDATORS env order + non-suspended stakers >=
    /// MIN_VALIDATOR_STAKE; base weight MIN_VALIDATOR_STAKE).
    async fn derive_epoch_snapshot(
        state: &WorldState,
        min_validator_stake: u128,
    ) -> Result<
        (
            Vec<String>,
            std::collections::HashMap<String, u128>,
            Vec<String>,
        ),
        String,
    > {
        // Batch 38 fail-closed: a failed stakes read must
        // abort the boundary block (rollback + retry), never
        // persist an epoch set derived from an empty stake
        // list — peers deriving the real set would diverge
        // on quorum for the whole next epoch.
        let stakes = state.list_validator_stakes().await?;
        let static_validators: Vec<String> = std::env::var("VALIDATORS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let max_active = crate::consensus::p2p::resolve_max_active_validators(
            std::env::var("MAX_ACTIVE_VALIDATORS").ok().as_deref(),
        );
        let (set, weights, excluded) = crate::consensus::p2p::select_top_n_validators(
            &stakes,
            &static_validators,
            min_validator_stake,
            max_active,
        );
        Ok((set, weights, excluded.into_iter().collect()))
    }

    pub async fn start(&self) {
        if !self.enabled {
            println!("🏭 Block producer disabled (BFT consensus produces blocks)");
            return;
        }
        match self.executor.state().try_latest_block().await {
            Ok(Some(tip)) => println!(
                "🏭 Block Producer started (batch window: {:?}, max {} ops / {} txs), resuming from tip #{} {}",
                self.batch.window, self.batch.max_module_ops, self.batch.max_txs, tip.height, tip.hash
            ),
            Ok(None) => println!("🏭 Block Producer started (batch window: {:?}), no tip yet", self.batch.window),
            Err(e) => eprintln!("⛔ Block Producer: tip unreadable ({}); production will fail closed until the DB is fixed", e),
        }
        // Phase 7: poll mempools, produce when batch full or window elapsed.
        let _ = self.block_time_ms;
        let mut batch_since: Option<std::time::Instant> = None;
        loop {
            let module_pool = self.module_mempool.lock().unwrap().clone();
            let module_pending = module_pool.size().await;
            let tx_pending = self.mempool.size().await;
            if module_pending + tx_pending == 0 {
                batch_since = None;
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            let full =
                module_pending >= self.batch.max_module_ops || tx_pending >= self.batch.max_txs;
            let since = *batch_since.get_or_insert_with(std::time::Instant::now);
            if full || since.elapsed() >= self.batch.window {
                batch_since = None;
                self.produce_block_internal().await;
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    /// Phase 4: inject the RPC server's shared module mempool and
    /// handler dispatch.
    pub fn set_module_runtime(&self, mempool: Arc<ModuleMempool>, dispatch: ModuleDispatch) {
        // Phase 5: persist pending ops/receipts; recover pending
        // ops from before a restart into the shared mempool.
        mempool.attach_state(self.executor.state().clone());
        let recover_pool = mempool.clone();
        tokio::spawn(async move {
            recover_pool.recover_pending().await;
        });
        *self.module_mempool.lock().unwrap() = mempool;
        *self.module_dispatch.lock().unwrap() = Some(dispatch);
    }

    /// Phase 5/6: wire the in-memory module-state restore hook
    /// (RPC server reloads each module service from persisted
    /// snapshots after a transaction rollback).
    pub fn set_module_state_restore_hook(&self, hook: ModuleRestoreHook) {
        *self.module_restore_hook.lock().unwrap() = Some(hook);
    }

    pub async fn produce_once(&self) -> bool {
        self.produce_block_internal().await
    }

    async fn produce_block_internal(&self) -> bool {
        if !self.enabled {
            return false;
        }
        let _guard = self.produce_lock.lock().await;

        // Height and parent always come from the stored chain tip, never
        // from an in-memory counter: no gaps when the mempool is empty,
        // and a restart resumes exactly where the DB left off.
        // Batch 40: distinguish empty chain from corrupt
        // tip; either way production fails closed.
        let tip = match self.executor.state().try_latest_block().await {
            Ok(Some(tip)) => tip,
            Ok(None) => {
                eprintln!("⚠️ No genesis block in DB; cannot produce");
                return false;
            }
            Err(e) => {
                eprintln!("⛔ Tip unreadable/corrupt; refusing to produce: {}", e);
                return false;
            }
        };
        let Some(block_number) = tip.height.checked_add(1) else {
            eprintln!("⛔ Tip height overflow; refusing to produce");
            return false;
        };
        let Some(block_number_u64) = crate::core::state::height_u64(block_number) else {
            eprintln!(
                "⛔ Block height {} exceeds u64; refusing to produce",
                block_number
            );
            return false;
        };
        let parent_hash = tip.hash.clone();

        let module_mempool = self.module_mempool.lock().unwrap().clone();
        let module_ops = module_mempool.peek(self.batch.max_module_ops).await;
        let module_dispatch = self.module_dispatch.lock().unwrap().clone();
        if !module_ops.is_empty()
            && module_dispatch.is_none()
            && module_ops
                .iter()
                .any(|op| !crate::core::module_log::is_validator_path(&op.path))
        {
            eprintln!("⚠️ Module ops pending but dispatch not wired; waiting");
            return false;
        }
        // Peek (do not drain) so a rolled-back apply leaves txs
        // queued for the next attempt.
        let mut transactions = self.mempool.peek_transactions(self.batch.max_txs).await;
        transactions.truncate(crate::core::nusa_tx::evm_gas_bounded_prefix_len(
            &transactions,
        ));
        if transactions.is_empty() && module_ops.is_empty() {
            // Nothing to do; the next block stays `block_number`.
            return false;
        }

        println!(
            "🔄 Block #{}: Processing {} transactions...",
            block_number,
            transactions.len()
        );
        let start_time = std::time::Instant::now();
        let state = self.executor.state().clone();
        let hook = self.module_restore_hook.lock().unwrap().clone();
        let validator_address = self.validator_address.clone();
        let ops_for_rollback = module_ops.clone();
        let apply_state = state.clone();
        let epoch_blocks = self.epoch_blocks;
        let min_validator_stake = self.min_validator_stake;
        let _exec_guard = crate::core::module_log::execution_guard().await;
        // Batch 38 fail-closed: never produce a block whose
        // payload commits to an empty prev state hash
        // because the hash computation failed — the local
        // chain would advance on a payload every peer
        // rejects at the prev-hash check. Abort and retry
        // next window; txs/ops stay queued (peeked, not
        // drained).
        let module_state_hash_prev = match state.module_state_hash().await {
            Ok(hash) => hash,
            Err(e) => {
                eprintln!(
                    "⚠️ Block #{} aborted: prev state hash failed: {}",
                    block_number, e
                );
                return false;
            }
        };
        // Phase 6 atomic apply: txs + module ops + block row + tx
        // rows + payload + receipts in ONE ambient Postgres
        // transaction. Any failure (including NUSA_FAIL_APPLY_AT
        // injection) or crash before commit leaves no partial
        // state; txs/ops stay queued.
        // Batch 23: same hook also serves per-op savepoint
        // rollback inside execute_block_effects.
        let hook_for_ops = hook.clone();
        let applied = crate::core::module_log::with_block_tx(
            &state,
            hook.as_ref(),
            &ops_for_rollback,
            crate::core::module_log::TxKind::Apply,
            || async move {
                let mut block = Block::new(block_number, parent_hash, validator_address.clone());
                // Deterministic order: unbonding releases, native
                // txs, module ops (execute_block_effects). Block
                // hash commits successful txs + all module op ids,
                // as phase 4.
                let outcome = crate::core::module_log::execute_block_effects_with_context_and_hook(
                    &apply_state,
                    module_dispatch.as_ref(),
                    hook_for_ops.as_ref(),
                    &transactions,
                    &module_ops,
                    block_number_u64,
                    block.timestamp,
                    Some(&validator_address),
                    None,
                )
                .await?;
                // Hash is not observed until set_module_state_hashes below.
                // Collect final contents once instead of rehashing every
                // growing prefix. Keep exactly the prior order and filter:
                // all module ids, only successful transaction hashes.
                block.module_op_ids = module_ops.iter().map(|op| op.id()).collect();
                let mut successful_count = 0usize;
                let mut failed_count = 0usize;
                for (tx, receipt) in transactions.iter().zip(outcome.tx_receipts.iter()) {
                    if receipt.status {
                        block.transactions.push(tx.clone());
                        successful_count += 1;
                    } else {
                        failed_count += 1;
                        if let Some(err) = &receipt.error {
                            println!(
                                "    ❌ Transaction {} failed: {}",
                                &tx.hash[..16.min(tx.hash.len())],
                                err
                            );
                        }
                    }
                }
                block.set_module_state_hashes(
                    module_state_hash_prev.clone(),
                    outcome.post_state_hash.clone(),
                );
                apply_state
                    .insert_block(
                        block.number,
                        &block.hash,
                        &block.parent_hash,
                        block.timestamp,
                        block.transactions.len(),
                    )
                    .await?;
                crate::core::module_log::fail_point("after_block_insert")?;
                crate::core::module_log::crash_point("after_block_insert").await;
                apply_state
                    .insert_transactions(block.number, &transactions, &outcome.tx_receipts)
                    .await?;
                let payload = crate::consensus::BlockPayload {
                    height: crate::core::state::height_u64(block.number).unwrap_or(u64::MAX),
                    hash: block.hash.clone(),
                    prev_hash: block.parent_hash.clone(),
                    timestamp: block.timestamp,
                    proposer: validator_address,
                    block_proposer: None,
                    round: 0,
                    txs: block
                        .transactions
                        .iter()
                        .map(|tx| format!("0x{}", hex::encode(tx.encode_signed())))
                        .collect(),
                    precommits: Vec::new(),
                    module_ops: module_ops.clone(),
                    module_state_hash_prev,
                    module_state_hash: outcome.post_state_hash.clone(),
                    module_state_hash_post: outcome.post_state_hash.clone(),
                    last_commit_signers: Vec::new(),
                    last_commit_votes: Vec::new(),
                };
                let payload_json = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
                apply_state
                    .save_block_payload(block.number, &payload_json)
                    .await?;
                apply_state
                    .persist_receipts(&module_ops, &outcome.module_receipts)
                    .await?;
                // Phase 6 epoch boundary: snapshot next epoch's
                // set + weights + suspended inside this block's
                // transaction, mirroring consensus apply.
                if (block_number + 1) % epoch_blocks.max(1) as u128 == 0 {
                    let next_epoch = crate::core::state::height_u64(
                        (block_number + 1) / epoch_blocks.max(1) as u128,
                    )
                    .unwrap_or(u64::MAX);
                    let (set, weights, suspended) =
                        Self::derive_epoch_snapshot(&apply_state, min_validator_stake).await?;
                    apply_state
                        .save_validator_epoch(
                            next_epoch,
                            &set,
                            &weights,
                            &suspended,
                            block_number_u64.saturating_add(1),
                        )
                        .await?;
                    println!(
                        "🗳️ Epoch {} validator set from h{}: {:?} weights={:?} suspended={:?}",
                        next_epoch,
                        block_number + 1,
                        set,
                        weights,
                        suspended
                    );
                }
                Ok::<_, String>((
                    block,
                    transactions,
                    outcome.tx_receipts,
                    module_ops,
                    outcome.module_receipts,
                    successful_count,
                    failed_count,
                ))
            },
        )
        .await;
        let (
            block,
            transactions,
            receipts,
            module_ops,
            module_receipts,
            successful_count,
            failed_count,
        ) = match applied {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "⚠️ Block #{} apply failed and rolled back: {}",
                    block_number, e
                );
                return false;
            }
        };
        // Success (transaction committed): drain mempools, record
        // receipts in memory (already persisted inside the block
        // transaction; record_finalized re-persists idempotently
        // and wakes waiters).
        let hashes: Vec<String> = transactions.iter().map(|t| t.hash.clone()).collect();
        self.mempool.remove_transactions(&hashes).await;
        if !module_ops.is_empty() {
            module_mempool
                .record_finalized(&module_ops, &module_receipts)
                .await;
        }
        println!(
            "✅ Block #{} produced | ⏱️ {:.3}s exec | 📊 {} successful, {} failed | 📦 {} txs | 🔗 Hash: {} | prev: {}",
            block.number,
            start_time.elapsed().as_secs_f32(),
            successful_count,
            failed_count,
            block.transactions.len(),
            block.hash,
            block.parent_hash
        );
        self.emit_go_events(
            &block,
            &transactions,
            &receipts,
            successful_count,
            failed_count,
        )
        .await;
        true
    }

    /// Current chain height from the stored tip (genesis
    /// = 0). Batch 41: fallible — corrupt tip is an error,
    /// not a fake genesis height. (No production callers
    /// at batch 41; kept honest for future ones.)
    pub async fn get_current_block_number(&self) -> Result<u128, String> {
        Ok(self
            .executor
            .state()
            .try_latest_block()
            .await?
            .map(|tip| tip.height)
            .unwrap_or(0))
    }

    async fn emit_go_events(
        &self,
        block: &Block,
        transactions: &[NusaTxV1],
        receipts: &[NusaTxReceipt],
        successful: usize,
        failed: usize,
    ) {
        if self.go_event_url.is_none() {
            return;
        }
        let block_event = BlockProducedEvent {
            height: crate::core::state::height_u64(block.number).unwrap_or(u64::MAX),
            hash: block.hash.clone(),
            prev_hash: block.parent_hash.clone(),
            ts: block.timestamp,
            tx_count: block.transactions.len() as u32,
            successful,
            failed,
        };

        let block_event_id = format!("block:{}:{}", block.number, block.hash);
        self.post_event("/v1/events/block_produced", &block_event, &block_event_id)
            .await;

        for (tx, receipt) in transactions.iter().zip(receipts.iter()) {
            let status = if receipt.status { "success" } else { "failed" };
            let tx_event = TxAppliedEvent {
                hash: tx.hash.clone(),
                height: crate::core::state::height_u64(receipt.height).unwrap_or(u64::MAX),
                from: tx.from.clone(),
                to: tx.to.clone(),
                amount: tx.amount.to_string(),
                fee: tx.fee.to_string(),
                sequence: tx.sequence,
                status: status.to_string(),
                ts: receipt.ts,
            };
            let tx_event_id = format!("tx:{}", tx.hash);
            self.post_event("/v1/events/tx_applied", &tx_event, &tx_event_id)
                .await;
        }
    }

    async fn post_event<T: Serialize>(&self, path: &str, payload: &T, event_id: &str) {
        let base = match &self.go_event_url {
            Some(url) => url.trim_end_matches('/'),
            None => return,
        };
        let suffix = path.trim_start_matches('/');
        let url = format!("{}/{}", base, suffix);
        let mut attempt = 0;
        let mut backoff_ms = 200u64;
        loop {
            attempt += 1;
            let mut request = self
                .http_client
                .post(&url)
                .header("Idempotency-Key", event_id);
            // Batch 24: Go sidecar event ingestion requires this
            // token when a DB is configured (fail-closed there).
            if let Ok(token) = std::env::var("GO_EVENT_TOKEN") {
                let token = token.trim().to_string();
                if !token.is_empty() {
                    request = request.header("Authorization", format!("Bearer {}", token));
                }
            }
            let resp = request.json(payload).send().await;
            match resp {
                Ok(r) if r.status().is_success() => break,
                Ok(r) => {
                    eprintln!(
                        "⚠️ Go event push failed (status {}), attempt {}",
                        r.status(),
                        attempt
                    );
                }
                Err(err) => {
                    eprintln!("⚠️ Go event push error (attempt {}): {}", attempt, err);
                }
            }
            if attempt >= 5 {
                eprintln!("⚠️ Giving up on event {}", event_id);
                break;
            }
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms * 2).min(2000);
        }
    }
}

#[derive(Serialize)]
struct BlockProducedEvent {
    height: u64,
    hash: String,
    prev_hash: String,
    ts: i64,
    tx_count: u32,
    successful: usize,
    failed: usize,
}

#[derive(Serialize)]
struct TxAppliedEvent {
    hash: String,
    height: u64,
    from: String,
    to: String,
    amount: String,
    fee: String,
    sequence: u64,
    status: String,
    ts: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::auth;
    use crate::core::module_log::{AdmitOutcome, ModuleOp};
    use crate::core::nusa_tx::{active_chain_id, sign_nusa_tx};
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    fn addr(key: &SigningKey) -> String {
        NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes())
    }

    fn signed_op(key: &SigningKey, nonce: u64, fail: bool) -> ModuleOp {
        let path = "/token/create";
        let body = serde_json::json!({"creator": addr(key), "fail": fail}).to_string();
        let timestamp = chrono::Utc::now().timestamp();
        let headers: HashMap<String, String> =
            auth::sign_request(key, "POST", path, body.as_bytes(), nonce, timestamp)
                .into_iter()
                .collect();
        ModuleOp {
            path: path.into(),
            query: String::new(),
            body,
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            nonce,
            timestamp,
            chain_id: active_chain_id(),
            pq_pubkey: headers.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: headers.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        }
    }

    #[tokio::test]
    async fn produce_once_hash_matches_incremental_mixed_success_and_failure() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(10));
        let modules = Arc::new(ModuleMempool::new());
        let sender = SigningKey::from_bytes(&[1; 32]);
        let unfunded = SigningKey::from_bytes(&[2; 32]);
        let recipient = addr(&SigningKey::from_bytes(&[3; 32]));
        let validator = addr(&SigningKey::from_bytes(&[4; 32]));
        state.create_account(addr(&sender), 100).await;
        state.create_account(addr(&unfunded), 1).await;
        let first = sign_nusa_tx(
            &sender,
            recipient.clone(),
            10,
            1,
            0,
            vec![],
            active_chain_id(),
        );
        let failed = sign_nusa_tx(
            &unfunded,
            recipient.clone(),
            10,
            1,
            0,
            vec![],
            active_chain_id(),
        );
        let second = sign_nusa_tx(&sender, recipient, 20, 1, 1, vec![], active_chain_id());
        for tx in [&first, &failed, &second] {
            mempool.add_transaction(tx.clone()).await.unwrap();
        }

        let mut producer = BlockProducer::new(
            mempool.clone(),
            state.clone(),
            validator.clone(),
            12_000,
            true,
        );
        producer.go_event_url = None; // No external network.
        producer.epoch_blocks = 100;
        producer.batch.max_txs = 10;
        producer.batch.max_module_ops = 10;
        let dispatch: ModuleDispatch = Arc::new(|op, _ts| {
            Box::pin(async move {
                let body: serde_json::Value = serde_json::from_str(&op.body).unwrap();
                if body["fail"] == true {
                    Ok((200, serde_json::json!({"error": "intentional failure"})))
                } else {
                    Ok((200, serde_json::json!({"success": true})))
                }
            })
        });
        // Wire a test-only in-memory dispatcher without the asynchronous
        // restart recovery task; persistence and finalization still use
        // the same attached state in the real producer entry point.
        modules.attach_state(state.clone());
        *producer.module_mempool.lock().unwrap() = modules.clone();
        *producer.module_dispatch.lock().unwrap() = Some(dispatch);
        let op_a = signed_op(&sender, 1, true);
        let op_b = signed_op(&sender, 2, false);
        assert!(op_a.verify(None).is_ok());
        assert!(op_b.verify(None).is_ok());
        assert!(matches!(
            modules.admit(op_a.clone()).await,
            AdmitOutcome::New
        ));
        assert!(matches!(
            modules.admit(op_b.clone()).await,
            AdmitOutcome::New
        ));

        assert!(producer.produce_once().await);
        let payload: crate::consensus::BlockPayload =
            serde_json::from_value(state.load_block_payload(1).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            payload.txs,
            vec![
                format!("0x{}", hex::encode(first.encode_signed())),
                format!("0x{}", hex::encode(second.encode_signed())),
            ],
            "failed transfer is persisted as a receipt, not committed in dev block contents",
        );
        assert_eq!(
            payload
                .module_ops
                .iter()
                .map(ModuleOp::id)
                .collect::<Vec<_>>(),
            vec![op_a.id(), op_b.id()]
        );
        assert_eq!(state.get_tx(&failed.hash).await.unwrap().status, "failed");
        assert_eq!(state.get_tx(&first.hash).await.unwrap().status, "success");
        assert_eq!(state.get_tx(&second.hash).await.unwrap().status, "success");
        assert!(
            !state
                .load_receipt(&op_a.id())
                .await
                .unwrap()
                .unwrap()
                .success
        );
        assert!(
            state
                .load_receipt(&op_b.id())
                .await
                .unwrap()
                .unwrap()
                .success
        );
        assert_eq!(mempool.size().await, 0);
        assert_eq!(modules.size().await, 0);

        // Recreate the old per-item hashing on the actual persisted payload.
        let mut legacy = Block::new(1, payload.prev_hash.clone(), validator);
        legacy.timestamp = payload.timestamp;
        for op in &payload.module_ops {
            legacy.add_module_op(op.id());
        }
        for tx in [first, second] {
            legacy.add_transaction(tx);
        }
        legacy.set_module_state_hashes(
            payload.module_state_hash_prev,
            payload.module_state_hash_post,
        );
        assert!(legacy.verify());
        assert_eq!(legacy.hash, payload.hash);
        assert_eq!(state.latest_block().await.unwrap().hash, payload.hash);
    }
}
