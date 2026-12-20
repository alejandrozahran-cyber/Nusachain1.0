#![allow(dead_code)]

use std::sync::Arc;
use reqwest::Client;
use serde::Serialize;
use tokio::sync::Mutex;
use tokio::time::Duration;
use crate::core::module_log::{BatchConfig, ModuleDispatch, ModuleMempool, ModuleRestoreHook};
use crate::core::{Block, Mempool, TransactionExecutor, WorldState, NusaTxReceipt, NusaTxV1};

pub struct BlockProducer {
    mempool: Arc<Mempool>,
    executor: Arc<TransactionExecutor>,
    validator_address: String,
    block_time_ms: u64,
    go_event_url: Option<String>,
    http_client: Client,
    /// False when MINING_MODE is on: the miner is then the single block
    /// producer, so the validator producer must not compete for heights.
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
    /// Phase 7 batching window/caps (env, see BatchConfig).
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
            Ok(v) if v.trim().is_empty() || v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none") => None,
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
            epoch_blocks: std::env::var("EPOCH_BLOCKS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(100),
            min_validator_stake: std::env::var("MIN_VALIDATOR_STAKE")
                .ok()
                .and_then(|v| v.trim().parse::<u128>().ok())
                .unwrap_or(1_000_000_000_000),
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
    ) -> (
        Vec<String>,
        std::collections::HashMap<String, u128>,
        Vec<String>,
    ) {
        let stakes = state.list_validator_stakes().await.unwrap_or_default();
        let suspended: std::collections::HashSet<String> = stakes
            .iter()
            .filter(|s| s.status == "suspended")
            .map(|s| s.validator.clone())
            .collect();
        let static_validators: Vec<String> = std::env::var("VALIDATORS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut set: Vec<String> = static_validators
            .iter()
            .filter(|v| !suspended.contains(v.as_str()))
            .cloned()
            .collect();
        let mut staked: Vec<&crate::core::state::ValidatorStake> = stakes
            .iter()
            .filter(|s| {
                s.status != "suspended"
                    && s.stake >= min_validator_stake
                    && !set.contains(&s.validator)
            })
            .collect();
        staked.sort_by(|a, b| a.validator.cmp(&b.validator));
        for s in staked {
            set.push(s.validator.clone());
        }
        if set.is_empty() {
            set = static_validators;
        }
        let stake_tuples: Vec<(String, u128, bool)> = stakes
            .iter()
            .map(|s| (s.validator.clone(), s.stake, s.status == "suspended"))
            .collect();
        let (weights, suspended) = crate::consensus::bft::weights_from_stakes(
            &set,
            &stake_tuples,
            min_validator_stake,
        );
        (set, weights, suspended.into_iter().collect())
    }

    pub async fn start(&self) {
        if !self.enabled {
            println!("🏭 Block producer disabled (MINING_MODE: miner produces blocks)");
            return;
        }
        match self.executor.state().latest_block().await {
            Some(tip) => println!(
                "🏭 Block Producer started (batch window: {:?}, max {} ops / {} txs per block), resuming from tip #{} {}",
                self.batch.window, self.batch.max_module_ops, self.batch.max_txs, tip.height, tip.hash
            ),
            None => println!("🏭 Block Producer started (batch window: {:?}), no tip yet", self.batch.window),
        }
        // Phase 7: no fixed block interval. Poll the in-memory
        // mempools (cheap, no DB) and produce as soon as a batch is
        // full or the batching window since first-seen work elapses
        // (default 5 ms, BLOCK_BATCH_WINDOW_MS), so a lone sequential
        // op finalizes in ~window + execution instead of waiting out
        // the old 500 ms interval. `block_time_ms` is retained as a
        // constructor parameter for compatibility and no longer
        // gates production.
        let _ = self.block_time_ms;
        let mut batch_since: Option<std::time::Instant> = None;
        loop {
            let module_pool = self.module_mempool.lock().unwrap().clone();
            let module_pending = module_pool.size().await;
            let tx_pending = self.mempool.size().await;
            let work = module_pending + tx_pending;
            if work == 0 {
                batch_since = None;
                tokio::time::sleep(Duration::from_millis(2)).await;
                continue;
            }
            let full = module_pending >= self.batch.max_module_ops
                || tx_pending >= self.batch.max_txs;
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
    pub fn set_module_runtime(
        &self,
        mempool: Arc<ModuleMempool>,
        dispatch: ModuleDispatch,
    ) {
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
        let tip = match self.executor.state().latest_block().await {
            Some(tip) => tip,
            None => {
                eprintln!("⚠️ No genesis block in DB; cannot produce");
                return false;
            }
        };
        let block_number = tip.height + 1;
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
        let transactions = self.mempool.peek_transactions(self.batch.max_txs).await;
        if transactions.is_empty() && module_ops.is_empty() {
            // Nothing to do; the next block stays `block_number`.
            return false;
        }

        println!("🔄 Block #{}: Processing {} transactions...", block_number, transactions.len());
        let start_time = std::time::Instant::now();
        let state = self.executor.state().clone();
        // Parent state hash BEFORE execution (phase 4 computed it
        // after native txs, which made it not the parent hash).

        let hook = self.module_restore_hook.lock().unwrap().clone();
        let validator_address = self.validator_address.clone();
        let ops_for_rollback = module_ops.clone();
        let apply_state = state.clone();
        let epoch_blocks = self.epoch_blocks;
        let min_validator_stake = self.min_validator_stake;
        let _exec_guard = crate::core::module_log::execution_guard().await;
        // Prev-state hash under the execution guard: must not
        // observe another ambient transaction's uncommitted state.
        let module_state_hash_prev = state.module_state_hash().await.unwrap_or_default();
        // Phase 6 atomic apply: txs + module ops + block row + tx
        // rows + payload + receipts in ONE ambient Postgres
        // transaction. Any failure (including NUSA_FAIL_APPLY_AT
        // injection) or crash before commit leaves no partial
        // state; txs/ops stay queued.
        let applied = crate::core::module_log::with_block_tx(
            &state,
            hook.as_ref(),
            &ops_for_rollback,
            crate::core::module_log::TxKind::Apply,
            || async move {
                let mut block =
                    Block::new(block_number, parent_hash, validator_address.clone());
                // Deterministic order: unbonding releases, native
                // txs, module ops (execute_block_effects). Block
                // hash commits successful txs + all module op ids,
                // as phase 4.
                let outcome = crate::core::module_log::execute_block_effects(
                    &apply_state,
                    module_dispatch.as_ref(),
                    &transactions,
                    &module_ops,
                    block_number as u64,
                    block.timestamp,
                )
                .await?;
                for op in &module_ops {
                    block.add_module_op(op.id());
                }
                let mut successful_count = 0usize;
                let mut failed_count = 0usize;
                for (tx, receipt) in transactions.iter().zip(outcome.tx_receipts.iter()) {
                    if receipt.status {
                        block.add_transaction(tx.clone());
                        successful_count += 1;
                    } else {
                        failed_count += 1;
                        if let Some(err) = &receipt.error {
                            println!("    ❌ Transaction {} failed: {}", &tx.hash[..16.min(tx.hash.len())], err);
                        }
                    }
                }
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
                // Phase 7: commit the epoch weights hash in the
                // stored payload, mirroring consensus proposals.
                let epoch = (block.number as u64) / epoch_blocks.max(1);
                let weights_hash = if epoch == 0 {
                    let validators: Vec<String> = std::env::var("VALIDATORS")
                        .unwrap_or_default()
                        .split(',')
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty())
                        .collect();
                    crate::consensus::bft::weights_hash(
                        &validators,
                        None,
                        &std::collections::HashSet::new(),
                    )
                } else {
                    match apply_state.load_validator_epoch(epoch).await {
                        Ok(Some(record)) => {
                            let suspended: std::collections::HashSet<String> =
                                record.suspended.into_iter().collect();
                            let weights = if record.weights.is_empty() {
                                None
                            } else {
                                Some(record.weights)
                            };
                            crate::consensus::bft::weights_hash(
                                &record.validators,
                                weights.as_ref(),
                                &suspended,
                            )
                        }
                        _ => String::new(),
                    }
                };
                let payload = crate::consensus::BlockPayload {
                    height: block.number as u64,
                    hash: block.hash.clone(),
                    prev_hash: block.parent_hash.clone(),
                    timestamp: block.timestamp,
                    proposer: validator_address,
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
                    weights_hash,
                    valid_round: -1,
                };
                let payload_json =
                    serde_json::to_value(&payload).map_err(|e| e.to_string())?;
                apply_state.save_block_payload(block.number, &payload_json).await?;
                apply_state
                    .persist_receipts(&module_ops, &outcome.module_receipts)
                    .await?;
                // Phase 6 epoch boundary: snapshot next epoch's
                // set + weights + suspended inside this block's
                // transaction, mirroring consensus apply.
                if (block_number + 1) % epoch_blocks.max(1) as u128 == 0 {
                    let next_epoch =
                        ((block_number + 1) / epoch_blocks.max(1) as u128) as u64;
                    let (set, weights, suspended) = Self::derive_epoch_snapshot(
                        &apply_state,
                        min_validator_stake,
                    )
                    .await;
                    apply_state
                        .save_validator_epoch(
                            next_epoch,
                            &set,
                            &weights,
                            &suspended,
                            (block_number + 1) as u64,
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
        let (block, transactions, receipts, module_ops, module_receipts, successful_count, failed_count) =
            match applied {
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
        // transaction; phase 7 records locally without re-persisting
        // and wakes waiters).
        let hashes: Vec<String> = transactions.iter().map(|t| t.hash.clone()).collect();
        self.mempool.remove_transactions(&hashes).await;
        if !module_ops.is_empty() {
            module_mempool
                .record_finalized_local(&module_ops, &module_receipts)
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
        self.emit_go_events(&block, &transactions, &receipts, successful_count, failed_count).await;
        true
    }

    /// Current chain height from the stored tip (genesis = 0).
    pub async fn get_current_block_number(&self) -> u128 {
        self.executor
            .state()
            .latest_block()
            .await
            .map(|tip| tip.height)
            .unwrap_or(0)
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
            height: block.number as u64,
            hash: block.hash.clone(),
            prev_hash: block.parent_hash.clone(),
            ts: block.timestamp,
            tx_count: block.transactions.len() as u32,
            successful,
            failed,
        };

        let block_event_id = format!("block:{}:{}", block.number, block.hash);
        self.post_event("/v1/events/block_produced", &block_event, &block_event_id).await;

        for (tx, receipt) in transactions.iter().zip(receipts.iter()) {
            let status = if receipt.status { "success" } else { "failed" };
            let tx_event = TxAppliedEvent {
                hash: tx.hash.clone(),
                height: receipt.height as u64,
                from: tx.from.clone(),
                to: tx.to.clone(),
                amount: tx.amount.to_string(),
                fee: tx.fee.to_string(),
                sequence: tx.sequence,
                status: status.to_string(),
                ts: receipt.ts,
            };
            let tx_event_id = format!("tx:{}", tx.hash);
            self.post_event("/v1/events/tx_applied", &tx_event, &tx_event_id).await;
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
            let resp = self.http_client
                .post(&url)
                .header("Idempotency-Key", event_id)
                .json(payload)
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => break,
                Ok(r) => {
                    eprintln!("⚠️ Go event push failed (status {}), attempt {}", r.status(), attempt);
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
