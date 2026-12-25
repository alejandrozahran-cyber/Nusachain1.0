//! Transaction executor + batch 7 production wiring of every executor
//! variant behind one node config flag.
//!
//! `NUSA_EXECUTOR_MODE` selects how a block's native txs execute in
//! the live path (`module_log::execute_block_effects_with_context`,
//! used by the block producer, BFT apply and speculative execution):
//!
//! - `sequential` (default): ordered `apply_nusa_tx`, one by one.
//! - `block-stm`: optimistic parallel candidates against a versioned
//!   snapshot, conflict abort/retry, deterministic ordered commit.
//! - `block-stm-optimized`: same semantics, parallel state prefetch.
//! - `parallel`: parallel signature/hash pre-verification, then
//!   deterministic ordered apply (receipt order = block order).
//! - `batched` / `fast` / `mega`: de-quarantined variants, real apply.
//! - `extreme`: parallel signature verification that *rejects*
//!   invalid signatures, then ordered apply of the valid subset.
//!
//! Every mode except `extreme` is receipt-status and final-state
//! equivalent to `sequential` on the same ordered tx set (tested
//! below on a mixed valid/conflicting/failing set). `extreme` is
//! stricter: a tx with an invalid signature that somehow reached
//! block execution fails instead of applying, so all validators must
//! run the same mode (as with any execution config). An unset or
//! unrecognized value falls back to `sequential` with a warning —
//! never to a faster-but-different path.

use super::block_stm::BlockSTM;
use super::block_stm_optimized::BlockSTMOptimized;
use super::executor_batched::BatchedExecutor;
use super::executor_extreme::ExtremeExecutor;
use super::executor_fast::FastExecutor;
use super::executor_mega::MegaExecutor;
use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::state::WorldState;
use chrono::Utc;
use rayon::prelude::*;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorMode {
    Sequential,
    BlockStm,
    BlockStmOptimized,
    Parallel,
    Batched,
    Fast,
    Mega,
    Extreme,
}

impl ExecutorMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sequential" | "seq" | "" => Some(Self::Sequential),
            "block-stm" | "block_stm" | "blockstm" => Some(Self::BlockStm),
            "block-stm-optimized" | "block_stm_optimized" => Some(Self::BlockStmOptimized),
            "parallel" => Some(Self::Parallel),
            "batched" => Some(Self::Batched),
            "fast" => Some(Self::Fast),
            "mega" => Some(Self::Mega),
            "extreme" => Some(Self::Extreme),
            _ => None,
        }
    }

    pub fn from_env() -> Self {
        match std::env::var("NUSA_EXECUTOR_MODE") {
            Ok(v) => Self::parse(&v).unwrap_or_else(|| {
                eprintln!("⚠️ NUSA_EXECUTOR_MODE={v:?} not recognized; falling back to sequential");
                Self::Sequential
            }),
            Err(_) => Self::Sequential,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sequential => "sequential",
            Self::BlockStm => "block-stm",
            Self::BlockStmOptimized => "block-stm-optimized",
            Self::Parallel => "parallel",
            Self::Batched => "batched",
            Self::Fast => "fast",
            Self::Mega => "mega",
            Self::Extreme => "extreme",
        }
    }
}

pub struct TransactionExecutor {
    state: Arc<WorldState>,
    mode: ExecutorMode,
}

impl TransactionExecutor {
    /// Executor with the mode from `NUSA_EXECUTOR_MODE`
    /// (default `sequential`).
    pub fn new(state: Arc<WorldState>) -> Self {
        Self::with_mode(state, ExecutorMode::from_env())
    }

    pub fn with_mode(state: Arc<WorldState>, mode: ExecutorMode) -> Self {
        TransactionExecutor { state, mode }
    }

    pub fn mode(&self) -> ExecutorMode {
        self.mode
    }

    pub fn state(&self) -> &Arc<WorldState> {
        &self.state
    }

    pub async fn execute(&self, tx: &NusaTxV1, block_number: u64) -> NusaTxReceipt {
        self.execute_at_timestamp(tx, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_at_timestamp(
        &self,
        tx: &NusaTxV1,
        block_number: u64,
        block_ts: i64,
    ) -> NusaTxReceipt {
        match super::evm_state::apply_tx_full(&self.state, tx, block_number, block_ts).await {
            Ok(outcome) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: outcome.success,
                error: outcome.error,
                ts: block_ts,
                fee_charged: true,
            },
            Err(e) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: false,
                error: Some(format!("Execution failed: {}", e)),
                ts: block_ts,
                fee_charged: false,
            },
        }
    }

    /// Execute a block's txs in the configured mode. Receipt order
    /// always matches input order; every receipt carries the block
    /// timestamp (deterministic across validators).
    pub async fn execute_batch(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_batch_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_batch_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        match self.mode {
            ExecutorMode::Sequential => {
                let mut receipts = Vec::with_capacity(transactions.len());
                for tx in &transactions {
                    receipts.push(self.execute_at_timestamp(tx, block_number, block_ts).await);
                }
                receipts
            }
            ExecutorMode::BlockStm => {
                BlockSTM::new(Arc::clone(&self.state))
                    .execute_parallel_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::BlockStmOptimized => {
                BlockSTMOptimized::new(Arc::clone(&self.state))
                    .execute_parallel_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::Parallel => {
                self.execute_parallel_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::Batched => {
                BatchedExecutor::new(Arc::clone(&self.state))
                    .execute_batched_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::Fast => {
                FastExecutor::new(Arc::clone(&self.state))
                    .execute_batch_fast_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::Mega => {
                MegaExecutor::new(Arc::clone(&self.state))
                    .execute_mega_at(transactions, block_number, block_ts)
                    .await
            }
            ExecutorMode::Extreme => {
                ExtremeExecutor::new(Arc::clone(&self.state))
                    .execute_extreme_at(transactions, block_number, block_ts)
                    .await
            }
        }
    }

    /// Block-STM (optimistic parallel + conflict re-execution).
    pub async fn execute_block_stm(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        BlockSTM::new(Arc::clone(&self.state))
            .execute_parallel(transactions, block_number)
            .await
    }

    /// Parallel executor (batch 7 rewrite): signature verification
    /// and hashing run in parallel across cores, then state apply
    /// runs deterministically in block order. The previous version
    /// spawned apply tasks concurrently, so same-sender sequence
    /// conflicts could fail nondeterministically depending on task
    /// scheduling — unacceptable for consensus. This version is
    /// exactly sequential-equivalent; the parallelism is in the
    /// CPU-bound verification phase only, and it does not reject
    /// invalid signatures (that stricter policy is `extreme`).
    pub async fn execute_parallel_optimized(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_parallel_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_parallel_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        if transactions.is_empty() {
            return Vec::new();
        }
        // Parallel CPU phase: verify signatures + recompute hashes.
        // Results warm/validate; apply below stays ordered.
        let _verified: Vec<bool> = self.verify_signatures_parallel(&transactions);
        let _hashes: Vec<String> = self.calculate_hashes_parallel(&transactions);

        let mut receipts = Vec::with_capacity(transactions.len());
        for tx in &transactions {
            receipts.push(self.execute_at_timestamp(tx, block_number, block_ts).await);
        }
        receipts
    }

    /// Verify multiple signatures in parallel (CPU-intensive).
    pub fn verify_signatures_parallel(&self, transactions: &[NusaTxV1]) -> Vec<bool> {
        super::gpu_verify::ParallelSignatureVerifier::new().verify_transactions(transactions)
    }

    /// Calculate hashes for multiple transactions in parallel.
    pub fn calculate_hashes_parallel(&self, transactions: &[NusaTxV1]) -> Vec<String> {
        transactions
            .par_iter()
            .map(|tx| tx.calculate_hash())
            .collect()
    }

    /// Group transactions by sender (order within a sender preserved).
    pub fn batch_by_sender(&self, transactions: Vec<NusaTxV1>) -> Vec<Vec<NusaTxV1>> {
        use std::collections::HashMap;

        let mut batches: HashMap<String, Vec<NusaTxV1>> = HashMap::new();
        for tx in transactions {
            batches.entry(tx.from.clone()).or_default().push(tx);
        }
        batches.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::executor_batched::equivalence::{fixture, seeded_state, snapshot, statuses};

    const ALL_MODES: [ExecutorMode; 8] = [
        ExecutorMode::Sequential,
        ExecutorMode::BlockStm,
        ExecutorMode::BlockStmOptimized,
        ExecutorMode::Parallel,
        ExecutorMode::Batched,
        ExecutorMode::Fast,
        ExecutorMode::Mega,
        ExecutorMode::Extreme,
    ];

    #[test]
    fn mode_parse_and_fallback() {
        assert_eq!(
            ExecutorMode::parse("sequential"),
            Some(ExecutorMode::Sequential)
        );
        assert_eq!(
            ExecutorMode::parse(" Block-STM "),
            Some(ExecutorMode::BlockStm)
        );
        assert_eq!(ExecutorMode::parse("mega"), Some(ExecutorMode::Mega));
        assert_eq!(ExecutorMode::parse("turbo"), None);
        for mode in ALL_MODES {
            assert_eq!(ExecutorMode::parse(mode.as_str()), Some(mode));
        }
    }

    /// Batch 7 equivalence: every configured mode, run through the
    /// production dispatch (`execute_batch_at`), produces identical
    /// receipt statuses/order/timestamps and identical final
    /// balances/sequences as sequential on the mixed fixture
    /// (valid, wrong-sequence, self-transfer, insufficient balance,
    /// new account — same-sender conflicts included).
    #[tokio::test]
    async fn every_mode_matches_sequential_through_dispatch() {
        let f = fixture();
        let seq_state = seeded_state(&f).await;
        let seq_receipts =
            TransactionExecutor::with_mode(Arc::clone(&seq_state), ExecutorMode::Sequential)
                .execute_batch_at(f.txs.clone(), 7, 1234)
                .await;
        assert_eq!(
            statuses(&seq_receipts),
            vec![true, true, false, true, false, true]
        );
        let seq_snapshot = snapshot(&seq_state, &f).await;

        for mode in ALL_MODES {
            let state = seeded_state(&f).await;
            let receipts = TransactionExecutor::with_mode(Arc::clone(&state), mode)
                .execute_batch_at(f.txs.clone(), 7, 1234)
                .await;
            assert_eq!(
                statuses(&receipts),
                statuses(&seq_receipts),
                "mode {}",
                mode.as_str()
            );
            assert!(
                receipts.iter().all(|r| r.ts == 1234 && r.height == 7),
                "mode {} receipt ts/height",
                mode.as_str()
            );
            assert_eq!(
                receipts.iter().map(|r| &r.tx_hash).collect::<Vec<_>>(),
                seq_receipts.iter().map(|r| &r.tx_hash).collect::<Vec<_>>(),
                "mode {} receipt order",
                mode.as_str()
            );
            assert_eq!(
                snapshot(&state, &f).await,
                seq_snapshot,
                "mode {}",
                mode.as_str()
            );
        }
    }

    /// Conflict-heavy set: many same-sender txs whose sequences only
    /// become valid in order, plus a competing spender. Block-STM
    /// candidates computed against the initial snapshot mostly
    /// conflict/fail optimistically; abort/retry in block order must
    /// still land exactly the sequential outcome.
    #[tokio::test]
    async fn block_stm_conflict_retry_matches_sequential() {
        use crate::core::sign_nusa_tx;
        use ed25519_dalek::SigningKey;

        let alice_key = SigningKey::from_bytes(&[31u8; 32]);
        let bob_key = SigningKey::from_bytes(&[32u8; 32]);
        let alice = NusaTxV1::address_from_pubkey(&alice_key.verifying_key().to_bytes());
        let bob = NusaTxV1::address_from_pubkey(&bob_key.verifying_key().to_bytes());
        let chain = 1_313_376_900;
        let mut txs = Vec::new();
        for seq in 0..20u64 {
            txs.push(sign_nusa_tx(
                &alice_key,
                bob.clone(),
                10,
                1,
                seq,
                vec![],
                chain,
            ));
            if seq % 5 == 0 {
                // Bob spends back; his sequence advances only if the
                // earlier alice->bob txs landed first.
                txs.push(sign_nusa_tx(
                    &bob_key,
                    alice.clone(),
                    3,
                    1,
                    seq / 5,
                    vec![],
                    chain,
                ));
            }
        }

        async fn run(
            mode: ExecutorMode,
            txs: Vec<NusaTxV1>,
            alice: &str,
            bob: &str,
        ) -> (
            Vec<bool>,
            Option<u128>,
            Option<u128>,
            Option<u64>,
            Option<u64>,
        ) {
            let state = Arc::new(WorldState::new_in_memory());
            state.create_account(alice.to_string(), 10_000).await;
            state.create_account(bob.to_string(), 1_000).await;
            let receipts = TransactionExecutor::with_mode(Arc::clone(&state), mode)
                .execute_batch_at(txs, 3, 99)
                .await;
            (
                statuses(&receipts),
                state.get_balance(alice).await,
                state.get_balance(bob).await,
                state.get_sequence(alice).await,
                state.get_sequence(bob).await,
            )
        }

        let seq = run(ExecutorMode::Sequential, txs.clone(), &alice, &bob).await;
        for mode in [
            ExecutorMode::BlockStm,
            ExecutorMode::BlockStmOptimized,
            ExecutorMode::Parallel,
        ] {
            let got = run(mode, txs.clone(), &alice, &bob).await;
            assert_eq!(got, seq, "mode {}", mode.as_str());
        }
    }

    /// Batch 73: a batch containing EVM deploy + call produces
    /// identical receipts, balances, contract storage and state
    /// hash in every executor mode (transfer-only models fall
    /// back to sequential execution for EVM batches).
    #[tokio::test]
    async fn every_mode_matches_sequential_with_evm_batch() {
        use crate::core::evm_state::{deploy_initcode, evm_get_storage, signed_evm_tx};
        use crate::vm::evm::{create_address, U256};
        let sender_eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let sender = NusaTxV1::eth_address_to_bech32(sender_eth).unwrap();
        let sender_bytes = NusaTxV1::eth_address_to_account_bytes(sender_eth).unwrap();
        let runtime = [0x60, 0, 0x35, 0x60, 0, 0x55, 0x00];
        let contract = create_address(&sender_bytes, 0);
        let txs = vec![
            signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime)),
            signed_evm_tx(
                1,
                false,
                contract,
                1_000_000,
                U256::from_u64(42).to_be_bytes().to_vec(),
            ),
        ];
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let state = Arc::new(WorldState::new_in_memory());
            state.create_account(sender.clone(), 1_000_000_000).await;
            let receipts = TransactionExecutor::with_mode(Arc::clone(&state), mode)
                .execute_batch_at(txs.clone(), 5, 1_700_000_000)
                .await;
            results.push((
                statuses(&receipts),
                state.get_balance(&sender).await,
                state.get_sequence(&sender).await,
                evm_get_storage(&state, contract, U256::ZERO).await.unwrap(),
                state.module_state_hash().await.unwrap(),
            ));
        }
        for result in &results[1..] {
            assert_eq!(result, &results[0]);
        }
        assert_eq!(results[0].0, vec![true, true]);
        assert_eq!(results[0].3, U256::from_u64(42));
    }
}
