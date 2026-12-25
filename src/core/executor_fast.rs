//! Fast executor: chunked real execution + honest dry-run.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! version returned optimistic success receipts first and applied
//! state afterwards (or never, in "memory only" mode). Here every
//! receipt comes from a real `apply_nusa_tx` result, order is
//! preserved, and the old memory-only mode is now an explicitly named
//! dry-run that simulates against a batched copy and commits nothing.

use super::block_stm::BlockSTM;
use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::state::WorldState;
use super::state_batched::BatchedStateManager;
use chrono::Utc;
use std::collections::HashSet;
use std::sync::Arc;

pub struct FastExecutor {
    state: Arc<WorldState>,
}

impl FastExecutor {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self { state }
    }

    /// Apply in chunks, sequentially within and across chunks so the
    /// outcome is identical to the sequential executor; receipts are
    /// the real apply results.
    pub async fn execute_batch_fast(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_batch_fast_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_batch_fast_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        let mut receipts = Vec::with_capacity(transactions.len());
        for chunk in transactions.chunks(100) {
            for tx in chunk {
                receipts.push(
                    match super::evm_state::apply_tx_full(&self.state, tx, block_number, block_ts)
                        .await
                    {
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
                            error: Some(format!("Execution failed: {e}")),
                            ts: block_ts,
                            fee_charged: false,
                        },
                    },
                );
            }
        }
        receipts
    }

    /// Block-STM optimistic parallel execution (real implementation in
    /// `block_stm.rs`, with conflict re-execution).
    pub async fn execute_blockstm_fast(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        BlockSTM::new(Arc::clone(&self.state))
            .execute_parallel(transactions, block_number)
            .await
    }

    /// Simulate execution against a batched copy of real state and
    /// report the receipts that *would* result. Commits nothing;
    /// WorldState is untouched.
    pub async fn execute_dry_run(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        let block_ts = Utc::now().timestamp();
        let addrs: Vec<String> = transactions
            .iter()
            .flat_map(|tx| [tx.from.clone(), tx.to.clone()])
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut manager = BatchedStateManager::new(Arc::clone(&self.state));
        manager.batch_load(addrs).await;
        transactions
            .iter()
            .map(|tx| match manager.apply_tx(tx) {
                Ok(()) => NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: true,
                    error: None,
                    ts: block_ts,
                    fee_charged: false,
                },
                Err(e) => NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: false,
                    error: Some(format!("Execution failed: {e}")),
                    ts: block_ts,
                    fee_charged: false,
                },
            })
            .collect()
        // No batch_commit: dry-run by construction.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::executor::TransactionExecutor;
    use crate::core::executor_batched::equivalence::*;

    #[tokio::test]
    async fn fast_matches_sequential_exactly() {
        let f = fixture();
        let seq_state = seeded_state(&f).await;
        let seq = TransactionExecutor::new(Arc::clone(&seq_state))
            .execute_batch(f.txs.clone(), 1)
            .await;
        let fast_state = seeded_state(&f).await;
        let fast = FastExecutor::new(Arc::clone(&fast_state))
            .execute_batch_fast(f.txs.clone(), 1)
            .await;
        assert_eq!(statuses(&fast), statuses(&seq));
        assert_eq!(
            snapshot(&fast_state, &f).await,
            snapshot(&seq_state, &f).await
        );
    }

    #[tokio::test]
    async fn dry_run_reports_real_outcomes_and_commits_nothing() {
        let f = fixture();
        let state = seeded_state(&f).await;
        let before = snapshot(&state, &f).await;
        let receipts = FastExecutor::new(Arc::clone(&state))
            .execute_dry_run(f.txs.clone(), 1)
            .await;
        assert_eq!(
            statuses(&receipts),
            vec![true, true, false, true, false, true]
        );
        assert_eq!(snapshot(&state, &f).await, before);
    }
}
