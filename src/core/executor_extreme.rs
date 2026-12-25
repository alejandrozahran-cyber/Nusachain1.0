//! Extreme executor: parallel signature verification, then
//! deterministic real execution against [`WorldState`], with an
//! in-memory account cache kept coherent after each block.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! version claimed GPU verification and a Redis state store; both
//! were CPU/HashMap simulations and transfers ignored fee and
//! sequence. This version verifies signatures in parallel on CPU
//! ([`ParallelSignatureVerifier`]), rejects invalid signatures
//! without touching state, and applies valid transactions through the
//! same `apply_nusa_tx` path as the sequential executor, in block
//! order, so final balances/sequences match sequential execution of
//! the valid subset exactly.

use super::gpu_verify::ParallelSignatureVerifier;
use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::redis_state::{CachedAccount, InMemoryAccountCache};
use super::state::WorldState;
use chrono::Utc;
use std::collections::HashSet;
use std::sync::Arc;

pub struct ExtremeExecutor {
    state: Arc<WorldState>,
    verifier: ParallelSignatureVerifier,
    cache: Arc<InMemoryAccountCache>,
}

impl ExtremeExecutor {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            state,
            verifier: ParallelSignatureVerifier::new(),
            cache: Arc::new(InMemoryAccountCache::new()),
        }
    }

    pub fn cache(&self) -> &Arc<InMemoryAccountCache> {
        &self.cache
    }

    pub async fn execute_extreme(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_extreme_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_extreme_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        if transactions.is_empty() {
            return Vec::new();
        }

        // Phase 1: parallel CPU signature verification.
        let sig_valid = self.verifier.verify_transactions(&transactions);

        // Phase 2: warm cache from real state for touched accounts.
        let addrs: Vec<String> = transactions
            .iter()
            .flat_map(|tx| [tx.from.clone(), tx.to.clone()])
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut warm = Vec::new();
        for addr in &addrs {
            if let Some((Some(balance), sequence)) = self.state.get_balance_and_sequence(addr).await
            {
                warm.push(CachedAccount {
                    address: addr.clone(),
                    balance,
                    sequence,
                });
            }
        }
        self.cache.warm(warm);

        // Phase 3: deterministic execution in block order. Invalid
        // signatures fail without state change; valid ones go through
        // the exact sequential apply path.
        let mut receipts = Vec::with_capacity(transactions.len());
        for (tx, valid) in transactions.iter().zip(sig_valid.iter()) {
            if !valid {
                receipts.push(NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: false,
                    error: Some("Invalid signature".to_string()),
                    ts: block_ts,
                    fee_charged: false,
                });
                continue;
            }
            receipts.push(
                match super::evm_state::apply_tx_full(&self.state, tx, block_number, block_ts).await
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

        // Phase 4: refresh cache from committed state.
        for addr in &addrs {
            if let Some((Some(balance), sequence)) = self.state.get_balance_and_sequence(addr).await
            {
                self.cache.set_account(CachedAccount {
                    address: addr.clone(),
                    balance,
                    sequence,
                });
            }
        }
        self.cache.batch_commit();
        receipts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::executor::TransactionExecutor;
    use crate::core::executor_batched::equivalence::*;

    #[tokio::test]
    async fn extreme_matches_sequential_on_valid_txs() {
        let f = fixture();
        let seq_state = seeded_state(&f).await;
        let seq = TransactionExecutor::new(Arc::clone(&seq_state))
            .execute_batch(f.txs.clone(), 1)
            .await;
        let ext_state = seeded_state(&f).await;
        let extreme = ExtremeExecutor::new(Arc::clone(&ext_state));
        let receipts = extreme.execute_extreme(f.txs.clone(), 1).await;
        assert_eq!(statuses(&receipts), statuses(&seq));
        assert_eq!(
            snapshot(&ext_state, &f).await,
            snapshot(&seq_state, &f).await
        );
        let alice_balance = ext_state.get_balance(&f.alice).await.unwrap();
        assert_eq!(extreme.cache().get_balance(&f.alice), Some(alice_balance));
    }

    #[tokio::test]
    async fn extreme_rejects_tampered_signature_without_state_change() {
        let f = fixture();
        let state = seeded_state(&f).await;
        let before = snapshot(&state, &f).await;
        let mut txs = f.txs.clone();
        txs[0].amount = 999; // tamper after signing
        let receipts = ExtremeExecutor::new(Arc::clone(&state))
            .execute_extreme(txs, 1)
            .await;
        assert!(!receipts[0].status);
        assert_eq!(receipts[0].error.as_deref(), Some("Invalid signature"));
        // Alice's later txs now fail sequence checks (seq 0 never
        // consumed), so alice/bob balances only move via bob->carol.
        let after = snapshot(&state, &f).await;
        assert_eq!(after[0].1, before[0].1, "alice balance untouched");
        assert_eq!(after[0].2, before[0].2, "alice sequence untouched");
    }
}
