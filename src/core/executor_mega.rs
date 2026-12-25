//! Mega executor: batched load + in-memory execution + batched commit,
//! with the ultra cache warmed from real state and refreshed after
//! commit.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! version fabricated balances, returned optimistic receipts, and
//! committed nothing. This version executes through
//! [`BatchedStateManager`] (real load, sequential-semantics apply,
//! real persist) and keeps [`UltraCache`] coherent with the result.

use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::state::WorldState;
use super::state_batched::BatchedStateManager;
use super::ultra_cache::{CachedAccount, UltraCache};
use chrono::Utc;
use std::collections::HashSet;
use std::sync::Arc;

pub struct MegaExecutor {
    state: Arc<WorldState>,
    cache: Arc<UltraCache>,
}

impl MegaExecutor {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            state,
            cache: Arc::new(UltraCache::new()),
        }
    }

    pub fn cache(&self) -> &Arc<UltraCache> {
        &self.cache
    }

    pub async fn execute_mega(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_mega_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_mega_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        if transactions.is_empty() {
            return Vec::new();
        }
        // Batch 73: optimistic/batched models only know native
        // transfers; a batch touching the EVM executes
        // sequentially so every mode matches sequential results.
        if crate::core::evm_state::batch_may_touch_evm(&self.state, &transactions).await {
            return crate::core::evm_state::execute_batch_sequential(
                &self.state,
                &transactions,
                block_number,
                block_ts,
            )
            .await;
        }
        let addrs: Vec<String> = transactions
            .iter()
            .flat_map(|tx| [tx.from.clone(), tx.to.clone()])
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let mut manager = BatchedStateManager::new(Arc::clone(&self.state));
        manager.batch_load(addrs.clone()).await;
        // Warm cache from the real loaded state.
        for addr in &addrs {
            if let Some(acc) = manager.get(addr) {
                self.cache.insert(
                    addr.clone(),
                    CachedAccount {
                        balance: acc.balance,
                        sequence: acc.sequence,
                        last_access: block_ts as u64,
                    },
                );
            }
        }

        let receipts = transactions
            .iter()
            .map(|tx| match manager.apply_tx(tx) {
                Ok(()) => NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: true,
                    error: None,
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
            })
            .collect();

        manager.batch_commit().await;
        // Refresh cache from committed state so it never serves stale
        // balances after this block.
        for addr in &addrs {
            if let Some((Some(balance), sequence)) = self.state.get_balance_and_sequence(addr).await
            {
                self.cache.insert(
                    addr.clone(),
                    CachedAccount {
                        balance,
                        sequence,
                        last_access: block_ts as u64,
                    },
                );
            }
        }
        receipts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::executor::TransactionExecutor;
    use crate::core::executor_batched::equivalence::*;

    #[tokio::test]
    async fn mega_matches_sequential_and_cache_is_coherent() {
        let f = fixture();
        let seq_state = seeded_state(&f).await;
        let seq = TransactionExecutor::new(Arc::clone(&seq_state))
            .execute_batch(f.txs.clone(), 1)
            .await;
        let mega_state = seeded_state(&f).await;
        let mega = MegaExecutor::new(Arc::clone(&mega_state));
        let receipts = mega.execute_mega(f.txs.clone(), 1).await;
        assert_eq!(statuses(&receipts), statuses(&seq));
        assert_eq!(
            snapshot(&mega_state, &f).await,
            snapshot(&seq_state, &f).await
        );
        // Cache reflects committed balances, not pre-block ones.
        let alice_balance = mega_state.get_balance(&f.alice).await.unwrap();
        assert_eq!(mega.cache().get(&f.alice).unwrap().balance, alice_balance);
    }
}
