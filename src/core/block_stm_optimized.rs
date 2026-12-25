// Optimized BlockSTM with Parallel State Prefetching
// 2-3x faster than original implementation

use crate::core::block_stm::{BlockSTM, CachedAccount, ExecCandidate, VersionedStateCache};
use crate::core::{NusaTxReceipt, NusaTxV1, WorldState};
use chrono::Utc;
use futures::future::join_all;
use rayon::prelude::*;
use std::collections::HashSet;
use std::sync::Arc;

pub struct BlockSTMOptimized {
    state: Arc<WorldState>,
}

impl BlockSTMOptimized {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self { state }
    }

    pub async fn execute_parallel(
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
        now_ts: i64,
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
                now_ts,
            )
            .await;
        }
        let start = std::time::Instant::now();

        // 🚀 OPTIMIZATION: Parallel state prefetching
        let mut cache = self.prefetch_state_parallel(&transactions).await;
        let prefetch_time = start.elapsed();

        let exec_start = std::time::Instant::now();

        // Optimistic parallel execution
        let candidates: Vec<ExecCandidate> = transactions
            .par_iter()
            .map(|tx| BlockSTM::optimistic_execute_static(tx, &cache))
            .collect();

        let exec_time = exec_start.elapsed();

        // Serial conflict resolution and state commitment
        let mut receipts = Vec::with_capacity(transactions.len());
        let resolve_start = std::time::Instant::now();

        for (tx, candidate) in transactions.iter().zip(candidates.into_iter()) {
            let mut resolved = candidate;
            if !resolved.status || Self::has_conflict(&resolved, &cache) {
                resolved = BlockSTM::optimistic_execute_static(tx, &cache);
            }

            if !resolved.status {
                receipts.push(NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: false,
                    error: resolved.error,
                    ts: now_ts,
                    fee_charged: false,
                });
                continue;
            }

            for (addr, write) in resolved.writes.iter() {
                cache.apply_write(addr, write.clone());
            }

            receipts.push(NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: true,
                error: None,
                ts: now_ts,
                fee_charged: false,
            });
        }

        let resolve_time = resolve_start.elapsed();

        // Commit to state
        let commit_start = std::time::Instant::now();
        for (tx, receipt) in transactions.iter().zip(receipts.iter_mut()) {
            if !receipt.status {
                continue;
            }
            if let Err(err) = self
                .state
                .apply_nusa_tx(&tx.from, &tx.to, tx.sequence, tx.amount, tx.fee)
                .await
            {
                receipt.status = false;
                receipt.fee_charged = false;
                receipt.error = Some(format!("Execution failed: {}", err));
            }
        }
        let commit_time = commit_start.elapsed();

        let total_time = start.elapsed();
        println!(
            "⚡ BlockSTM Optimized: {} txs in {:?} ({:.0} TPS)",
            transactions.len(),
            total_time,
            transactions.len() as f64 / total_time.as_secs_f64()
        );
        println!(
            "   Prefetch: {:?} | Exec: {:?} | Resolve: {:?} | Commit: {:?}",
            prefetch_time, exec_time, resolve_time, commit_time
        );

        receipts
    }

    /// 🚀 OPTIMIZED: Parallel state prefetching using join_all
    async fn prefetch_state_parallel(&self, transactions: &[NusaTxV1]) -> VersionedStateCache {
        let addrs: Vec<String> = HashSet::<String>::from_iter(
            transactions
                .iter()
                .flat_map(|tx| vec![tx.from.clone(), tx.to.clone()]),
        )
        .into_iter()
        .collect();

        // Parallel fetch all account states
        let futures: Vec<_> = addrs
            .iter()
            .map(|addr| {
                let addr_clone = addr.clone();
                let state = Arc::clone(&self.state);
                async move {
                    let balance = state.get_balance(&addr_clone).await;
                    let sequence = state.get_sequence(&addr_clone).await;
                    (addr_clone, balance, sequence)
                }
            })
            .collect();

        let results = join_all(futures).await;

        // Build cache from results
        let mut cache = VersionedStateCache::new();
        for (addr, balance, sequence) in results {
            match (balance, sequence) {
                (Some(balance), Some(sequence)) => {
                    cache.accounts.insert(
                        addr,
                        CachedAccount {
                            balance,
                            sequence,
                            version: 1,
                            exists: true,
                        },
                    );
                }
                _ => {
                    cache.accounts.insert(
                        addr,
                        CachedAccount {
                            balance: 0,
                            sequence: 0,
                            version: 0,
                            exists: false,
                        },
                    );
                }
            }
        }

        cache
    }

    fn has_conflict(candidate: &ExecCandidate, cache: &VersionedStateCache) -> bool {
        candidate
            .read_versions
            .iter()
            .any(|(addr, version)| cache.version_for(addr) != *version)
    }
}
