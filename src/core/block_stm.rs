use crate::core::{NusaTxReceipt, NusaTxV1, WorldState};
use chrono::Utc;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub(crate) struct CachedAccount {
    pub(crate) balance: u128,
    pub(crate) sequence: u64,
    pub(crate) version: u64,
    pub(crate) exists: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct AccountWrite {
    pub(crate) balance: u128,
    pub(crate) sequence: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct ExecCandidate {
    pub(crate) status: bool,
    pub(crate) error: Option<String>,
    pub(crate) read_versions: HashMap<String, u64>,
    pub(crate) writes: HashMap<String, AccountWrite>,
}

pub(crate) struct VersionedStateCache {
    pub(crate) accounts: HashMap<String, CachedAccount>,
}

impl VersionedStateCache {
    pub(crate) fn new() -> Self {
        Self {
            accounts: HashMap::new(),
        }
    }

    pub(crate) fn get(&self, addr: &str) -> Option<&CachedAccount> {
        self.accounts.get(addr)
    }

    pub(crate) fn version_for(&self, addr: &str) -> u64 {
        self.accounts.get(addr).map(|a| a.version).unwrap_or(0)
    }

    pub(crate) fn apply_write(&mut self, addr: &str, write: AccountWrite) {
        let entry = self
            .accounts
            .entry(addr.to_string())
            .or_insert(CachedAccount {
                balance: 0,
                sequence: 0,
                version: 0,
                exists: false,
            });
        entry.balance = write.balance;
        entry.sequence = write.sequence;
        entry.exists = true;
        entry.version = entry.version.saturating_add(1);
    }
}

pub struct BlockSTM {
    state: Arc<WorldState>,
}

impl BlockSTM {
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

    /// Batch 7: deterministic Block-STM. Optimistic candidates run in
    /// parallel against a versioned snapshot; commit resolves in block
    /// order, re-executing any candidate that failed optimistically or
    /// read a stale version (conflict abort/retry), then applies the
    /// survivors through the same sequential `apply_nusa_tx` path.
    /// Final balances/sequences/receipt statuses therefore match
    /// sequential execution of the same ordered tx set.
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
        let mut cache = self.prefetch_state(&transactions).await;

        let candidates: Vec<ExecCandidate> = transactions
            .par_iter()
            .map(|tx| Self::optimistic_execute(tx, &cache))
            .collect();

        let mut receipts = Vec::with_capacity(transactions.len());
        for (tx, candidate) in transactions.iter().zip(candidates.into_iter()) {
            let mut resolved = candidate;
            // Candidates were computed in parallel against the initial
            // snapshot. A tx that "failed" there may simply have been
            // ordered after a same-sender tx (its sequence only becomes
            // valid once the earlier tx is applied), and a successful
            // candidate may have read stale versions. Re-execute both
            // cases against the current cache, in block order; genuinely
            // invalid txs fail again here.
            if !resolved.status || Self::has_conflict(&resolved, &cache) {
                resolved = Self::optimistic_execute(tx, &cache);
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

        receipts
    }

    async fn prefetch_state(&self, transactions: &[NusaTxV1]) -> VersionedStateCache {
        let mut addrs = HashSet::new();
        for tx in transactions {
            addrs.insert(tx.from.clone());
            addrs.insert(tx.to.clone());
        }

        let mut cache = VersionedStateCache::new();
        for addr in addrs {
            let balance = self.state.get_balance(&addr).await;
            let sequence = self.state.get_sequence(&addr).await;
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

    fn optimistic_execute(tx: &NusaTxV1, cache: &VersionedStateCache) -> ExecCandidate {
        let mut read_versions = HashMap::new();
        let mut writes = HashMap::new();

        let from_account = match cache.get(&tx.from) {
            Some(account) if account.exists => account,
            _ => {
                return ExecCandidate {
                    status: false,
                    error: Some("Sender not found".to_string()),
                    read_versions,
                    writes,
                };
            }
        };

        let fee_total = match tx.amount.checked_add(tx.fee) {
            Some(value) => value,
            None => {
                return ExecCandidate {
                    status: false,
                    error: Some("Amount overflow".to_string()),
                    read_versions,
                    writes,
                };
            }
        };

        if from_account.sequence != tx.sequence {
            return ExecCandidate {
                status: false,
                error: Some("Sequence mismatch".to_string()),
                read_versions,
                writes,
            };
        }

        if from_account.balance < fee_total {
            return ExecCandidate {
                status: false,
                error: Some("Insufficient balance".to_string()),
                read_versions,
                writes,
            };
        }

        read_versions.insert(tx.from.clone(), cache.version_for(&tx.from));
        read_versions.insert(tx.to.clone(), cache.version_for(&tx.to));

        let new_from_balance = from_account.balance - fee_total;
        writes.insert(
            tx.from.clone(),
            AccountWrite {
                balance: new_from_balance,
                sequence: from_account.sequence + 1,
            },
        );

        if tx.from == tx.to {
            // Self-transfer: net effect is just the fee, sequence +1.
            // (Writing sender and receiver separately would let the
            // receiver write clobber the sender write in the map.)
            writes.insert(
                tx.from.clone(),
                AccountWrite {
                    balance: from_account.balance - tx.fee,
                    sequence: from_account.sequence + 1,
                },
            );
            return ExecCandidate {
                status: true,
                error: None,
                read_versions,
                writes,
            };
        }

        let to_balance = cache
            .get(&tx.to)
            .map(|account| account.balance)
            .unwrap_or(0);
        let new_to_balance = match to_balance.checked_add(tx.amount) {
            Some(value) => value,
            None => {
                return ExecCandidate {
                    status: false,
                    error: Some("Receiver balance overflow".to_string()),
                    read_versions,
                    writes: HashMap::new(),
                };
            }
        };

        let to_sequence = cache.get(&tx.to).map(|a| a.sequence).unwrap_or(0);
        writes.insert(
            tx.to.clone(),
            AccountWrite {
                balance: new_to_balance,
                sequence: to_sequence,
            },
        );

        ExecCandidate {
            status: true,
            error: None,
            read_versions,
            writes,
        }
    }

    fn has_conflict(candidate: &ExecCandidate, cache: &VersionedStateCache) -> bool {
        candidate
            .read_versions
            .iter()
            .any(|(addr, version)| cache.version_for(addr) != *version)
    }

    pub(crate) fn optimistic_execute_static(
        tx: &NusaTxV1,
        cache: &VersionedStateCache,
    ) -> ExecCandidate {
        Self::optimistic_execute(tx, cache)
    }
}
