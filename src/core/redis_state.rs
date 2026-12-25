//! In-memory account cache with a write buffer.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2) under an
//! honest name: the old `RedisStateStore` was a HashMap claiming to be
//! Redis. This is exactly what it is — a process-local cache. It is
//! NOT a state store and NOT Redis; [`WorldState`] remains the source
//! of truth. Used by `ExtremeExecutor` as a read-through cache warmed
//! from real state and updated after real applies.
//!
//! [`WorldState`]: super::state::WorldState

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CachedAccount {
    pub address: String,
    pub balance: u128,
    pub sequence: u64,
}

#[derive(Default)]
pub struct InMemoryAccountCache {
    accounts: Arc<RwLock<HashMap<String, CachedAccount>>>,
    write_buffer: Arc<RwLock<HashMap<String, CachedAccount>>>,
}

impl InMemoryAccountCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Write-buffer first, then main cache.
    pub fn get_account(&self, address: &str) -> Option<CachedAccount> {
        if let Some(acc) = self.write_buffer.read().unwrap().get(address) {
            return Some(acc.clone());
        }
        self.accounts.read().unwrap().get(address).cloned()
    }

    pub fn set_account(&self, account: CachedAccount) {
        self.write_buffer
            .write()
            .unwrap()
            .insert(account.address.clone(), account);
    }

    /// Warm the cache with real accounts loaded from WorldState.
    pub fn warm(&self, accounts: Vec<CachedAccount>) {
        let mut store = self.accounts.write().unwrap();
        for acc in accounts {
            store.insert(acc.address.clone(), acc);
        }
    }

    pub fn batch_load(&self, addresses: &[String]) -> HashMap<String, CachedAccount> {
        addresses
            .iter()
            .filter_map(|addr| self.get_account(addr).map(|acc| (addr.clone(), acc)))
            .collect()
    }

    /// Flush buffered writes into the main cache. This is cache-local;
    /// persistence is WorldState's job and happens in the executor.
    pub fn batch_commit(&self) -> usize {
        let mut buffer = self.write_buffer.write().unwrap();
        let mut accounts = self.accounts.write().unwrap();
        let count = buffer.len();
        for (addr, acc) in buffer.drain() {
            accounts.insert(addr, acc);
        }
        count
    }

    pub fn get_balance(&self, address: &str) -> Option<u128> {
        self.get_account(address).map(|acc| acc.balance)
    }

    pub fn get_sequence(&self, address: &str) -> Option<u64> {
        self.get_account(address).map(|acc| acc.sequence)
    }

    pub fn clear(&self) {
        self.accounts.write().unwrap().clear();
        self.write_buffer.write().unwrap().clear();
    }

    pub fn len(&self) -> usize {
        self.accounts.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc(address: &str, balance: u128, sequence: u64) -> CachedAccount {
        CachedAccount {
            address: address.to_string(),
            balance,
            sequence,
        }
    }

    #[test]
    fn write_buffer_visible_before_commit_and_flushed_after() {
        let cache = InMemoryAccountCache::new();
        cache.warm(vec![acc("alice", 1000, 0), acc("bob", 500, 0)]);
        cache.set_account(acc("alice", 900, 1));
        assert_eq!(cache.get_balance("alice"), Some(900));
        assert_eq!(cache.batch_commit(), 1);
        assert_eq!(cache.get_balance("alice"), Some(900));
        assert_eq!(cache.get_sequence("alice"), Some(1));
        assert_eq!(cache.get_balance("bob"), Some(500));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn batch_load_only_returns_cached_accounts() {
        let cache = InMemoryAccountCache::new();
        cache.warm(
            (0..100)
                .map(|i| acc(&format!("user{i}"), 1000, 0))
                .collect(),
        );
        let addrs: Vec<String> = (0..100).map(|i| format!("user{i}")).collect();
        assert_eq!(cache.batch_load(&addrs).len(), 100);
        assert!(cache.batch_load(&["ghost".to_string()]).is_empty());
    }
}
