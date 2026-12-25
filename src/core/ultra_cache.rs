// Ultra-Fast In-Memory Cache
// Zero-overhead account state caching

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug)]
pub struct CachedAccount {
    pub balance: u128,
    pub sequence: u64,
    pub last_access: u64,
}

pub struct UltraCache {
    accounts: Arc<RwLock<HashMap<String, CachedAccount>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for UltraCache {
    fn default() -> Self {
        Self::new()
    }
}

impl UltraCache {
    pub fn new() -> Self {
        Self {
            accounts: Arc::new(RwLock::new(HashMap::new())),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn get(&self, address: &str) -> Option<CachedAccount> {
        let accounts = self.accounts.read().unwrap();
        if let Some(account) = accounts.get(address) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(account.clone())
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    pub fn insert(&self, address: String, account: CachedAccount) {
        let mut accounts = self.accounts.write().unwrap();
        accounts.insert(address, account);
    }

    pub fn batch_insert(&self, accounts_vec: Vec<(String, CachedAccount)>) {
        let mut accounts = self.accounts.write().unwrap();
        for (addr, account) in accounts_vec {
            accounts.insert(addr, account);
        }
    }

    pub fn invalidate(&self, address: &str) {
        self.accounts.write().unwrap().remove(address);
    }

    pub fn clear(&self) {
        self.accounts.write().unwrap().clear();
    }

    pub fn stats(&self) -> (u64, u64, f64) {
        let hits = self.hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total = hits + misses;
        let hit_rate = if total > 0 {
            (hits as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        (hits, misses, hit_rate)
    }
}
