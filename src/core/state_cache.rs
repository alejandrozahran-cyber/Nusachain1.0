// High-Performance State Cache with LRU
// Reduces database queries by caching frequently accessed accounts

//! Batch 7 wiring: [`AccountReadCache`] is the live two-level read
//! cache behind `WorldState::get_balance` / `get_sequence` /
//! `get_balance_and_sequence` (LRU front, ultra-cache second level).
//! It is bypassed while an ambient block transaction is active
//! (uncommitted writes must be visible) and cleared on ambient
//! commit/rollback and on every direct balance/sequence mutation
//! outside a block transaction, so it can never serve a stale
//! balance after a committed change. Disable with
//! `NUSA_ACCOUNT_CACHE=off`; capacity via `NUSA_ACCOUNT_CACHE_CAPACITY`.

use super::ultra_cache::{CachedAccount as UltraCachedAccount, UltraCache};
use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct CachedAccount {
    pub balance: u128,
    pub sequence: u64,
    pub last_updated: i64,
}

pub struct StateCache {
    cache: Mutex<LruCache<String, CachedAccount>>,
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
}

impl StateCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(capacity).unwrap())),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn get(&self, address: &str) -> Option<CachedAccount> {
        let mut cache = self.cache.lock().unwrap();
        if let Some(account) = cache.get(address) {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(account.clone())
        } else {
            self.misses
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        }
    }

    pub fn put(&self, address: String, account: CachedAccount) {
        let mut cache = self.cache.lock().unwrap();
        cache.put(address, account);
    }

    pub fn invalidate(&self, address: &str) {
        let mut cache = self.cache.lock().unwrap();
        cache.pop(address);
    }

    pub fn clear(&self) {
        let mut cache = self.cache.lock().unwrap();
        cache.clear();
    }

    pub fn stats(&self) -> (u64, u64, f64) {
        let hits = self.hits.load(std::sync::atomic::Ordering::Relaxed);
        let misses = self.misses.load(std::sync::atomic::Ordering::Relaxed);
        let total = hits + misses;
        let hit_rate = if total > 0 {
            (hits as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        (hits, misses, hit_rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_hit() {
        let cache = StateCache::new(100);
        let account = CachedAccount {
            balance: 1000,
            sequence: 1,
            last_updated: 0,
        };

        cache.put("addr1".to_string(), account.clone());
        let retrieved = cache.get("addr1");

        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().balance, 1000);

        let (hits, misses, hit_rate) = cache.stats();
        assert_eq!(hits, 1);
        assert_eq!(misses, 0);
        assert_eq!(hit_rate, 100.0);
    }

    #[test]
    fn test_cache_miss() {
        let cache = StateCache::new(100);
        let result = cache.get("nonexistent");

        assert!(result.is_none());

        let (hits, misses, _) = cache.stats();
        assert_eq!(hits, 0);
        assert_eq!(misses, 1);
    }

    #[test]
    fn test_lru_eviction() {
        let cache = StateCache::new(2);

        cache.put(
            "addr1".to_string(),
            CachedAccount {
                balance: 100,
                sequence: 1,
                last_updated: 0,
            },
        );
        cache.put(
            "addr2".to_string(),
            CachedAccount {
                balance: 200,
                sequence: 2,
                last_updated: 0,
            },
        );
        cache.put(
            "addr3".to_string(),
            CachedAccount {
                balance: 300,
                sequence: 3,
                last_updated: 0,
            },
        );

        // addr1 should be evicted
        assert!(cache.get("addr1").is_none());
        assert!(cache.get("addr2").is_some());
        assert!(cache.get("addr3").is_some());
    }
}

/// Two-level account read cache (see module docs).
pub struct AccountReadCache {
    lru: StateCache,
    ultra: UltraCache,
    enabled: bool,
}

impl AccountReadCache {
    pub fn from_env() -> Self {
        let enabled = !matches!(
            std::env::var("NUSA_ACCOUNT_CACHE").ok().as_deref(),
            Some(v) if v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("false") || v == "0"
        );
        let capacity = std::env::var("NUSA_ACCOUNT_CACHE_CAPACITY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&c| c > 0)
            .map(|c| c.min(1_000_000))
            .unwrap_or(10_000);
        Self {
            lru: StateCache::new(capacity),
            ultra: UltraCache::new(),
            enabled,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// (balance, sequence) if cached.
    pub fn get(&self, address: &str) -> Option<(u128, u64)> {
        if !self.enabled {
            return None;
        }
        if let Some(acc) = self.lru.get(address) {
            return Some((acc.balance, acc.sequence));
        }
        if let Some(acc) = self.ultra.get(address) {
            // Promote to the LRU front level.
            self.lru.put(
                address.to_string(),
                CachedAccount {
                    balance: acc.balance,
                    sequence: acc.sequence,
                    last_updated: 0,
                },
            );
            return Some((acc.balance, acc.sequence));
        }
        None
    }

    pub fn put(&self, address: &str, balance: u128, sequence: u64) {
        if !self.enabled {
            return;
        }
        self.lru.put(
            address.to_string(),
            CachedAccount {
                balance,
                sequence,
                last_updated: 0,
            },
        );
        self.ultra.insert(
            address.to_string(),
            UltraCachedAccount {
                balance,
                sequence,
                last_access: 0,
            },
        );
    }

    pub fn invalidate(&self, address: &str) {
        self.lru.invalidate(address);
        self.ultra.invalidate(address);
    }

    pub fn clear(&self) {
        self.lru.clear();
        self.ultra.clear();
    }

    /// (lru_hits, lru_misses, ultra_hits, ultra_misses)
    pub fn stats(&self) -> (u64, u64, u64, u64) {
        let (lh, lm, _) = self.lru.stats();
        let (uh, um, _) = self.ultra.stats();
        (lh, lm, uh, um)
    }
}

#[cfg(test)]
mod account_read_cache_tests {
    use super::*;

    #[test]
    fn two_level_get_put_invalidate_clear() {
        let cache = AccountReadCache {
            lru: StateCache::new(2),
            ultra: UltraCache::new(),
            enabled: true,
        };
        assert_eq!(cache.get("a"), None);
        cache.put("a", 100, 3);
        assert_eq!(cache.get("a"), Some((100, 3)));
        // Evict "a" from the small LRU; ultra level still serves it
        // and promotes it back.
        cache.put("b", 1, 0);
        cache.put("c", 2, 0);
        assert_eq!(cache.get("a"), Some((100, 3)));
        cache.invalidate("a");
        assert_eq!(cache.get("a"), None);
        cache.put("d", 5, 1);
        cache.clear();
        assert_eq!(cache.get("d"), None);
        assert_eq!(cache.get("b"), None);
    }
}
