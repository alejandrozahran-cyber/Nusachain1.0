// High-Performance State Cache with LRU
// Reduces database queries by caching frequently accessed accounts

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
            cache: Mutex::new(
                LruCache::new(NonZeroUsize::new(capacity).unwrap())
            ),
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
            self.misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
        
        cache.put("addr1".to_string(), CachedAccount {
            balance: 100,
            sequence: 1,
            last_updated: 0,
        });
        cache.put("addr2".to_string(), CachedAccount {
            balance: 200,
            sequence: 2,
            last_updated: 0,
        });
        cache.put("addr3".to_string(), CachedAccount {
            balance: 300,
            sequence: 3,
            last_updated: 0,
        });
        
        // addr1 should be evicted
        assert!(cache.get("addr1").is_none());
        assert!(cache.get("addr2").is_some());
        assert!(cache.get("addr3").is_some());
    }
}
