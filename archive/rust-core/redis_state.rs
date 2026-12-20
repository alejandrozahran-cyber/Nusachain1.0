// Redis Ultra-Fast State Store for 50K+ TPS
// Replaces PostgreSQL with in-memory Redis for extreme performance

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub address: String,
    pub balance: u128,
    pub sequence: u64,
}

/// Redis-backed state store (simulated with in-memory HashMap)
/// In production: use actual Redis cluster
pub struct RedisStateStore {
    // In-memory cache (acts as Redis)
    accounts: Arc<RwLock<HashMap<String, Account>>>,
    // Write buffer for batch commits
    write_buffer: Arc<RwLock<HashMap<String, Account>>>,
}

impl RedisStateStore {
    pub fn new() -> Self {
        Self {
            accounts: Arc::new(RwLock::new(HashMap::new())),
            write_buffer: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Get account - ultra-fast in-memory lookup
    pub fn get_account(&self, address: &str) -> Option<Account> {
        // Check write buffer first
        {
            let buffer = self.write_buffer.read().unwrap();
            if let Some(acc) = buffer.get(address) {
                return Some(acc.clone());
            }
        }

        // Then check main store
        let accounts = self.accounts.read().unwrap();
        accounts.get(address).cloned()
    }

    /// Set account - writes to buffer (instant)
    pub fn set_account(&self, address: String, account: Account) {
        let mut buffer = self.write_buffer.write().unwrap();
        buffer.insert(address, account);
    }

    /// Batch load accounts - simulates Redis MGET
    pub fn batch_load(&self, addresses: Vec<String>) -> HashMap<String, Account> {
        let accounts = self.accounts.read().unwrap();
        
        addresses
            .into_iter()
            .filter_map(|addr| {
                accounts.get(&addr).map(|acc| (addr, acc.clone()))
            })
            .collect()
    }

    /// Batch commit - simulates Redis pipeline
    pub fn batch_commit(&self) {
        let mut buffer = self.write_buffer.write().unwrap();
        let mut accounts = self.accounts.write().unwrap();

        // Move all buffered writes to main store
        for (addr, acc) in buffer.drain() {
            accounts.insert(addr, acc);
        }
    }

    /// Create account with initial balance
    pub fn create_account(&self, address: String, balance: u128) {
        let account = Account {
            address: address.clone(),
            balance,
            sequence: 0,
        };
        
        let mut accounts = self.accounts.write().unwrap();
        accounts.insert(address, account);
    }

    /// Get balance - fastest possible read
    pub fn get_balance(&self, address: &str) -> Option<u128> {
        self.get_account(address).map(|acc| acc.balance)
    }

    /// Get sequence - fastest possible read
    pub fn get_sequence(&self, address: &str) -> Option<u64> {
        self.get_account(address).map(|acc| acc.sequence)
    }

    /// Transfer - uses write buffer for instant response
    pub fn transfer(&self, from: &str, to: &str, amount: u128) -> Result<(), String> {
        // Get both accounts
        let mut from_acc = self.get_account(from)
            .ok_or_else(|| format!("From account not found: {}", from))?;
        
        let mut to_acc = self.get_account(to)
            .unwrap_or_else(|| Account {
                address: to.to_string(),
                balance: 0,
                sequence: 0,
            });

        // Check balance
        if from_acc.balance < amount {
            return Err("Insufficient balance".to_string());
        }

        // Update balances
        from_acc.balance -= amount;
        from_acc.sequence += 1;
        to_acc.balance += amount;

        // Write to buffer (instant!)
        self.set_account(from.to_string(), from_acc);
        self.set_account(to.to_string(), to_acc);

        Ok(())
    }

    /// Clear all data (for testing)
    pub fn clear(&self) {
        let mut accounts = self.accounts.write().unwrap();
        accounts.clear();
        let mut buffer = self.write_buffer.write().unwrap();
        buffer.clear();
    }

    /// Get total accounts
    pub fn len(&self) -> usize {
        let accounts = self.accounts.read().unwrap();
        accounts.len()
    }

    /// Check if empty
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for RedisStateStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redis_store() {
        let store = RedisStateStore::new();
        
        // Create accounts
        store.create_account("alice".to_string(), 1000);
        store.create_account("bob".to_string(), 500);

        // Transfer
        store.transfer("alice", "bob", 100).unwrap();

        // Commit
        store.batch_commit();

        // Verify
        assert_eq!(store.get_balance("alice"), Some(900));
        assert_eq!(store.get_balance("bob"), Some(600));
    }

    #[test]
    fn test_batch_operations() {
        let store = RedisStateStore::new();
        
        // Create test accounts
        for i in 0..1000 {
            store.create_account(format!("user{}", i), 1000);
        }

        // Batch load
        let addresses: Vec<String> = (0..100).map(|i| format!("user{}", i)).collect();
        let accounts = store.batch_load(addresses);

        assert_eq!(accounts.len(), 100);
    }
}
