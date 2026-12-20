// Batched State Manager - Load once, execute in memory, commit once
// Reduces 4000 DB queries to 2 queries for 1000 transactions

use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct AccountState {
    pub balance: u128,
    pub sequence: u64,
}

pub struct BatchedStateManager {
    // In-memory cache
    cache: HashMap<String, AccountState>,
    // Track modifications
    modified: HashMap<String, AccountState>,
}

impl BatchedStateManager {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
            modified: HashMap::new(),
        }
    }

    /// Batch load all accounts needed for transactions
    pub fn batch_load(&mut self, addresses: Vec<String>) {
        // In production, this would be ONE database query:
        // SELECT * FROM accounts WHERE address = ANY($1)
        
        // For now, simulate with default values
        for addr in addresses {
            if !self.cache.contains_key(&addr) {
                self.cache.insert(addr.clone(), AccountState {
                    balance: 1000000, // Default balance
                    sequence: 0,
                });
            }
        }
    }

    /// Get account state (from cache)
    pub fn get(&self, address: &str) -> Option<&AccountState> {
        self.cache.get(address)
    }

    /// Update account state (in memory only)
    pub fn update(&mut self, address: String, state: AccountState) {
        self.cache.insert(address.clone(), state.clone());
        self.modified.insert(address, state);
    }

    /// Batch commit all changes to database
    pub fn batch_commit(&self) -> usize {
        // In production, this would be ONE database query:
        // UPDATE accounts AS a SET balance = u.balance, sequence = u.sequence
        // FROM UNNEST($1::text[], $2::bigint[], $3::bigint[]) 
        // AS u(address, balance, sequence)
        // WHERE a.address = u.address
        
        let count = self.modified.len();
        println!("  💾 Batch committing {} account updates", count);
        count
    }

    pub fn modified_count(&self) -> usize {
        self.modified.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_batch_operations() {
        let mut manager = BatchedStateManager::new();
        
        // Batch load
        manager.batch_load(vec![
            "addr1".to_string(),
            "addr2".to_string(),
        ]);
        
        assert!(manager.get("addr1").is_some());
        
        // Update
        manager.update("addr1".to_string(), AccountState {
            balance: 5000,
            sequence: 1,
        });
        
        assert_eq!(manager.modified_count(), 1);
    }
}
