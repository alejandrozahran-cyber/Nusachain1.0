//! Batched state manager: load the accounts a block touches once,
//! execute against the in-memory copy with exactly the semantics of
//! [`WorldState::apply_nusa_tx`], then persist the modified accounts.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! version invented a 1_000_000 balance for every account and its
//! `batch_commit` wrote nothing. This version loads real balances and
//! sequences from [`WorldState`] and persists real updates through
//! `set_balance`/`set_sequence`. Accounts that do not exist load as
//! absent, never as a fabricated balance.

use super::nusa_tx::NusaTxV1;
use super::state::WorldState;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountState {
    pub balance: u128,
    pub sequence: u64,
}

pub struct BatchedStateManager {
    state: Arc<WorldState>,
    cache: HashMap<String, AccountState>,
    modified: HashMap<String, AccountState>,
}

impl BatchedStateManager {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            state,
            cache: HashMap::new(),
            modified: HashMap::new(),
        }
    }

    /// Load real account state for `addresses`. Missing accounts stay
    /// absent (transfer from one fails "Sender not found", exactly like
    /// `apply_nusa_tx`; transfer *to* one creates it).
    pub async fn batch_load(&mut self, addresses: Vec<String>) {
        for addr in addresses {
            if self.cache.contains_key(&addr) {
                continue;
            }
            if let Some((Some(balance), sequence)) =
                self.state.get_balance_and_sequence(&addr).await
            {
                self.cache.insert(addr, AccountState { balance, sequence });
            }
        }
    }

    pub fn get(&self, address: &str) -> Option<&AccountState> {
        self.cache.get(address)
    }

    pub fn update(&mut self, address: String, state: AccountState) {
        self.cache.insert(address.clone(), state.clone());
        self.modified.insert(address, state);
    }

    /// Apply one native transfer in memory, mirroring
    /// `WorldState::apply_nusa_tx` exactly: sender must exist, sequence
    /// must match, balance must cover amount + fee, sender debited
    /// amount + fee and sequence increments, recipient credited amount
    /// (created if absent). Self-transfers net to -fee, sequence + 1.
    pub fn apply_tx(&mut self, tx: &NusaTxV1) -> Result<(), String> {
        let sender = self
            .cache
            .get(&tx.from)
            .ok_or_else(|| "Sender not found".to_string())?
            .clone();
        if sender.sequence != tx.sequence {
            return Err(format!(
                "Invalid sequence: expected {}, got {}",
                sender.sequence, tx.sequence
            ));
        }
        let total_cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or_else(|| "Overflow when adding fee".to_string())?;
        if sender.balance < total_cost {
            return Err(format!(
                "Insufficient balance: has {}, needs {} (amount {} + fee {})",
                sender.balance, total_cost, tx.amount, tx.fee
            ));
        }
        self.update(
            tx.from.clone(),
            AccountState {
                balance: sender.balance - total_cost,
                sequence: sender.sequence + 1,
            },
        );
        let recipient = self.cache.get(&tx.to).cloned().unwrap_or(AccountState {
            balance: 0,
            sequence: 0,
        });
        self.update(
            tx.to.clone(),
            AccountState {
                balance: recipient.balance + tx.amount,
                sequence: recipient.sequence,
            },
        );
        Ok(())
    }

    /// Persist every modified account back to [`WorldState`].
    pub async fn batch_commit(&mut self) -> usize {
        let count = self.modified.len();
        for (addr, acc) in self.modified.drain() {
            self.state.set_balance(&addr, acc.balance).await;
            self.state.set_sequence(&addr, acc.sequence).await;
        }
        count
    }

    pub fn modified_count(&self) -> usize {
        self.modified.len()
    }

    pub fn loaded_count(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::sign_nusa_tx;
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn batch_load_reads_real_balances_and_commit_persists() {
        let state = Arc::new(WorldState::new_in_memory());
        state.create_account("alice".to_string(), 777).await;
        state.set_sequence("alice", 3).await;
        let mut mgr = BatchedStateManager::new(Arc::clone(&state));
        mgr.batch_load(vec!["alice".to_string(), "ghost".to_string()])
            .await;
        assert_eq!(mgr.get("alice").unwrap().balance, 777);
        assert_eq!(mgr.get("alice").unwrap().sequence, 3);
        assert!(mgr.get("ghost").is_none());
        mgr.update(
            "alice".to_string(),
            AccountState {
                balance: 500,
                sequence: 4,
            },
        );
        assert_eq!(mgr.batch_commit().await, 1);
        assert_eq!(state.get_balance("alice").await, Some(500));
        assert_eq!(state.get_sequence("alice").await, Some(4));
    }

    #[tokio::test]
    async fn apply_tx_mirrors_apply_nusa_tx_errors() {
        let state = Arc::new(WorldState::new_in_memory());
        let alice_key = SigningKey::from_bytes(&[7u8; 32]);
        let alice = NusaTxV1::address_from_pubkey(&alice_key.verifying_key().to_bytes());
        state.create_account(alice.clone(), 100).await;
        let mut mgr = BatchedStateManager::new(Arc::clone(&state));
        mgr.batch_load(vec![alice.clone(), "bob".to_string()]).await;
        let bad_seq = sign_nusa_tx(
            &alice_key,
            "bob".to_string(),
            10,
            1,
            5,
            vec![],
            1_313_376_900,
        );
        assert!(mgr
            .apply_tx(&bad_seq)
            .unwrap_err()
            .contains("Invalid sequence"));
        let too_big = sign_nusa_tx(
            &alice_key,
            "bob".to_string(),
            100,
            1,
            0,
            vec![],
            1_313_376_900,
        );
        assert!(mgr
            .apply_tx(&too_big)
            .unwrap_err()
            .contains("Insufficient balance"));
        let good = sign_nusa_tx(
            &alice_key,
            "bob".to_string(),
            40,
            2,
            0,
            vec![],
            1_313_376_900,
        );
        mgr.apply_tx(&good).unwrap();
        assert_eq!(mgr.get(&alice).unwrap().balance, 58);
        assert_eq!(mgr.get(&alice).unwrap().sequence, 1);
        assert_eq!(mgr.get("bob").unwrap().balance, 40);
        mgr.batch_commit().await;
        assert_eq!(state.get_balance("bob").await, Some(40));
    }
}
