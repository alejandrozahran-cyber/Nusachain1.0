#![allow(dead_code)]

use super::nusa_tx::NusaTxV1;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::RwLock;

pub struct Mempool {
    pending: Arc<RwLock<VecDeque<NusaTxV1>>>,
    by_hash: Arc<RwLock<HashMap<String, NusaTxV1>>>,
    max_size: usize,
}

impl Mempool {
    pub fn new(max_size: usize) -> Self {
        Mempool {
            pending: Arc::new(RwLock::new(VecDeque::new())),
            by_hash: Arc::new(RwLock::new(HashMap::new())),
            max_size,
        }
    }

    pub async fn add_transaction(&self, tx: NusaTxV1) -> Result<(), String> {
        tx.validate_chain_id()?;
        if tx.verify_signature().is_err() {
            return Err("Invalid signature".to_string());
        }

        let mut pending = self.pending.write().await;
        let mut by_hash = self.by_hash.write().await;

        if pending.len() >= self.max_size {
            return Err("Mempool full".to_string());
        }

        if by_hash.contains_key(&tx.hash) {
            return Err("Transaction already exists".to_string());
        }

        by_hash.insert(tx.hash.clone(), tx.clone());
        pending.push_back(tx);

        Ok(())
    }

    pub async fn get_transactions(&self, count: usize) -> Vec<NusaTxV1> {
        let mut pending = self.pending.write().await;
        let mut by_hash = self.by_hash.write().await;
        let mut result = Vec::new();

        for _ in 0..count.min(pending.len()) {
            if let Some(tx) = pending.pop_front() {
                by_hash.remove(&tx.hash);
                result.push(tx);
            }
        }

        result
    }

    /// Clone up to `count` pending txs without removing them (consensus
    /// proposer peeks; txs are removed only when their block finalizes).
    pub async fn peek_transactions(&self, count: usize) -> Vec<NusaTxV1> {
        let pending = self.pending.read().await;
        pending.iter().take(count).cloned().collect()
    }

    /// Remove finalized txs from pending + index.
    pub async fn remove_transactions(&self, hashes: &[String]) {
        let set: std::collections::HashSet<&String> = hashes.iter().collect();
        let mut pending = self.pending.write().await;
        pending.retain(|tx| !set.contains(&tx.hash));
        let mut by_hash = self.by_hash.write().await;
        for h in hashes {
            by_hash.remove(h);
        }
    }

    pub async fn size(&self) -> usize {
        self.pending.read().await.len()
    }

    pub async fn remove_transaction(&self, hash: &str) {
        let mut by_hash = self.by_hash.write().await;
        by_hash.remove(hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nusa_tx::{sign_nusa_tx, NUSA_CHAIN_ID};
    use ed25519_dalek::SigningKey;

    fn signed_tx(chain_id: u32) -> NusaTxV1 {
        let sender = SigningKey::from_bytes(&[1; 32]);
        let recipient = SigningKey::from_bytes(&[2; 32]);
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
        sign_nusa_tx(&sender, to, 1, 1, 0, Vec::new(), chain_id)
    }

    #[tokio::test]
    async fn rejects_transaction_from_another_chain() {
        let mempool = Mempool::new(10);
        let err = mempool
            .add_transaction(signed_tx(NUSA_CHAIN_ID + 1))
            .await
            .unwrap_err();

        assert!(err.contains("Invalid chain_id"));
        assert_eq!(mempool.size().await, 0);
    }

    #[tokio::test]
    async fn accepts_transaction_for_nusa_chain() {
        let mempool = Mempool::new(10);
        mempool
            .add_transaction(signed_tx(NUSA_CHAIN_ID))
            .await
            .unwrap();

        assert_eq!(mempool.size().await, 1);
    }
}
