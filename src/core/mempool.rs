#![allow(dead_code)]

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::RwLock;
use super::nusa_tx::NusaTxV1;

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
        let mut pending = self.pending.write().await;
        let mut by_hash = self.by_hash.write().await;

        if tx.verify_signature().is_err() {
            return Err("Invalid signature".to_string());
        }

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

        for _ in 0..count. min(pending.len()) {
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
        for h in hashes { by_hash.remove(h); }
    }

    pub async fn size(&self) -> usize {
        self.pending.read().await.len()
    }

    pub async fn remove_transaction(&self, hash: &str) {
        let mut by_hash = self.by_hash.write(). await;
        by_hash. remove(hash);
    }
}
