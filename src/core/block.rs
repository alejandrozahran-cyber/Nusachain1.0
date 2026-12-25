#![allow(dead_code)]

use super::nusa_tx::NusaTxV1;
use chrono::Utc;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct Block {
    pub number: u128,
    pub timestamp: i64,
    pub transactions: Vec<NusaTxV1>,
    pub parent_hash: String,
    pub hash: String,
    pub state_root: String,
    pub validator: String,
    pub nonce: u64,      // For Proof-of-Work mining
    pub difficulty: u32, // Mining difficulty (leading zero bits)
    /// Phase 4: ids of module ops (signed module log entries) included
    /// in this block, in execution order. Committed in the block hash
    /// when non-empty; empty keeps the pre-phase-4 hash formula so old
    /// block payloads still verify.
    pub module_op_ids: Vec<String>,
    /// Parent module state hash committed into the block hash when non-empty.
    pub module_state_hash_prev: String,
    /// Post-execution module state hash committed into the block hash when non-empty.
    pub module_state_hash_post: String,
    /// Sorted unique precommit signers from height - 1 committed deterministically.
    pub last_commit_signers: Vec<String>,
}

impl Block {
    pub fn new(number: u128, parent_hash: String, validator: String) -> Self {
        let mut block = Block {
            number,
            timestamp: Utc::now().timestamp(),
            transactions: vec![],
            parent_hash: parent_hash.clone(),
            hash: String::new(),
            state_root: String::from("0x0"),
            validator,
            nonce: 0,      // Mining nonce
            difficulty: 0, // Set by the miner; 0 for validator-produced blocks
            module_op_ids: vec![],
            module_state_hash_prev: String::new(),
            module_state_hash_post: String::new(),
            last_commit_signers: vec![],
        };
        block.hash = block.calculate_hash();
        block
    }

    pub fn set_module_state_hashes(&mut self, prev: String, post: String) {
        self.module_state_hash_prev = prev;
        // `state_root` is the post-execution state commitment: mirror
        // `module_state_hash_post` (already bound into the block hash)
        // instead of leaving the `"0x0"` placeholder from `Block::new`.
        // Empty post (legacy payloads) keeps the placeholder.
        self.state_root = if post.is_empty() {
            String::from("0x0")
        } else {
            post.clone()
        };
        self.module_state_hash_post = post;
        self.hash = self.calculate_hash();
    }

    pub fn set_last_commit_signers(&mut self, mut signers: Vec<String>) {
        signers.sort();
        signers.dedup();
        self.last_commit_signers = signers;
        self.hash = self.calculate_hash();
    }

    pub fn add_transaction(&mut self, tx: NusaTxV1) -> bool {
        self.transactions.push(tx);
        self.hash = self.calculate_hash();
        true
    }

    /// Phase 4: commit a module op id into the block (execution order
    /// is the order ids are added).
    pub fn add_module_op(&mut self, op_id: String) {
        self.module_op_ids.push(op_id);
        self.hash = self.calculate_hash();
    }

    /// Block hash over the header fields and the transaction hashes.
    /// The miner searches `nonce` until this hash has enough leading zero
    /// bits, so a mined block's stored hash is exactly this value and
    /// `verify()` holds for mined and validator blocks alike.
    pub fn calculate_hash(&self) -> String {
        let tx_hashes: Vec<&str> = self
            .transactions
            .iter()
            .map(|tx| tx.hash.as_str())
            .collect();
        Self::compute_hash_from_parts(
            self.number,
            self.timestamp,
            &self.parent_hash,
            &self.validator,
            self.nonce,
            self.difficulty,
            &tx_hashes,
            &self.module_op_ids,
            &self.module_state_hash_prev,
            &self.module_state_hash_post,
            &self.last_commit_signers,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash_from_parts(
        number: u128,
        timestamp: i64,
        parent_hash: &str,
        validator: &str,
        nonce: u64,
        difficulty: u32,
        tx_hashes: &[&str],
        module_op_ids: &[String],
        module_state_hash_prev: &str,
        module_state_hash_post: &str,
        last_commit_signers: &[String],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(number.to_be_bytes());
        hasher.update(timestamp.to_be_bytes());
        hasher.update(parent_hash.as_bytes());
        hasher.update(validator.as_bytes());
        hasher.update(nonce.to_be_bytes());
        hasher.update(difficulty.to_be_bytes());
        for tx_hash in tx_hashes {
            hasher.update(tx_hash.as_bytes());
        }
        if !module_op_ids.is_empty() {
            hasher.update(b"nusa-module-ops:v1");
            for op_id in module_op_ids {
                hasher.update(op_id.as_bytes());
            }
        }
        if !module_state_hash_prev.is_empty() || !module_state_hash_post.is_empty() {
            hasher.update(b"nusa-module-state:v1");
            hasher.update(module_state_hash_prev.as_bytes());
            hasher.update(b"\n");
            hasher.update(module_state_hash_post.as_bytes());
        }
        if !last_commit_signers.is_empty() {
            hasher.update(b"nusa-last-commit:v1");
            for signer in last_commit_signers {
                hasher.update(signer.as_bytes());
                hasher.update(b"\n");
            }
        }
        format!("0x{:x}", hasher.finalize())
    }

    pub fn verify(&self) -> bool {
        self.hash == self.calculate_hash()
    }
}

#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub number: u128,
    pub hash: String,
    pub parent_hash: String,
    pub timestamp: i64,
}

impl From<&Block> for BlockHeader {
    fn from(block: &Block) -> Self {
        BlockHeader {
            number: block.number,
            hash: block.hash.clone(),
            parent_hash: block.parent_hash.clone(),
            timestamp: block.timestamp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_hash_binds_module_state_hashes() {
        let mut block = Block::new(1, "0xparent".to_string(), "nusa1val".to_string());
        let base_hash = block.hash.clone();
        assert!(block.verify());

        assert_eq!(block.state_root, "0x0");
        block.set_module_state_hashes("0xprev1".to_string(), "0xpost1".to_string());
        assert_ne!(block.hash, base_hash);
        assert!(block.verify());
        // state_root mirrors the committed post-execution state hash.
        assert_eq!(block.state_root, "0xpost1");

        let committed_hash = block.hash.clone();
        block.module_state_hash_post = "0xevil".to_string();
        assert!(!block.verify());
        assert_ne!(block.calculate_hash(), committed_hash);

        block.module_state_hash_post = "0xpost1".to_string();
        block.module_state_hash_prev = "0xevilprev".to_string();
        assert!(!block.verify());
    }
}
