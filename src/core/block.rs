#![allow(dead_code)]

use sha2::{Sha256, Digest};
use chrono::Utc;
use super::nusa_tx::NusaTxV1;

#[derive(Debug, Clone)]
pub struct Block {
    pub number: u128,
    pub timestamp: i64,
    pub transactions: Vec<NusaTxV1>,
    pub parent_hash: String,
    pub hash: String,
    pub state_root: String,
    pub validator: String,
    pub nonce: u64, // For Proof-of-Work mining
    pub difficulty: u32, // Mining difficulty (leading zero bits)
    /// Phase 4: ids of module ops (signed module log entries) included
    /// in this block, in execution order. Committed in the block hash
    /// when non-empty; empty keeps the pre-phase-4 hash formula so old
    /// block payloads still verify.
    pub module_op_ids: Vec<String>,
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
            nonce: 0, // Mining nonce
            difficulty: 0, // Set by the miner; 0 for validator-produced blocks
            module_op_ids: vec![],
        };
        block.hash = block.calculate_hash();
        block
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
        let mut hasher = Sha256::new();
        hasher.update(self.number.to_be_bytes());
        hasher.update(self.timestamp.to_be_bytes());
        hasher.update(self.parent_hash.as_bytes());
        hasher.update(self.validator.as_bytes());
        hasher.update(self.nonce.to_be_bytes());
        hasher.update(self.difficulty.to_be_bytes());
        for tx in &self.transactions {
            hasher.update(tx.hash.as_bytes());
        }
        if !self.module_op_ids.is_empty() {
            hasher.update(b"nusa-module-ops:v1");
            for op_id in &self.module_op_ids {
                hasher.update(op_id.as_bytes());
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
