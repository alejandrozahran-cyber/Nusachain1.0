#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::Instant;
use crate::core::{Block, Mempool, TransactionExecutor, WorldState};

// Mining difficulty and reward.
// Difficulty is measured in leading zero *bits* of the block hash.
// (The old target calculation treated "4" as 4 bits via a partial byte,
// so ~1 in 16 hashes passed and thousands of blocks were "mined" per
// second without ever being stored.)
const DEFAULT_DIFFICULTY_BITS: u32 = 16;
const BLOCK_REWARD: u128 = 50_000_000_000_000; // 50 NUSA per block
const HALVING_INTERVAL: u128 = 190_000; // Halve reward every 190k blocks (adjusted for 19M supply)
const UBI_TAX_RATE: u128 = 2; // 2% of mining rewards go to UBI pool
const UBI_POOL_ADDRESS: &str = "system:ubi-pool";
/// Default minimum time between mined blocks, so local dev mining cannot
/// inflate balances with thousands of blocks per second regardless of
/// hashrate. Override with MINING_BLOCK_INTERVAL_MS.
const DEFAULT_BLOCK_INTERVAL_MS: u64 = 2_000;

fn env_u32(key: &str, default: u32) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(default)
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

/// Count leading zero bits in a hex hash string (with or without 0x).
pub fn leading_zero_bits(hash_hex: &str) -> u32 {
    let clean = hash_hex.trim_start_matches("0x");
    let bytes = match hex::decode(clean) {
        Ok(b) => b,
        Err(_) => return 0,
    };
    let mut bits = 0u32;
    for byte in bytes {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Proof-of-Work Miner. In MINING_MODE the miner is the single block
/// producer: it executes mempool transactions, mines the next block on
/// top of the stored chain tip, stores it, and only then credits the
/// block reward — once per stored block.
pub struct Miner {
    pub miner_address: String,
    pub mempool: Arc<Mempool>,
    pub state: Arc<WorldState>,
    executor: TransactionExecutor,
    pub current_difficulty: Arc<RwLock<u32>>,
    pub total_hashrate: Arc<RwLock<u64>>,
    pub blocks_mined: Arc<RwLock<u128>>,
    pub mining: Arc<RwLock<bool>>,
    block_interval_ms: u64,
}

impl Miner {
    pub fn new(
        miner_address: String,
        mempool: Arc<Mempool>,
        state: Arc<WorldState>,
    ) -> Self {
        Miner {
            miner_address,
            mempool,
            executor: TransactionExecutor::new(state.clone()),
            state,
            current_difficulty: Arc::new(RwLock::new(env_u32(
                "MINING_DIFFICULTY",
                DEFAULT_DIFFICULTY_BITS,
            ))),
            total_hashrate: Arc::new(RwLock::new(0)),
            blocks_mined: Arc::new(RwLock::new(0)),
            mining: Arc::new(RwLock::new(false)),
            block_interval_ms: env_u64("MINING_BLOCK_INTERVAL_MS", DEFAULT_BLOCK_INTERVAL_MS),
        }
    }

    /// Start mining loop
    pub async fn start_mining(&self) {
        {
            let mut is_mining = self.mining.write().await;
            *is_mining = true;
        }

        println!("⛏️  Mining started!");
        println!("💰 Miner address: {}", self.miner_address);
        println!(
            "🎯 Difficulty: {} leading zero bits | min block interval: {}ms",
            *self.current_difficulty.read().await,
            self.block_interval_ms
        );

        while *self.mining.read().await {
            let started = Instant::now();
            match self.mine_block().await {
                Ok(block) => {
                    println!(
                        "✅ Block #{} mined & stored | hash {} | prev {} | nonce {} | {} txs",
                        block.number,
                        block.hash,
                        block.parent_hash,
                        block.nonce,
                        block.transactions.len()
                    );
                }
                Err(e) => {
                    eprintln!("⚠️ Mining round failed: {}", e);
                }
            }
            // Enforce a sane block rate for local dev.
            let elapsed = started.elapsed();
            let interval = Duration::from_millis(self.block_interval_ms);
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
    }

    /// Stop mining
    pub async fn stop_mining(&self) {
        let mut is_mining = self.mining.write().await;
        *is_mining = false;
        println!("⛏️  Mining stopped");
    }

    /// Mine, store and reward a single block on top of the stored tip.
    pub async fn mine_block(&self) -> Result<Block, String> {
        let tip = self
            .state
            .latest_block()
            .await
            .ok_or_else(|| "No genesis block in DB; cannot mine".to_string())?;
        let block_number = tip.height + 1;
        let parent_hash = tip.hash.clone();
        let difficulty = *self.current_difficulty.read().await;

        // Phase 5: release matured validator unbonding at this
        // height (deterministic, same as consensus/producer apply).
        // Mining mode still executes module ops locally (phase 4
        // semantics); validator/* ops need the replicated log.
        let _ = self.state.process_unbonding(block_number as u64).await;
        // Execute mempool transactions for real, in order.
        let transactions = self.mempool.get_transactions(1000).await;
        let mut receipts = Vec::with_capacity(transactions.len());
        for tx in &transactions {
            receipts.push(self.executor.execute(tx, block_number as u64).await);
        }

        let mut block = Block::new(block_number, parent_hash, self.miner_address.clone());
        block.difficulty = difficulty;
        for (tx, receipt) in transactions.iter().zip(receipts.iter()) {
            if receipt.status {
                block.add_transaction(tx.clone());
            }
        }

        println!(
            "⛏️  Mining block #{} (difficulty {} bits, {} txs)...",
            block_number,
            difficulty,
            block.transactions.len()
        );

        // Proof-of-Work: search nonce until the block hash itself has
        // enough leading zero bits.
        let start = Instant::now();
        let mut nonce: u64 = 0;
        loop {
            block.nonce = nonce;
            block.hash = block.calculate_hash();
            if leading_zero_bits(&block.hash) >= difficulty {
                break;
            }
            nonce = nonce.wrapping_add(1);
            // Yield periodically so RPC/other tasks are not starved.
            if nonce % 50_000 == 0 {
                tokio::task::yield_now().await;
            }
        }
        let elapsed = start.elapsed();
        let hashes = nonce + 1;
        let hashrate = (hashes as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
        println!(
            "   ✅ PoW found: nonce {} | {} hashes in {:.2}s | ~{} H/s",
            nonce,
            hashes,
            elapsed.as_secs_f64(),
            hashrate
        );
        *self.total_hashrate.write().await = hashrate;

        // Store first — reward is credited only for a stored block, once.
        self.state
            .insert_block(
                block.number,
                &block.hash,
                &block.parent_hash,
                block.timestamp,
                block.transactions.len(),
            )
            .await
            .map_err(|e| format!("Failed to store mined block #{}: {}", block.number, e))?;

        if let Err(e) = self
            .state
            .insert_transactions(block.number, &transactions, &receipts)
            .await
        {
            eprintln!("⚠️ Failed to insert mined block transactions: {}", e);
        }

        self.award_mining_reward(block.number).await;
        *self.blocks_mined.write().await += 1;

        Ok(block)
    }

    /// Award mining reward to miner (with 2% UBI tax).
    /// Called only after the block has been stored.
    async fn award_mining_reward(&self, block_number: u128) {
        let total_reward = self.calculate_block_reward(block_number);
        let ubi_tax = (total_reward * UBI_TAX_RATE) / 100;
        let miner_reward = total_reward - ubi_tax;

        match self.state.add_balance(&self.miner_address, miner_reward).await {
            Ok(_) => {
                println!(
                    "   💰 Mining reward: {} units (98%) → {}",
                    miner_reward, self.miner_address
                );
            }
            Err(e) => {
                println!("   ❌ Failed to award mining reward: {}", e);
                return;
            }
        }

        match self.state.add_balance(UBI_POOL_ADDRESS, ubi_tax).await {
            Ok(_) => {
                println!("   🌍 UBI contribution: {} units (2%)", ubi_tax);
            }
            Err(e) => {
                println!("   ⚠️  Failed to add UBI tax: {}", e);
            }
        }
    }

    /// Calculate block reward (with halving)
    fn calculate_block_reward(&self, block_number: u128) -> u128 {
        let halvings = block_number / HALVING_INTERVAL;
        BLOCK_REWARD >> halvings.min(64)
    }

    pub async fn get_hashrate(&self) -> u64 {
        *self.total_hashrate.read().await
    }

    pub async fn get_blocks_mined(&self) -> u128 {
        *self.blocks_mined.read().await
    }

    pub async fn get_difficulty(&self) -> u32 {
        *self.current_difficulty.read().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_zero_bits_counts_bits() {
        assert_eq!(leading_zero_bits("0x0000ffff"), 16);
        assert_eq!(leading_zero_bits("0x0fffffff"), 4);
        assert_eq!(leading_zero_bits("0x80"), 0);
        assert_eq!(leading_zero_bits("0x00"), 8);
        assert_eq!(leading_zero_bits("not-hex"), 0);
    }

    #[tokio::test]
    async fn mined_blocks_are_stored_sequential_and_rewarded_once() {
        std::env::set_var("MINING_DIFFICULTY", "8");
        std::env::set_var("MINING_BLOCK_INTERVAL_MS", "0");
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner".to_string(), mempool, state.clone());

        let b1 = miner.mine_block().await.unwrap();
        let b2 = miner.mine_block().await.unwrap();

        assert_eq!(b1.number, 1);
        assert_eq!(b2.number, 2);
        assert_eq!(b2.parent_hash, b1.hash);
        assert!(b1.verify() && b2.verify());
        assert!(leading_zero_bits(&b1.hash) >= 8);

        // Stored, and tip advanced.
        let tip = state.latest_block().await.unwrap();
        assert_eq!(tip.height, 2);
        assert_eq!(tip.hash, b2.hash);

        // Reward credited exactly once per stored block (98% of 50 NUSA).
        let expected = 2 * (BLOCK_REWARD - BLOCK_REWARD * UBI_TAX_RATE / 100);
        assert_eq!(state.get_balance("nusa1miner").await, Some(expected));
    }
}

/// Mining pool for coordinating multiple miners
pub struct MiningPool {
    pub pool_address: String,
    pub miners: Arc<RwLock<Vec<String>>>,
    pub shares: Arc<RwLock<std::collections::HashMap<String, u64>>>,
    pub fee_percent: u8, // Pool fee (e.g., 2%)
}

impl MiningPool {
    pub fn new(pool_address: String, fee_percent: u8) -> Self {
        MiningPool {
            pool_address,
            miners: Arc::new(RwLock::new(Vec::new())),
            shares: Arc::new(RwLock::new(std::collections::HashMap::new())),
            fee_percent,
        }
    }

    /// Register a miner to the pool
    pub async fn register_miner(&self, miner_address: String) {
        let mut miners = self.miners.write().await;
        if !miners.contains(&miner_address) {
            miners.push(miner_address.clone());
            println!("👷 Miner registered to pool: {}", miner_address);
        }
    }

    /// Submit a mining share
    pub async fn submit_share(&self, miner_address: String, difficulty: u32) {
        let mut shares = self.shares.write().await;
        let count = shares.entry(miner_address.clone()).or_insert(0);
        *count += difficulty as u64;
        println!("📊 Share submitted by: {} (difficulty: {})", miner_address, difficulty);
    }

    /// Distribute mining reward to pool participants
    pub async fn distribute_reward(&self, total_reward: u128, state: Arc<WorldState>) {
        let shares = self.shares.read().await;
        let total_shares: u64 = shares.values().sum();

        if total_shares == 0 {
            println!("⚠️  No shares to distribute");
            return;
        }

        // Pool fee
        let pool_fee = (total_reward * self.fee_percent as u128) / 100;
        let distributable = total_reward - pool_fee;

        println!("💰 Distributing pool reward:");
        println!("   Total: {} NUSA", total_reward / 1_000_000_000_000);
        println!("   Pool fee ({}%): {} NUSA", self.fee_percent, pool_fee / 1_000_000_000_000);
        println!("   Distributable: {} NUSA", distributable / 1_000_000_000_000);

        // Distribute proportionally
        for (miner, miner_shares) in shares.iter() {
            let miner_reward = (distributable * *miner_shares as u128) / total_shares as u128;

            match state.add_balance(miner, miner_reward).await {
                Ok(_) => {
                    println!("   💸 {} NUSA → {}", miner_reward / 1_000_000_000_000, miner);
                }
                Err(e) => {
                    println!("   ❌ Failed to pay {}: {}", miner, e);
                }
            }
        }

        // Pay pool fee
        if pool_fee > 0 {
            let _ = state.add_balance(&self.pool_address, pool_fee).await;
        }

        // Reset shares for next round
        drop(shares);
        let mut shares_mut = self.shares.write().await;
        shares_mut.clear();
    }
}
