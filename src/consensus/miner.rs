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
// Batch 26: reward/halving come from the canonical tokenomics
// constants in core::state (50 NUSA, era = 190_000 blocks) so the
// PoW miner and BFT block economics can never drift apart. The
// miner previously kept its own copies AND halved one block early
// (`block_number / 190_000` pays 25 NUSA at height 190_000, while
// the canonical schedule pays 50 for heights 1..=190_000).
const BLOCK_REWARD: u128 = crate::core::state::INITIAL_BLOCK_REWARD;

/// Phase 7: the reward credits for one mined block, as data. The
/// coordinator/producer integration point if rewards ever move into
/// BFT apply: compute with [`Miner::reward_ops`], then credit with
/// [`Miner::credit_reward_ops`] *inside* the caller's ambient block
/// transaction (it refuses to run outside one, so the credit can
/// never commit separately from the block).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiningRewardOps {
    pub block_number: u128,
    pub total_reward: u128,
    pub miner_address: String,
    pub miner_amount: u128,
    pub ubi_pool_address: String,
    pub ubi_amount: u128,
}
const HALVING_INTERVAL: u128 = crate::core::state::HALVING_INTERVAL_BLOCKS as u128;
const UBI_TAX_RATE: u128 = 2; // 2% of mining rewards go to UBI pool
/// Batch 12B fix: this was a stranded placeholder address
/// (`0xUBI_POOL_...`) that no claim/supply path ever read, so the
/// miner 2% UBI tax was credited where it could never be claimed
/// and `supply_summary` under-reported the pool. The canonical UBI
/// pool is `system:ubi-pool` (BFT block economics, UBI claim debit
/// and main.rs genesis all use it); miner rewards must land there.
/// Rate/amount unchanged — destination bug fix, not a UBI policy
/// change. Pre-existing balances at the old placeholder address
/// (dev chains only) are not migrated.
const UBI_POOL_ADDRESS: &str = crate::core::state::UBI_POOL_ACCOUNT;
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
/// top of the stored chain tip, stores it, and credits the block
/// reward — once per stored block.
///
/// Phase 7 atomicity: the whole round (unbonding release, tx
/// execution, block insert, tx insert, miner + UBI reward credits)
/// runs inside ONE ambient WorldState transaction
/// (`begin_ambient_tx`/`commit_ambient_tx`, the same mechanism as
/// BFT block apply) while holding `module_log::execution_guard`, so
/// local-only mutations cannot join or interleave. Any failure
/// rolls everything back: no stored block without its reward, no
/// reward without its block, no executed txs without the block.
/// Trade-off, documented honestly: the execution guard and the DB
/// transaction are held across the PoW nonce search (the executed
/// tx set determines the block hash, so execution must precede
/// mining), so local mutations wait for the mining round; at the
/// default difficulty (16 bits, ~65k hashes expected) and 2s block
/// interval this is a dev-mode chain, and correctness wins. On the
/// in-memory backend the ambient transaction is a pre-round clone
/// restored on rollback (same as BFT apply on that backend).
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
    /// Batch 7: optional mining pool (MINING_POOL_ENABLED=true).
    /// When set, the miner's 98% reward share is distributed
    /// through the pool by submitted shares instead of credited
    /// directly. Default off: direct credit, exactly as before.
    /// Whether PoW mining itself stays is Zahran's pending
    /// decision; this only wires the pool accounting honestly.
    pool: Option<Arc<MiningPool>>,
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
            pool: MiningPool::from_env(),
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

    /// Mine, store and reward a single block on top of the stored tip,
    /// atomically (see struct docs). Test-only failure injection:
    /// `NUSA_FAIL_MINER_AT=after_block_insert|after_reward` aborts
    /// the round at that point (default off).
    pub async fn mine_block(&self) -> Result<Block, String> {
        let fail_at = std::env::var("NUSA_FAIL_MINER_AT").ok();
        self.mine_block_inner(fail_at.as_deref()).await
    }

    async fn mine_block_inner(&self, fail_at: Option<&str>) -> Result<Block, String> {
        // Serialize with BFT apply/speculation and local mutations:
        // the ambient transaction is process-global.
        let _guard = crate::core::module_log::execution_guard().await;
        self.state.begin_ambient_tx().await.map_err(|e| {
            format!("miner cannot start block transaction: {}", e)
        })?;
        match self.mine_block_in_tx(fail_at).await {
            Ok(block) => {
                self.state.commit_ambient_tx().await.map_err(|e| {
                    format!(
                        "miner block #{} commit failed (ambiguous; check tip before retry): {}",
                        block.number, e
                    )
                })?;
                *self.blocks_mined.write().await += 1;
                Ok(block)
            }
            Err(e) => {
                if let Err(re) = self.state.rollback_ambient_tx().await {
                    return Err(format!(
                        "{} (ambient rollback also failed: {})",
                        e, re
                    ));
                }
                Err(e)
            }
        }
    }

    /// One mining round inside the ambient transaction opened by
    /// [`Miner::mine_block_inner`]. Every WorldState write here joins
    /// that transaction; returning Err rolls the whole round back.
    async fn mine_block_in_tx(&self, fail_at: Option<&str>) -> Result<Block, String> {
        let tip = self
            .state
            .try_latest_block()
            .await?
            .ok_or_else(|| "No genesis block in DB; cannot mine".to_string())?;
        let block_number = tip
            .height
            .checked_add(1)
            .ok_or_else(|| "tip height overflow; cannot mine".to_string())?;
        let block_number_u64 = crate::core::state::height_u64(block_number)
            .ok_or_else(|| format!("block height {} exceeds u64; cannot mine", block_number))?;
        let parent_hash = tip.hash.clone();
        let difficulty = *self.current_difficulty.read().await;

        // Phase 5: release matured validator unbonding at this
        // height (deterministic, same as consensus/producer apply).
        // Mining mode still executes module ops locally (phase 4
        // semantics); validator/* ops need the replicated log.
        // Batch 37: propagate like the consensus apply path
        // (module_log `?`) — silently mining past a failed
        // unbonding release diverges from nodes that applied
        // it and leaves matured stake stuck with no trace.
        // Returning Err rolls the whole round back.
        self.state
            .process_unbonding(block_number_u64)
            .await
            .map_err(|e| format!("process_unbonding at {}: {}", block_number, e))?;
        // Execute mempool transactions for real, in order.
        let transactions = self.mempool.get_transactions(1000).await;
        // Batch 7: same configured executor mode as BFT/producer apply.
        let receipts = self
            .executor
            .execute_batch(transactions.clone(), block_number_u64)
            .await;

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

        // Store block + txs + reward in the same ambient transaction:
        // they commit together or not at all (phase 7). A tx-insert
        // failure is now fatal to the round instead of leaving a
        // stored block with missing tx rows.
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
        if fail_at == Some("after_block_insert") {
            return Err("injected miner failure at after_block_insert (test-only)".to_string());
        }

        self.state
            .insert_transactions(block.number, &transactions, &receipts)
            .await
            .map_err(|e| {
                format!("Failed to insert mined block #{} transactions: {}", block.number, e)
            })?;

        let ops = self.reward_ops(block.number);
        self.credit_reward_ops(&ops).await?;
        if fail_at == Some("after_reward") {
            return Err("injected miner failure at after_reward (test-only)".to_string());
        }

        Ok(block)
    }

    /// Reward credits for `block_number` (miner 98% + UBI pool 2%).
    pub fn reward_ops(&self, block_number: u128) -> MiningRewardOps {
        let total_reward = self.calculate_block_reward(block_number);
        let ubi_amount = (total_reward * UBI_TAX_RATE) / 100;
        MiningRewardOps {
            block_number,
            total_reward,
            miner_address: self.miner_address.clone(),
            miner_amount: total_reward - ubi_amount,
            ubi_pool_address: UBI_POOL_ADDRESS.to_string(),
            ubi_amount,
        }
    }

    /// Credit reward ops. MUST run inside an ambient block
    /// transaction (the caller's, or the miner round's): refuses
    /// otherwise, so a reward can never commit separately from its
    /// block. Either credit failing returns Err and the caller's
    /// rollback undoes both.
    pub async fn credit_reward_ops(&self, ops: &MiningRewardOps) -> Result<(), String> {
        if !self.state.ambient_tx_active() {
            return Err(
                "credit_reward_ops requires an ambient block transaction                  (begin_ambient_tx) so the reward commits with its block"
                    .to_string(),
            );
        }
        // Gate 4 supply invariant: miner reward is NEW supply, counted
        // in the same total_minted as BFT block economics / genesis /
        // faucet, and capped to the remaining supply exactly like
        // capped_block_reward — at MAX_SUPPLY the reward is 0 and the
        // block still produces (liveness), never an unaccounted or
        // over-cap credit. Only units actually credited are counted
        // (pool integer-division remainder stays unminted).
        let mut tok = self.state.load_tokenomics_state().await?;
        let capped_total = ops
            .total_reward
            .min(crate::core::state::MAX_SUPPLY.saturating_sub(tok.total_minted));
        let ubi_amount = (capped_total * UBI_TAX_RATE) / 100;
        let miner_amount = capped_total - ubi_amount;
        let mut credited: u128 = 0;
        match &self.pool {
            Some(pool) => {
                // Pool mode: this miner's share for the round is the
                // block difficulty; payout splits miner_amount
                // across all submitted shares (pool fee to the pool
                // address), inside the same ambient transaction.
                pool.register_miner(ops.miner_address.clone()).await;
                pool.submit_share(
                    ops.miner_address.clone(),
                    *self.current_difficulty.read().await,
                )
                .await;
                credited += pool
                    .distribute_reward_in_tx(miner_amount, Arc::clone(&self.state))
                    .await
                    .map_err(|e| format!("Failed to distribute pool reward: {}", e))?;
                println!(
                    "   💰 Mining reward: {} units (98%) → pool {}",
                    miner_amount, pool.pool_address
                );
            }
            None => {
                if miner_amount > 0 {
                    self.state
                        .add_balance(&ops.miner_address, miner_amount)
                        .await
                        .map_err(|e| format!("Failed to award mining reward: {}", e))?;
                    credited += miner_amount;
                }
                println!(
                    "   💰 Mining reward: {} units (98%) → {}",
                    miner_amount, ops.miner_address
                );
            }
        }
        if ubi_amount > 0 {
            self.state
                .add_balance(&ops.ubi_pool_address, ubi_amount)
                .await
                .map_err(|e| format!("Failed to add UBI tax: {}", e))?;
            credited += ubi_amount;
        }
        println!("   🌍 UBI contribution: {} units (2%)", ubi_amount);
        // Accounting inside the same ambient transaction: commit or
        // roll back together with the credits and the block. Marking
        // last_reward_height also stops BFT apply_block_economics
        // from paying a second reward for this height if the chain
        // switches producer mode / replays the height.
        tok.total_minted = tok.total_minted.saturating_add(credited);
        tok.total_block_rewards = tok.total_block_rewards.saturating_add(credited);
        tok.total_ubi_funded = tok.total_ubi_funded.saturating_add(ubi_amount);
        tok.last_reward_height = tok.last_reward_height.max(crate::core::state::height_u64(ops.block_number).unwrap_or(u64::MAX));
        self.state.save_tokenomics_state(&tok).await?;
        Ok(())
    }

    /// Calculate block reward (with halving). Delegates to the
    /// canonical schedule: 50 NUSA for heights 1..=190_000, halving
    /// every 190_000 blocks, 0 at height 0 (batch 26 off-by-one fix).
    fn calculate_block_reward(&self, block_number: u128) -> u128 {
        let height = u64::try_from(block_number).unwrap_or(u64::MAX);
        crate::core::state::block_reward_for_height(height)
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

    /// Batch 26: miner halving boundary matches BFT canonical
    /// schedule exactly (era = 190_000 blocks, 50 NUSA era 0).
    #[test]
    fn miner_halving_boundary_matches_canonical_schedule() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner-halving".to_string(), mempool, state);
        let unit = crate::core::state::NUSA_UNIT;
        assert_eq!(miner.calculate_block_reward(0), 0);
        assert_eq!(miner.calculate_block_reward(1), 50 * unit);
        assert_eq!(miner.calculate_block_reward(190_000), 50 * unit);
        assert_eq!(miner.calculate_block_reward(190_001), 25 * unit);
        assert_eq!(miner.calculate_block_reward(380_000), 25 * unit);
        assert_eq!(miner.calculate_block_reward(380_001), 12 * unit + unit / 2);
        assert_eq!(BLOCK_REWARD, 50 * unit);
        assert_eq!(HALVING_INTERVAL, 190_000);
        for h in [1u64, 189_999, 190_000, 190_001, 836_000] {
            assert_eq!(
                miner.calculate_block_reward(h as u128),
                crate::core::state::block_reward_for_height(h)
            );
        }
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
        // UBI pool got 2% per block, in the same transactions, at
        // the canonical claimable pool account (batch 12B: was a
        // stranded `0xUBI_POOL_...` placeholder).
        assert_eq!(UBI_POOL_ADDRESS, "system:ubi-pool");
        assert_eq!(
            state.get_balance("system:ubi-pool").await,
            Some(2 * (BLOCK_REWARD * UBI_TAX_RATE / 100))
        );
    }

    /// Phase 7: a failure after block insert / after reward credit
    /// rolls back the WHOLE round — no block, no reward — and the
    /// next round mines the same height and pays exactly once.
    #[tokio::test]
    async fn failed_round_rolls_back_block_and_reward() {
        std::env::set_var("MINING_DIFFICULTY", "8");
        std::env::set_var("MINING_BLOCK_INTERVAL_MS", "0");
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner2".to_string(), mempool, state.clone());

        for fail_at in ["after_block_insert", "after_reward"] {
            let err = miner.mine_block_inner(Some(fail_at)).await.unwrap_err();
            assert!(err.contains("injected"), "unexpected: {}", err);
            // Tip still genesis, no reward, no UBI credit.
            assert_eq!(state.latest_block().await.unwrap().height, 0);
            assert_eq!(state.get_balance("nusa1miner2").await, None);
            assert_eq!(state.get_balance(UBI_POOL_ADDRESS).await, None);
            assert_eq!(miner.get_blocks_mined().await, 0);
        }
        // Clean round: height 1, reward exactly once.
        let block = miner.mine_block_inner(None).await.unwrap();
        assert_eq!(block.number, 1);
        let ops = miner.reward_ops(1);
        assert_eq!(state.get_balance("nusa1miner2").await, Some(ops.miner_amount));
        assert_eq!(state.get_balance(UBI_POOL_ADDRESS).await, Some(ops.ubi_amount));
        assert_eq!(ops.miner_amount + ops.ubi_amount, ops.total_reward);
    }

    /// Phase 7: reward credit refuses to run outside an ambient
    /// block transaction (cannot commit separately from a block).
    #[tokio::test]
    async fn credit_reward_ops_requires_ambient_tx() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner3".to_string(), mempool, state.clone());
        let ops = miner.reward_ops(1);
        assert!(miner.credit_reward_ops(&ops).await.is_err());
        assert_eq!(state.get_balance("nusa1miner3").await, None);
    }

    /// Batch 7: pool payout splits by shares, pool fee to pool
    /// address, shares reset only on success; standalone
    /// distribute_reward wraps its own ambient transaction.
    #[tokio::test]
    async fn pool_distributes_by_shares_with_fee() {
        let state = Arc::new(WorldState::new_in_memory());
        let pool = MiningPool::new("nusa1pool".to_string(), 2);
        pool.register_miner("nusa1alice".to_string()).await;
        pool.register_miner("nusa1bob".to_string()).await;
        pool.submit_share("nusa1alice".to_string(), 300).await;
        pool.submit_share("nusa1bob".to_string(), 100).await;

        pool.distribute_reward(1_000_000, Arc::clone(&state)).await.unwrap();
        // Fee 2% = 20_000; distributable 980_000 split 3:1.
        assert_eq!(state.get_balance("nusa1pool").await, Some(20_000));
        assert_eq!(state.get_balance("nusa1alice").await, Some(735_000));
        assert_eq!(state.get_balance("nusa1bob").await, Some(245_000));
        // Shares reset: a second distribution pays nothing.
        pool.distribute_reward(1_000_000, Arc::clone(&state)).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(735_000));
    }

    /// Batch 7: miner with pool enabled routes the 98% share
    /// through the pool inside the mining round transaction.
    #[tokio::test]
    async fn miner_pool_mode_pays_through_pool() {
        std::env::set_var("MINING_DIFFICULTY", "8");
        std::env::set_var("MINING_BLOCK_INTERVAL_MS", "0");
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let mut miner = Miner::new("nusa1poolminer".to_string(), mempool, state.clone());
        miner.pool = Some(Arc::new(MiningPool::new("nusa1pooladdr".to_string(), 2)));

        let block = miner.mine_block().await.unwrap();
        assert_eq!(block.number, 1);
        let ops = miner.reward_ops(1);
        let fee = ops.miner_amount * 2 / 100;
        // Sole share holder: miner gets miner_amount - pool fee.
        assert_eq!(
            state.get_balance("nusa1poolminer").await,
            Some(ops.miner_amount - fee)
        );
        assert_eq!(state.get_balance("nusa1pooladdr").await, Some(fee));
        assert_eq!(state.get_balance(UBI_POOL_ADDRESS).await, Some(ops.ubi_amount));
    }

    /// Gate 4: miner reward counted in total_minted; at MAX_SUPPLY
    /// the reward is 0 (block still credits nothing, no over-cap
    /// mint); near cap it is capped to exactly the remaining supply.
    #[tokio::test]
    async fn miner_reward_counted_and_capped_at_max_supply() {
        use crate::core::state::{DEV_FUND_GENESIS_ALLOCATION, MAX_SUPPLY, NUSA_UNIT};
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1capminer".to_string(), mempool, state.clone());

        // Normal: 50 NUSA reward counted once.
        state.begin_ambient_tx().await.unwrap();
        miner.credit_reward_ops(&miner.reward_ops(1)).await.unwrap();
        state.commit_ambient_tx().await.unwrap();
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, DEV_FUND_GENESIS_ALLOCATION + 50 * NUSA_UNIT);
        assert_eq!(tok.total_block_rewards, 50 * NUSA_UNIT);
        assert_eq!(tok.total_ubi_funded, 1 * NUSA_UNIT);
        assert_eq!(tok.last_reward_height, 1);

        // Near cap: only the remaining 10 NUSA is minted (9.8 / 0.2).
        let mut tok = tok;
        tok.total_minted = MAX_SUPPLY - 10 * NUSA_UNIT;
        state.save_tokenomics_state(&tok).await.unwrap();
        let miner_before = state.get_balance("nusa1capminer").await.unwrap();
        let ubi_before = state.get_balance(UBI_POOL_ADDRESS).await.unwrap();
        state.begin_ambient_tx().await.unwrap();
        miner.credit_reward_ops(&miner.reward_ops(2)).await.unwrap();
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(
            state.get_balance("nusa1capminer").await,
            Some(miner_before + 98 * NUSA_UNIT / 10)
        );
        assert_eq!(
            state.get_balance(UBI_POOL_ADDRESS).await,
            Some(ubi_before + 2 * NUSA_UNIT / 10)
        );
        assert_eq!(state.load_tokenomics_state().await.unwrap().total_minted, MAX_SUPPLY);

        // At cap: zero reward, zero mint, height still marked so BFT
        // economics cannot pay this height a second time.
        state.begin_ambient_tx().await.unwrap();
        miner.credit_reward_ops(&miner.reward_ops(3)).await.unwrap();
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1capminer").await, Some(miner_before + 98 * NUSA_UNIT / 10));
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, MAX_SUPPLY);
        assert_eq!(tok.last_reward_height, 3);
    }

    /// Gate 4: pool mode counts only units actually credited — the
    /// integer-division remainder stays unminted, so
    /// total_minted == dev-fund genesis + sum(credited balances).
    #[tokio::test]
    async fn miner_pool_remainder_not_counted_as_minted() {
        use crate::core::state::DEV_FUND_GENESIS_ALLOCATION;
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let mut miner = Miner::new("nusa1poolcap".to_string(), mempool, state.clone());
        let pool = Arc::new(MiningPool::new("nusa1poolcapaddr".to_string(), 2));
        pool.register_miner("nusa1sharealice".to_string()).await;
        pool.register_miner("nusa1sharebob".to_string()).await;
        pool.submit_share("nusa1sharealice".to_string(), 1).await;
        pool.submit_share("nusa1sharebob".to_string(), 1).await;
        *miner.current_difficulty.write().await = 1;
        miner.pool = Some(pool);

        state.begin_ambient_tx().await.unwrap();
        miner.credit_reward_ops(&miner.reward_ops(1)).await.unwrap();
        state.commit_ambient_tx().await.unwrap();

        let mut credited: u128 = 0;
        for a in [
            "nusa1poolcap",
            "nusa1sharealice",
            "nusa1sharebob",
            "nusa1poolcapaddr",
            UBI_POOL_ADDRESS,
        ] {
            credited += state.get_balance(a).await.unwrap_or(0);
        }
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, DEV_FUND_GENESIS_ALLOCATION + credited);
        assert!(credited <= BLOCK_REWARD);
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
    /// Pool from environment: `MINING_POOL_ENABLED=true` plus
    /// `MINING_POOL_ADDRESS` (required) and `MINING_POOL_FEE_PERCENT`
    /// (default 2, clamped 0..=50). Returns None when disabled or
    /// misconfigured (logged), so the miner falls back to direct
    /// reward credit instead of paying a placeholder address.
    pub fn from_env() -> Option<Arc<Self>> {
        let enabled = matches!(
            std::env::var("MINING_POOL_ENABLED").ok().as_deref(),
            Some(v) if v.eq_ignore_ascii_case("true") || v == "1"
        );
        if !enabled {
            return None;
        }
        let address = std::env::var("MINING_POOL_ADDRESS").unwrap_or_default();
        if address.trim().is_empty() {
            eprintln!(
                "⚠️ MINING_POOL_ENABLED=true but MINING_POOL_ADDRESS is empty; pool disabled, direct reward credit"
            );
            return None;
        }
        let fee = std::env::var("MINING_POOL_FEE_PERCENT")
            .ok()
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(2)
            .min(50);
        println!("👷 Mining pool enabled: {} (fee {}%)", address, fee);
        Some(Arc::new(Self::new(address, fee)))
    }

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

    /// NOTE (gate 4): standalone distribution credits balances
    /// WITHOUT supply accounting — production rewards must go
    /// through Miner::credit_reward_ops (capped + counted). This
    /// wrapper remains for pool tests/manual payout of an already
    /// accounted amount.
    ///
    /// Distribute mining reward to pool participants atomically
    /// (phase 7): all credits run in one ambient transaction under
    /// the execution guard; any failure rolls every credit back and
    /// shares are kept for a retry (previously partial payouts were
    /// kept and shares cleared anyway). Returns Err on failure.
    /// Note: integer-division remainder of `distributable` is not
    /// paid out (pre-existing; it stays undistributed).
    pub async fn distribute_reward(
        &self,
        total_reward: u128,
        state: Arc<WorldState>,
    ) -> Result<(), String> {
        let _guard = crate::core::module_log::execution_guard().await;
        state.begin_ambient_tx().await?;
        match self.distribute_reward_in_tx(total_reward, Arc::clone(&state)).await {
            Ok(_credited) => state.commit_ambient_tx().await,
            Err(e) => {
                let _ = state.rollback_ambient_tx().await;
                Err(e)
            }
        }
    }

    /// Distribute inside the caller's ambient block transaction
    /// (batch 7: the miner round). Caller must hold the execution
    /// guard and an active ambient transaction; shares reset only
    /// after every credit succeeded, so a caller rollback keeps
    /// them for the retry round. Note: if the caller later rolls
    /// back after this returns Ok, credits roll back with the block
    /// but shares were already reset — the retry round re-submits
    /// its share, so no payout is lost or doubled.
    /// Returns units actually credited (pool fee + share payouts);
    /// the integer-division remainder is not credited and, per the
    /// supply invariant, must not be counted as minted by callers.
    pub async fn distribute_reward_in_tx(
        &self,
        total_reward: u128,
        state: Arc<WorldState>,
    ) -> Result<u128, String> {
        if !state.ambient_tx_active() {
            return Err(
                "distribute_reward_in_tx requires an ambient block transaction".to_string(),
            );
        }
        let shares_snapshot: Vec<(String, u64)> = {
            let shares = self.shares.read().await;
            shares.iter().map(|(m, s)| (m.clone(), *s)).collect()
        };
        let total_shares: u64 = shares_snapshot.iter().map(|(_, s)| *s).sum();
        if total_shares == 0 {
            println!("⚠️  No shares to distribute");
            return Ok(0);
        }

        // Pool fee
        let pool_fee = (total_reward * self.fee_percent as u128) / 100;
        let distributable = total_reward - pool_fee;
        // Whole-NUSA display only (native asset is 12 decimals by
        // definition; amounts themselves stay in base units).
        let whole = |base: u128| {
            base / 10u128.pow(crate::rpc::token::NATIVE_DECIMALS as u32)
        };
        println!("💰 Distributing pool reward:");
        println!("   Total: {} NUSA", whole(total_reward));
        println!("   Pool fee ({}%): {} NUSA", self.fee_percent, whole(pool_fee));
        println!("   Distributable: {} NUSA", whole(distributable));

        let result = async {
            let mut credited: u128 = 0;
            for (miner, miner_shares) in &shares_snapshot {
                let miner_reward =
                    (distributable * *miner_shares as u128) / total_shares as u128;
                state.add_balance(miner, miner_reward).await.map_err(|e| {
                    format!("Failed to pay {}: {}", miner, e)
                })?;
                credited += miner_reward;
                println!("   💸 {} NUSA → {}", whole(miner_reward), miner);
            }
            if pool_fee > 0 {
                state
                    .add_balance(&self.pool_address, pool_fee)
                    .await
                    .map_err(|e| format!("Failed to pay pool fee: {}", e))?;
                credited += pool_fee;
            }
            Ok::<u128, String>(credited)
        }
        .await;
        match result {
            Ok(credited) => {
                // Reset shares only after every credit succeeded.
                self.shares.write().await.clear();
                Ok(credited)
            }
            Err(e) => Err(e),
        }
    }
}
