#![allow(dead_code)]

use crate::core::{Block, Mempool, TransactionExecutor, WorldState};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::Instant;

// Mining difficulty and reward.
// Difficulty is measured in leading zero *bits* of the block hash.
// (The old target calculation treated "4" as 4 bits via a partial byte,
// so ~1 in 16 hashes passed and thousands of blocks were "mined" per
// second without ever being stored.)
const DEFAULT_DIFFICULTY_BITS: u32 = 16;
// Batch 71: PoW mining is DISABLED fail-closed by Founder
// Zahran's decision — BFT validators are the only emission
// path (5 ZRAX, halving every 1,400,000 blocks, 12s). The
// miner code below is retained as documented history (not
// silently deleted), but every entry point that could mint,
// credit a reward, distribute a pool payout or produce a
// block refuses explicitly, in every environment (dev,
// testnet, mainnet). `MINING_MODE=true` /
// `MINING_POOL_ENABLED=true` refuse node startup (see
// `reject_mining_env`, wired in main.rs). Re-enabling mining
// would require a new Founder decision + coordinated
// upgrade (emission scheme is bound into `config_hash`).
const BLOCK_REWARD: u128 = crate::core::state::INITIAL_BLOCK_REWARD;

/// Batch 71: explicit refusal returned by every disabled PoW
/// miner entry point. One canonical message so operators,
/// tests and docs all state the same thing.
pub const POW_MINING_DISABLED_MSG: &str = "PoW mining is disabled (batch 71, Founder decision):     BFT validators are the only emission path; miner mint/reward/pool payout refused fail-closed";

/// Startup guard: `MINING_MODE` / `MINING_POOL_ENABLED`
/// truthy values are refused in EVERY environment (not just
/// production), so a stale env file can never resurrect the
/// miner mint path on dev, testnet or mainnet.
pub fn reject_mining_env(get: &impl Fn(&str) -> Option<String>) -> Result<(), String> {
    for key in ["MINING_MODE", "MINING_POOL_ENABLED"] {
        if let Some(v) = get(key) {
            let v = v.trim();
            if v.eq_ignore_ascii_case("true") || v == "1" {
                return Err(format!("{key}={v} refused: {POW_MINING_DISABLED_MSG}"));
            }
        }
    }
    Ok(())
}

/// Phase 7 (historical): the reward credits for one mined
/// block, as data. Since batch 71 [`Miner::reward_ops`]
/// always returns zero amounts and
/// [`Miner::credit_reward_ops`] always refuses, so no
/// mintable ops can be constructed through this type.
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

/// Proof-of-Work Miner — DISABLED since batch 71 (Founder
/// decision: BFT only). Retained for history/audit trace;
/// `start_mining`/`mine_block`/`credit_reward_ops` and the
/// pool payout paths all refuse fail-closed and cannot mint
/// or produce blocks in any environment. Historically, in
/// MINING_MODE the miner was the single block producer.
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
    /// Batch 7 pool, disabled with the miner in batch 71:
    /// `MiningPool::from_env` always returns None and pool
    /// payouts refuse, so this is always None in practice.
    pool: Option<Arc<MiningPool>>,
}

impl Miner {
    pub fn new(miner_address: String, mempool: Arc<Mempool>, state: Arc<WorldState>) -> Self {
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

    /// Batch 71: mining loop disabled. Returns immediately
    /// without producing blocks or minting, in every
    /// environment; `mining` stays false.
    pub async fn start_mining(&self) {
        {
            let mut is_mining = self.mining.write().await;
            *is_mining = false;
        }
        eprintln!("⛔ {POW_MINING_DISABLED_MSG}");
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
        // Batch 71 fail-closed: no PoW block production, no
        // reward mint, no state touched — before any ambient
        // transaction or execution guard is taken.
        Err(POW_MINING_DISABLED_MSG.to_string())
    }

    async fn mine_block_inner(&self, fail_at: Option<&str>) -> Result<Block, String> {
        // Batch 71: retained historical implementation below
        // is unreachable; refuse before touching state.
        let _ = fail_at;
        return Err(POW_MINING_DISABLED_MSG.to_string());
        #[allow(unreachable_code)]
        {
            // Serialize with BFT apply/speculation and local mutations:
            // the ambient transaction is process-global.
            let _guard = crate::core::module_log::execution_guard().await;
            self.state
                .begin_ambient_tx()
                .await
                .map_err(|e| format!("miner cannot start block transaction: {}", e))?;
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
                        return Err(format!("{} (ambient rollback also failed: {})", e, re));
                    }
                    Err(e)
                }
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
            if nonce.is_multiple_of(50_000) {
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
                format!(
                    "Failed to insert mined block #{} transactions: {}",
                    block.number, e
                )
            })?;

        let ops = self.reward_ops(block.number);
        self.credit_reward_ops(&ops).await?;
        if fail_at == Some("after_reward") {
            return Err("injected miner failure at after_reward (test-only)".to_string());
        }

        Ok(block)
    }

    /// Batch 71: always zero amounts — no mintable miner
    /// reward ops exist. (Historically miner 98% + UBI 2%.)
    pub fn reward_ops(&self, block_number: u128) -> MiningRewardOps {
        MiningRewardOps {
            block_number,
            total_reward: 0,
            miner_address: self.miner_address.clone(),
            miner_amount: 0,
            ubi_pool_address: UBI_POOL_ADDRESS.to_string(),
            ubi_amount: 0,
        }
    }

    /// Credit reward ops. MUST run inside an ambient block
    /// transaction (the caller's, or the miner round's): refuses
    /// otherwise, so a reward can never commit separately from its
    /// block. Either credit failing returns Err and the caller's
    /// rollback undoes both.
    #[allow(unreachable_code)]
    pub async fn credit_reward_ops(&self, ops: &MiningRewardOps) -> Result<(), String> {
        // Batch 71 fail-closed: even hand-crafted ops inside
        // an ambient transaction cannot mint via the miner.
        // The historical capped-credit body below is retained
        // unreachable for audit trace.
        let _ = ops;
        return Err(POW_MINING_DISABLED_MSG.to_string());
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
        tok.last_reward_height = tok
            .last_reward_height
            .max(crate::core::state::height_u64(ops.block_number).unwrap_or(u64::MAX));
        self.state.save_tokenomics_state(&tok).await?;
        Ok(())
    }

    /// Canonical BFT schedule reference only (5 ZRAX,
    /// halving every 1,400,000 blocks): the miner cannot
    /// claim this reward since batch 71.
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

    /// Batch 71: canonical BFT schedule reference (5 ZRAX,
    /// halving every 1,400,000 blocks) — the miner cannot
    /// claim it, reward_ops are always zero.
    #[test]
    fn miner_reward_ops_zero_and_schedule_is_bft_canonical() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner-halving".to_string(), mempool, state);
        let unit = crate::core::state::NUSA_UNIT;
        assert_eq!(miner.calculate_block_reward(0), 0);
        assert_eq!(miner.calculate_block_reward(1), 5 * unit);
        assert_eq!(miner.calculate_block_reward(1_400_000), 5 * unit);
        assert_eq!(miner.calculate_block_reward(1_600_001), 25 * unit / 10);
        assert_eq!(BLOCK_REWARD, 5 * unit);
        assert_eq!(HALVING_INTERVAL, 1_400_000);
        for h in [0u128, 1, 1_400_000, 1_600_001, 88_200_000] {
            let ops = miner.reward_ops(h);
            assert_eq!(ops.total_reward, 0);
            assert_eq!(ops.miner_amount, 0);
            assert_eq!(ops.ubi_amount, 0);
        }
        assert_eq!(UBI_POOL_ADDRESS, "system:ubi-pool");
    }

    /// Batch 71: startup env guard refuses mining/pool env
    /// in every environment, accepts unset/false.
    #[test]
    fn reject_mining_env_fail_closed() {
        let get = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |k: &str| map.get(k).cloned()
        };
        assert!(reject_mining_env(&get(&[])).is_ok());
        assert!(reject_mining_env(&get(&[("MINING_MODE", "false")])).is_ok());
        assert!(reject_mining_env(&get(&[("MINING_POOL_ENABLED", "0")])).is_ok());
        for pairs in [
            vec![("MINING_MODE", "true")],
            vec![("MINING_MODE", "1")],
            vec![("MINING_POOL_ENABLED", "TRUE")],
        ] {
            let err = reject_mining_env(&get(&pairs)).unwrap_err();
            assert!(err.contains("disabled"), "unexpected: {err}");
            assert!(err.contains("BFT"), "unexpected: {err}");
        }
    }

    /// Batch 71: mine_block / start_mining refuse and touch
    /// no state — tip stays genesis, no balances, supply
    /// invariant (genesis buckets only) unchanged.
    #[tokio::test]
    async fn miner_cannot_produce_or_mint() {
        use crate::core::state::{GENESIS_ALLOCATION_TOTAL, MAX_SUPPLY};
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1miner".to_string(), mempool, state.clone());

        let err = miner.mine_block().await.unwrap_err();
        assert!(err.contains("disabled"), "unexpected: {err}");
        miner.start_mining().await;
        assert!(!*miner.mining.read().await);
        assert_eq!(miner.get_blocks_mined().await, 0);
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert_eq!(state.get_balance("nusa1miner").await, None);
        assert_eq!(state.get_balance(UBI_POOL_ADDRESS).await, None);
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, GENESIS_ALLOCATION_TOTAL);
        assert_eq!(tok.total_block_rewards, 0);
        assert!(tok.total_minted <= MAX_SUPPLY);
    }

    /// Batch 71 gate 4: even hand-crafted reward ops inside
    /// an ambient transaction cannot mint via the miner;
    /// balances and total_minted are unchanged.
    #[tokio::test]
    async fn credit_reward_ops_refuses_even_crafted_ops() {
        use crate::core::state::{GENESIS_ALLOCATION_TOTAL, NUSA_UNIT};
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let miner = Miner::new("nusa1capminer".to_string(), mempool, state.clone());
        let crafted = MiningRewardOps {
            block_number: 1,
            total_reward: 5 * NUSA_UNIT,
            miner_address: "nusa1capminer".to_string(),
            miner_amount: 49 * NUSA_UNIT / 10,
            ubi_pool_address: UBI_POOL_ADDRESS.to_string(),
            ubi_amount: NUSA_UNIT / 10,
        };
        // Outside and inside an ambient transaction: refused.
        assert!(miner.credit_reward_ops(&crafted).await.is_err());
        state.begin_ambient_tx().await.unwrap();
        let err = miner.credit_reward_ops(&crafted).await.unwrap_err();
        assert!(err.contains("disabled"), "unexpected: {err}");
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1capminer").await, None);
        assert_eq!(state.get_balance(UBI_POOL_ADDRESS).await, None);
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, GENESIS_ALLOCATION_TOTAL);
        assert_eq!(tok.total_block_rewards, 0);
        assert_eq!(tok.last_reward_height, 0);
    }

    /// Batch 71: pool payouts refuse (standalone distribute
    /// was an unaccounted credit path) and credit nothing;
    /// env-configured pool can never be constructed.
    #[tokio::test]
    async fn pool_payout_refuses_and_credits_nothing() {
        let state = Arc::new(WorldState::new_in_memory());
        let pool = MiningPool::new("nusa1pool".to_string(), 2);
        pool.register_miner("nusa1alice".to_string()).await;
        pool.submit_share("nusa1alice".to_string(), 300).await;
        let err = pool
            .distribute_reward(1_000_000, Arc::clone(&state))
            .await
            .unwrap_err();
        assert!(err.contains("disabled"), "unexpected: {err}");
        state.begin_ambient_tx().await.unwrap();
        assert!(pool
            .distribute_reward_in_tx(1_000_000, Arc::clone(&state))
            .await
            .is_err());
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, None);
        assert_eq!(state.get_balance("nusa1pool").await, None);
        assert!(MiningPool::from_env().is_none());
    }
}

/// Mining pool — DISABLED since batch 71 with the miner
/// (payouts refuse fail-closed; retained for history).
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
        // Batch 71: pool disabled with the miner. Startup
        // already refuses MINING_POOL_ENABLED=true
        // (`reject_mining_env`); this is defence in depth so
        // no code path can construct an env-configured pool.
        if matches!(
            std::env::var("MINING_POOL_ENABLED").ok().as_deref(),
            Some(v) if v.eq_ignore_ascii_case("true") || v == "1"
        ) {
            eprintln!("⛔ {POW_MINING_DISABLED_MSG}");
        }
        None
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
        println!(
            "📊 Share submitted by: {} (difficulty: {})",
            miner_address, difficulty
        );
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
        // Batch 71 fail-closed (this standalone path credited
        // balances without supply accounting; it must never
        // run again). Historical body retained unreachable.
        let _ = (total_reward, &state);
        return Err(POW_MINING_DISABLED_MSG.to_string());
        #[allow(unreachable_code)]
        let _guard = crate::core::module_log::execution_guard().await;
        state.begin_ambient_tx().await?;
        match self
            .distribute_reward_in_tx(total_reward, Arc::clone(&state))
            .await
        {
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
        // Batch 71 fail-closed: pool payout cannot credit.
        let _ = (total_reward, &state);
        return Err(POW_MINING_DISABLED_MSG.to_string());
        #[allow(unreachable_code)]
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
        // Whole-ZRAX display only (native asset is 12 decimals by
        // definition; amounts themselves stay in base units).
        let whole = |base: u128| base / 10u128.pow(crate::rpc::token::NATIVE_DECIMALS as u32);
        println!("💰 Distributing pool reward:");
        println!("   Total: {} ZRAX", whole(total_reward));
        println!(
            "   Pool fee ({}%): {} ZRAX",
            self.fee_percent,
            whole(pool_fee)
        );
        println!("   Distributable: {} ZRAX", whole(distributable));

        let result = async {
            let mut credited: u128 = 0;
            for (miner, miner_shares) in &shares_snapshot {
                let miner_reward = (distributable * *miner_shares as u128) / total_shares as u128;
                state
                    .add_balance(miner, miner_reward)
                    .await
                    .map_err(|e| format!("Failed to pay {}: {}", miner, e))?;
                credited += miner_reward;
                println!("   💸 {} ZRAX → {}", whole(miner_reward), miner);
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
