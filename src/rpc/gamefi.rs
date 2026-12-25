// Advanced GameFi Platform - Complete Gaming Ecosystem
// Features: NFT Items, Play-to-Earn, Tournaments, Guilds, Staking, Lootboxes
//
// Phase 2 (persistence + real balance effects):
// - All amounts are native ZRAX base units (1 ZRAX = 1_000_000_000_000 units).
// - Value-moving methods are async and follow validate -> transfer ->
//   mutate, serialized by an internal value lock; a failed transfer
//   leaves GameFi state unchanged. Nothing is minted from air:
//   * `stake` debits player -> `system:gamefi:staking:{pool_id}`.
//   * `claim_staking_rewards` pays that pool escrow -> player, capped by
//     the escrow balance (see its doc for the shortfall rule). Note the
//     escrow also holds staked principal and there is no unstake method
//     yet, so rewards are effectively paid out of the pool escrow and
//     operators must keep it funded above principal for sustainable yield.
//   * `buy_nft` transfers buyer -> seller the listing price.
//   * `reward_player` pays `system:gamefi:rewards` -> player and fails if
//     the rewards escrow is unfunded; fund it via `fund_rewards`
//     (POST /gamefi/rewards/fund), a real transfer from the funder.
//   * Tournament entry fees (when `entry_fee > 0`) are escrowed to
//     `system:gamefi:tournament:{id}` on join and `complete_tournament`
//     pays winners from there, capped by its balance. For free-entry
//     tournaments prizes pay from the rewards escrow, also capped.
//     `prize_pool` is advertised bookkeeping only; there is no method to
//     fund a tournament prize pool directly yet.
// - Batch 25 (GameFi rules still pending Zahran's decision —
//   conservative defaults, no invented rewards): NFT mint requires
//   game-developer/operator authorization for EVERY rarity (Mythic
//   included) and the caller pays `mint_cost` into
//   `system:gamefi:mint:{game_id}` escrow; upgrade charges the owner
//   `upgrade_cost` into `system:gamefi:upgrade:{game_id}`. Escrows
//   have NO withdrawal path yet (locked until GameFi rules decide
//   treasury vs burn) — they are a cost sink, not a reward source.
//   Tournament completion can only pay registered entrants (never
//   the operator or the game developer), distinct ranks 1..=n,
//   total prize bounded by the advertised `prize_pool` and by the
//   escrow actually collected/funded. Lootbox commitment + secret
//   are both mandatory (single draw, see below).
// - Lootboxes (phase 5 commit + future-block-hash): `open` records a
//   purchase committing to `sha256(secret)` (buyer-supplied
//   `commitment`, mandatory since batch 25) at the current height; rarity is
//   derived only at `claim` time from the hash of block
//   `purchase_height + 2`, which does not exist at purchase time, so
//   neither buyer nor operator can know/grind the outcome when
//   buying. Residual influence: the proposer of the reveal block can
//   bias its hash by choosing block contents/timestamp within
//   consensus rules (or withholding), so this is not a VRF/threshold
//   beacon — documented honestly. Lootboxes grant only NFT items;
//   the lootbox `price` is charged into the prize pool (phase 6).
//   Batch 25: claim REQUIRES the secret matching the commitment —
//   the old optional secret gave two draws (claim with secret vs
//   claim with empty secret, pick the better after reveal).
// - Operator role (phase 5): reward payout, rewards funding and
//   tournament completion require body `operator` == signer and
//   membership in OPERATOR_ADDRESSES (funding additionally requires
//   funder == operator, so operators only debit themselves).
//   Guild treasury and achievement rewards remain bookkeeping only
//   (no balance effect / no claim path yet).
// - Internal state can be persisted via `snapshot`/`restore` (versioned
//   JSON, `{"v":1,...}`; restore fully replaces current state). These are
//   synchronous and must be called while no value-moving operation is in
//   flight (e.g. at startup/shutdown). Escrow balances themselves live in
//   WorldState and persist with it.
//
// Lock ordering (std Mutexes; never hold a guard across `.await`):
// lootboxes -> tournaments -> guilds -> staking_pools -> marketplace ->
// nfts -> players -> achievements -> total_players -> total_games -> games.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use warp::{Filter, Rejection, Reply};

use crate::core::auth;
use crate::core::WorldState;
use sha2::{Digest, Sha256};

/// Escrow funding `reward_player` and free-entry tournament prizes.
pub const REWARDS_ESCROW: &str = "system:gamefi:rewards";

/// Maximum allowed GameFi staking pool APY (%).
pub const MAX_GAMEFI_APY: u64 = 500;

/// Escrow holding a staking pool's staked principal ONLY (never tapped for rewards).
pub fn staking_principal_escrow(pool_id: &str) -> String {
    format!("system:gamefi:stake:{}", pool_id)
}

/// Escrow holding a staking pool's reward funds ONLY (funded separately by operator).
pub fn staking_reward_escrow(pool_id: &str) -> String {
    format!("system:gamefi:reward:{}", pool_id)
}

/// Backwards-compatible alias for the principal staking escrow.
#[allow(dead_code)]
pub fn staking_escrow(pool_id: &str) -> String {
    staking_principal_escrow(pool_id)
}

/// Escrow holding a tournament's collected entry fees.
pub fn tournament_escrow(tournament_id: &str) -> String {
    format!("system:gamefi:tournament:{}", tournament_id)
}

/// Phase 6: per-lootbox prize pool holding charged purchase prices.
pub fn lootbox_escrow(box_id: &str) -> String {
    format!("system:gamefi:lootbox:{}", box_id)
}

/// Batch 25 mint-cost escrow per game (locked; no withdrawal path
/// until GameFi rules are decided — see file header).
pub fn mint_escrow(game_id: &str) -> String {
    format!("system:gamefi:mint:{}", game_id)
}

/// Batch 25 upgrade-cost escrow per game (locked, same rule).
pub fn upgrade_escrow(game_id: &str) -> String {
    format!("system:gamefi:upgrade:{}", game_id)
}

/// Batch 25 conservative mint cost in native base units
/// (1 ZRAX = 1_000_000_000_000). Parameter table, pending GameFi
/// rules decision: Common 1, Uncommon 2, Rare 5, Epic 10,
/// Legendary 25, Mythic 100 ZRAX. Paid by the authorized caller
/// (developer/operator), never silently debited from the recipient.
pub fn mint_cost(rarity: &Rarity) -> u128 {
    const ZRAX: u128 = 1_000_000_000_000;
    match rarity {
        Rarity::Common => ZRAX,
        Rarity::Uncommon => 2 * ZRAX,
        Rarity::Rare => 5 * ZRAX,
        Rarity::Epic => 10 * ZRAX,
        Rarity::Legendary => 25 * ZRAX,
        Rarity::Mythic => 100 * ZRAX,
    }
}

/// Batch 25 upgrade cost: 0.001 ZRAX per experience point granted
/// (500 XP = one level = 0.5 ZRAX), paid by the NFT owner.
pub const UPGRADE_COST_PER_XP: u128 = 1_000_000_000;
/// Batch 25 cap on XP granted per upgrade call (stat-overflow and
/// cost-overflow guard).
pub const MAX_UPGRADE_XP_PER_CALL: u64 = 100_000;

pub fn upgrade_cost(experience: u64) -> u128 {
    (experience as u128).saturating_mul(UPGRADE_COST_PER_XP)
}

/// Phase 6 cash prize for one claimed item, as basis points of the
/// price paid (capped by pool balance at claim time).
pub fn lootbox_prize_bps(rarity: &Rarity) -> u128 {
    match rarity {
        Rarity::Common => 0,
        Rarity::Uncommon => 2_500,
        Rarity::Rare => 5_000,
        Rarity::Epic => 10_000,
        Rarity::Legendary => 25_000,
        Rarity::Mythic => 50_000,
    }
}

/// System escrow accounts must never be usable as a user-side source or
/// destination, otherwise bookkeeping could be created against other
/// users' escrowed funds.
fn is_system_address(addr: &str) -> bool {
    addr.starts_with("system:")
}

/// serde helper for u128 fields: serializes as a JSON number when it fits
/// in u64 (unchanged wire format for normal amounts) and as a string above
/// that, because serde_json::Value cannot represent integers > u64::MAX
/// and base-unit amounts can exceed it. Deserializes from either form.
mod u128_flex {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        if *v <= u64::MAX as u128 {
            s.serialize_u64(*v as u64)
        } else {
            s.serialize_str(&v.to_string())
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = u128;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("u128 as number or string")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u128, E> {
                Ok(v as u128)
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u128, E> {
                u128::try_from(v).map_err(|_| E::custom("negative u128"))
            }
            fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<u128, E> {
                Ok(v)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u128, E> {
                v.parse().map_err(|_| E::custom("invalid u128 string"))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<u128, E> {
                self.visit_str(&v)
            }
        }
        d.deserialize_any(Visitor)
    }
}

// ========================================
// CORE DATA STRUCTURES
// ========================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Rarity {
    Common,
    Uncommon,
    Rare,
    Epic,
    Legendary,
    Mythic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameNFT {
    pub token_id: String,
    pub game_id: String,
    pub item_type: String, // weapon, character, land, pet, skin
    pub name: String,
    pub rarity: Rarity,
    pub stats: HashMap<String, u64>,
    pub owner: String,
    pub tradeable: bool,
    pub level: u32,
    pub experience: u64,
    pub enchantments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Game {
    pub game_id: String,
    pub name: String,
    pub developer: String,
    pub token_symbol: String,
    pub description: String,
    pub genre: String,
    pub total_players: u64,
    pub active_players: u64,
    #[serde(with = "u128_flex")]
    pub total_earnings: u128,
    pub verified: bool,
    pub staking_enabled: bool,
    pub tournament_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Player {
    pub address: String,
    pub username: String,
    pub level: u32,
    pub experience: u64,
    #[serde(with = "u128_flex")]
    pub total_earned: u128,
    pub nfts_owned: Vec<String>,
    pub games_played: Vec<String>,
    pub achievements: Vec<String>,
    pub guild_id: Option<String>,
    pub reputation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tournament {
    pub tournament_id: String,
    pub game_id: String,
    pub name: String,
    #[serde(with = "u128_flex")]
    pub prize_pool: u128,
    #[serde(with = "u128_flex")]
    pub entry_fee: u128,
    pub max_players: u32,
    pub registered_players: Vec<String>,
    pub winners: Vec<TournamentWinner>,
    pub status: TournamentStatus,
    #[serde(with = "u128_flex")]
    pub start_time: u128,
    #[serde(with = "u128_flex")]
    pub end_time: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TournamentWinner {
    pub player: String,
    pub rank: u32,
    #[serde(with = "u128_flex")]
    pub prize: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TournamentStatus {
    Open,
    InProgress,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Guild {
    pub guild_id: String,
    pub name: String,
    pub leader: String,
    pub members: Vec<String>,
    pub level: u32,
    #[serde(with = "u128_flex")]
    pub treasury: u128,
    pub wins: u64,
    pub losses: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakingPool {
    pub pool_id: String,
    pub game_id: String,
    pub token_symbol: String,
    #[serde(with = "u128_flex")]
    pub total_staked: u128,
    pub apy: u64, // Annual Percentage Yield
    pub stakers: HashMap<String, StakerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StakerInfo {
    #[serde(with = "u128_flex")]
    pub amount: u128,
    #[serde(with = "u128_flex")]
    pub staked_at: u128,
    #[serde(with = "u128_flex")]
    pub rewards_claimed: u128,
    #[serde(default, with = "u128_flex")]
    pub pending_rewards: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lootbox {
    pub box_id: String,
    pub game_id: String,
    pub name: String,
    #[serde(with = "u128_flex")]
    pub price: u128,
    pub rarity_weights: HashMap<String, u32>, // Common: 60, Rare: 30, etc.
    pub total_opened: u64,
}

/// A lootbox purchase awaiting its reveal block (phase 5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLootbox {
    pub purchase_id: String,
    pub box_id: String,
    pub player_address: String,
    /// hex sha256 of the buyer secret (or derived commitment).
    pub commitment: String,
    pub purchase_height: u64,
    pub reveal_height: u64,
    pub claimed: bool,
    /// Phase 6: price actually charged into the prize pool.
    #[serde(default, with = "u128_flex")]
    pub price_paid: u128,
    /// Phase 6: cash prize paid from the pool at claim (0 until claimed).
    #[serde(default, with = "u128_flex")]
    pub prize_paid: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Achievement {
    pub achievement_id: String,
    pub name: String,
    pub description: String,
    #[serde(with = "u128_flex")]
    pub reward: u128,
    pub players_unlocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Marketplace {
    pub listing_id: String,
    pub nft_id: String,
    pub seller: String,
    #[serde(with = "u128_flex")]
    pub price: u128,
    #[serde(with = "u128_flex")]
    pub listed_at: u128,
    pub sold: bool,
}

// ========================================
// GAMEFI SERVICE
// ========================================

pub struct GameFiService {
    games: Arc<Mutex<HashMap<String, Game>>>,
    nfts: Arc<Mutex<HashMap<String, GameNFT>>>,
    players: Arc<Mutex<HashMap<String, Player>>>,
    tournaments: Arc<Mutex<HashMap<String, Tournament>>>,
    guilds: Arc<Mutex<HashMap<String, Guild>>>,
    staking_pools: Arc<Mutex<HashMap<String, StakingPool>>>,
    lootboxes: Arc<Mutex<HashMap<String, Lootbox>>>,
    pending_lootboxes: Arc<Mutex<HashMap<String, PendingLootbox>>>,
    achievements: Arc<Mutex<HashMap<String, Achievement>>>,
    marketplace: Arc<Mutex<HashMap<String, Marketplace>>>,
    total_games: Arc<Mutex<u64>>,
    total_players: Arc<Mutex<u64>>,
    state: Arc<WorldState>,
    /// Serializes value-moving operations across their
    /// validate -> transfer -> mutate sequence.
    value_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Clone for GameFiService {
    fn clone(&self) -> Self {
        Self {
            games: self.games.clone(),
            nfts: self.nfts.clone(),
            players: self.players.clone(),
            tournaments: self.tournaments.clone(),
            guilds: self.guilds.clone(),
            staking_pools: self.staking_pools.clone(),
            lootboxes: self.lootboxes.clone(),
            pending_lootboxes: self.pending_lootboxes.clone(),
            achievements: self.achievements.clone(),
            marketplace: self.marketplace.clone(),
            total_games: self.total_games.clone(),
            total_players: self.total_players.clone(),
            state: self.state.clone(),
            value_lock: self.value_lock.clone(),
        }
    }
}

/// Versioned snapshot of all GameFi bookkeeping. u128 fields inside the
/// structs use `u128_flex` (number if it fits u64, string above that).
#[derive(Debug, Serialize, Deserialize)]
struct GameFiSnapshot {
    v: u32,
    games: HashMap<String, Game>,
    nfts: HashMap<String, GameNFT>,
    players: HashMap<String, Player>,
    tournaments: HashMap<String, Tournament>,
    guilds: HashMap<String, Guild>,
    staking_pools: HashMap<String, StakingPool>,
    lootboxes: HashMap<String, Lootbox>,
    #[serde(default)]
    pending_lootboxes: HashMap<String, PendingLootbox>,
    achievements: HashMap<String, Achievement>,
    marketplace: HashMap<String, Marketplace>,
    total_games: u64,
    total_players: u64,
}

impl GameFiService {
    /// Next unused sequential id (batch 56). The old
    /// `len() + 1` collides after a restore whose map has gaps
    /// (e.g. only `nft_game_1_2` present, len=1 -> next id
    /// overwrites it), silently replacing an existing entity
    /// and its escrow identity. Callers must hold the map lock
    /// from here through insert so concurrent creators cannot
    /// pick the same id.
    fn next_id<V>(map: &HashMap<String, V>, prefix: &str) -> String {
        let mut n = map.len() as u64 + 1;
        loop {
            let id = format!("{}{}", prefix, n);
            if !map.contains_key(&id) {
                return id;
            }
            n += 1;
        }
    }

    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            games: Arc::new(Mutex::new(HashMap::new())),
            nfts: Arc::new(Mutex::new(HashMap::new())),
            players: Arc::new(Mutex::new(HashMap::new())),
            tournaments: Arc::new(Mutex::new(HashMap::new())),
            guilds: Arc::new(Mutex::new(HashMap::new())),
            staking_pools: Arc::new(Mutex::new(HashMap::new())),
            lootboxes: Arc::new(Mutex::new(HashMap::new())),
            pending_lootboxes: Arc::new(Mutex::new(HashMap::new())),
            achievements: Arc::new(Mutex::new(HashMap::new())),
            marketplace: Arc::new(Mutex::new(HashMap::new())),
            total_games: Arc::new(Mutex::new(0)),
            total_players: Arc::new(Mutex::new(0)),
            state,
            value_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Snapshot all internal state as versioned JSON (`{"v":1,...}`).
    /// Synchronous; call only while no value-moving operation is in
    /// flight. Locks are taken in the file-header order so the snapshot
    /// is consistent against concurrent non-value operations.
    pub fn snapshot(&self) -> serde_json::Value {
        let lootboxes = self.lootboxes.lock().unwrap();
        let pending_lootboxes = self.pending_lootboxes.lock().unwrap();
        let tournaments = self.tournaments.lock().unwrap();
        let guilds = self.guilds.lock().unwrap();
        let staking_pools = self.staking_pools.lock().unwrap();
        let marketplace = self.marketplace.lock().unwrap();
        let nfts = self.nfts.lock().unwrap();
        let players = self.players.lock().unwrap();
        let achievements = self.achievements.lock().unwrap();
        let total_players = self.total_players.lock().unwrap();
        let total_games = self.total_games.lock().unwrap();
        let games = self.games.lock().unwrap();
        let snap = GameFiSnapshot {
            v: 1,
            games: games.clone(),
            nfts: nfts.clone(),
            players: players.clone(),
            tournaments: tournaments.clone(),
            guilds: guilds.clone(),
            staking_pools: staking_pools.clone(),
            lootboxes: lootboxes.clone(),
            pending_lootboxes: pending_lootboxes.clone(),
            achievements: achievements.clone(),
            marketplace: marketplace.clone(),
            total_games: *total_games,
            total_players: *total_players,
        };
        // Infallible: u128s are flex-encoded (see file header).
        serde_json::to_value(snap).expect("gamefi snapshot serialization")
    }

    /// Restore a snapshot produced by `snapshot`, fully replacing all
    /// internal state. Parses and validates before touching live state,
    /// so a bad snapshot leaves the service unchanged. Call only while
    /// no value-moving operation is in flight. Batch 67: async
    /// escrow-vs-ledger coverage checks (see below) run before live
    /// state is touched, like DEX/marketplace batch 65 — every
    /// production restore path (boot, speculative rollback,
    /// state-sync via the rollback hook) has final/rolled-back
    /// account balances at this point.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let snap: GameFiSnapshot =
            serde_json::from_value(v).map_err(|e| format!("Invalid gamefi snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!("Unsupported gamefi snapshot version: {}", snap.v));
        }
        // Batch 56 restore invariants: map key must equal the
        // entity's own id (a mismatch makes escrow accounts
        // derived from one id settle a different entity), and
        // counters never go below the restored population.
        for (k, g) in &snap.games {
            if k != &g.game_id {
                return Err(format!("gamefi snapshot: game key {k} != id {}", g.game_id));
            }
        }
        for (k, n) in &snap.nfts {
            if k != &n.token_id {
                return Err(format!("gamefi snapshot: nft key {k} != id {}", n.token_id));
            }
        }
        for (k, t) in &snap.tournaments {
            if k != &t.tournament_id {
                return Err(format!(
                    "gamefi snapshot: tournament key {k} != id {}",
                    t.tournament_id
                ));
            }
        }
        for (k, g) in &snap.guilds {
            if k != &g.guild_id {
                return Err(format!(
                    "gamefi snapshot: guild key {k} != id {}",
                    g.guild_id
                ));
            }
        }
        for (k, p) in &snap.staking_pools {
            if k != &p.pool_id {
                return Err(format!("gamefi snapshot: pool key {k} != id {}", p.pool_id));
            }
        }
        for (k, b) in &snap.lootboxes {
            if k != &b.box_id {
                return Err(format!(
                    "gamefi snapshot: lootbox key {k} != id {}",
                    b.box_id
                ));
            }
        }
        for (k, l) in &snap.marketplace {
            if k != &l.listing_id {
                return Err(format!(
                    "gamefi snapshot: listing key {k} != id {}",
                    l.listing_id
                ));
            }
        }
        for (k, pl) in &snap.players {
            if k != &pl.address {
                return Err(format!(
                    "gamefi snapshot: player key {k} != address {}",
                    pl.address
                ));
            }
        }
        // Batch 67 restore invariants + escrow-vs-ledger coverage.
        // Obligations are derived from the value paths:
        // - staking principal escrow holds exactly the staked
        //   principal (stake debits before bookkeeping, unstake
        //   pays before bookkeeping), so escrow >= total_staked
        //   and total_staked == sum of staker amounts. Reward
        //   escrow has NO coverage requirement: pending/accrued
        //   rewards legitimately exceed it (claim pays capped,
        //   shortfall stays pending) — documented remainder.
        // - an Open/InProgress tournament escrow holds collected
        //   entry fees: escrow >= entry_fee * registered entrants
        //   (join debits before registering, duplicates rejected).
        //   Completed: winners are registered entrants, distinct
        //   ranks 1..=n, total prize <= advertised prize_pool
        //   (complete_tournament enforces all three).
        // - unclaimed lootbox purchases charged price_paid into
        //   the per-box prize pool, so pool >= sum of unclaimed
        //   price_paid. Claimed purchases owe nothing further
        //   (prize already paid, capped by pool at claim).
        // - mint/upgrade escrows and the rewards escrow are
        //   locked/funded sinks with no per-entity obligation
        //   recorded in the snapshot, so no coverage check is
        //   derivable for them (documented remainder).
        for (k, pl) in &snap.pending_lootboxes {
            if k != &pl.purchase_id {
                return Err(format!(
                    "gamefi snapshot: pending lootbox key {k} != id {}",
                    pl.purchase_id
                ));
            }
            if !snap.lootboxes.contains_key(&pl.box_id) {
                return Err(format!(
                    "gamefi snapshot: pending lootbox {} references unknown box {}",
                    pl.purchase_id, pl.box_id
                ));
            }
            if pl.player_address.is_empty() || is_system_address(&pl.player_address) {
                return Err(format!(
                    "gamefi snapshot: pending lootbox {} has invalid player",
                    pl.purchase_id
                ));
            }
            if pl.commitment.len() != 64 || hex::decode(&pl.commitment).is_err() {
                return Err(format!(
                    "gamefi snapshot: pending lootbox {} commitment is not hex sha256",
                    pl.purchase_id
                ));
            }
            if pl.reveal_height != pl.purchase_height.saturating_add(2) {
                return Err(format!(
                    "gamefi snapshot: pending lootbox {} reveal_height != purchase_height + 2",
                    pl.purchase_id
                ));
            }
            if !pl.claimed && pl.prize_paid != 0 {
                return Err(format!(
                    "gamefi snapshot: unclaimed lootbox {} has prize_paid",
                    pl.purchase_id
                ));
            }
        }
        for (k, a) in &snap.achievements {
            // Achievement has no id field; key is the identity.
            if k.is_empty() {
                return Err("gamefi snapshot: empty achievement key".to_string());
            }
            let _ = a;
        }
        for pool in snap.staking_pools.values() {
            if pool.apy > MAX_GAMEFI_APY {
                return Err(format!(
                    "gamefi snapshot: pool {} apy {} exceeds max {}",
                    pool.pool_id, pool.apy, MAX_GAMEFI_APY
                ));
            }
            let mut sum: u128 = 0;
            for (addr, staker) in &pool.stakers {
                if addr.is_empty() || is_system_address(addr) {
                    return Err(format!(
                        "gamefi snapshot: pool {} has invalid staker {}",
                        pool.pool_id, addr
                    ));
                }
                sum = sum
                    .checked_add(staker.amount)
                    .ok_or("gamefi snapshot: staker amounts overflow")?;
            }
            if sum != pool.total_staked {
                return Err(format!(
                    "gamefi snapshot: pool {} total_staked {} != sum of stakers {}",
                    pool.pool_id, pool.total_staked, sum
                ));
            }
            if pool.total_staked > 0 {
                let escrow = staking_principal_escrow(&pool.pool_id);
                let bal = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
                if bal < pool.total_staked {
                    return Err(format!(
                        "gamefi snapshot: pool {} principal {} exceeds escrow {} balance {} (phantom stake)",
                        pool.pool_id, pool.total_staked, escrow, bal
                    ));
                }
            }
        }
        for t in snap.tournaments.values() {
            let mut entrants: Vec<&str> = t.registered_players.iter().map(|p| p.as_str()).collect();
            entrants.sort_unstable();
            entrants.dedup();
            if entrants.len() != t.registered_players.len() {
                return Err(format!(
                    "gamefi snapshot: tournament {} has duplicate entrants",
                    t.tournament_id
                ));
            }
            if t.registered_players.len() > t.max_players as usize {
                return Err(format!(
                    "gamefi snapshot: tournament {} entrants exceed max_players",
                    t.tournament_id
                ));
            }
            if t.registered_players
                .iter()
                .any(|p| p.is_empty() || is_system_address(p))
            {
                return Err(format!(
                    "gamefi snapshot: tournament {} has invalid entrant",
                    t.tournament_id
                ));
            }
            match t.status {
                TournamentStatus::Open | TournamentStatus::InProgress => {
                    if !t.winners.is_empty() {
                        return Err(format!(
                            "gamefi snapshot: active tournament {} already has winners",
                            t.tournament_id
                        ));
                    }
                    if t.entry_fee > 0 && !t.registered_players.is_empty() {
                        let obligation = t
                            .entry_fee
                            .checked_mul(t.registered_players.len() as u128)
                            .ok_or("gamefi snapshot: tournament obligation overflow")?;
                        let escrow = tournament_escrow(&t.tournament_id);
                        let bal = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
                        if bal < obligation {
                            return Err(format!(
                                "gamefi snapshot: tournament {} entry fees {} exceed escrow {} balance {} (phantom entrants)",
                                t.tournament_id, obligation, escrow, bal
                            ));
                        }
                    }
                }
                TournamentStatus::Completed => {
                    let mut players: Vec<&str> =
                        t.winners.iter().map(|w| w.player.as_str()).collect();
                    players.sort_unstable();
                    players.dedup();
                    if players.len() != t.winners.len() {
                        return Err(format!(
                            "gamefi snapshot: tournament {} duplicate winners",
                            t.tournament_id
                        ));
                    }
                    let mut ranks: Vec<u32> = t.winners.iter().map(|w| w.rank).collect();
                    ranks.sort_unstable();
                    let expected: Vec<u32> = (1..=t.winners.len() as u32).collect();
                    if ranks != expected {
                        return Err(format!(
                            "gamefi snapshot: tournament {} winner ranks not 1..=n",
                            t.tournament_id
                        ));
                    }
                    let mut total_prize: u128 = 0;
                    for w in &t.winners {
                        if !t.registered_players.contains(&w.player) {
                            return Err(format!(
                                "gamefi snapshot: tournament {} winner {} is not a registered entrant",
                                t.tournament_id, w.player
                            ));
                        }
                        total_prize = total_prize
                            .checked_add(w.prize)
                            .ok_or("gamefi snapshot: prize overflow")?;
                    }
                    if total_prize > t.prize_pool {
                        return Err(format!(
                            "gamefi snapshot: tournament {} prizes {} exceed prize_pool {}",
                            t.tournament_id, total_prize, t.prize_pool
                        ));
                    }
                }
                TournamentStatus::Cancelled => {}
            }
        }
        {
            let mut unclaimed_by_box: HashMap<&str, u128> = HashMap::new();
            for pl in snap.pending_lootboxes.values() {
                if !pl.claimed && pl.price_paid > 0 {
                    let entry = unclaimed_by_box.entry(pl.box_id.as_str()).or_insert(0);
                    *entry = entry
                        .checked_add(pl.price_paid)
                        .ok_or("gamefi snapshot: lootbox obligation overflow")?;
                }
            }
            for (box_id, obligation) in unclaimed_by_box {
                let escrow = lootbox_escrow(box_id);
                let bal = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
                if bal < obligation {
                    return Err(format!(
                        "gamefi snapshot: lootbox {} unclaimed price_paid {} exceeds pool {} balance {} (phantom purchases)",
                        box_id, obligation, escrow, bal
                    ));
                }
            }
        }
        for listing in snap.marketplace.values() {
            let nft = snap.nfts.get(&listing.nft_id).ok_or_else(|| {
                format!(
                    "gamefi snapshot: listing {} references unknown nft {}",
                    listing.listing_id, listing.nft_id
                )
            })?;
            if !listing.sold && nft.owner != listing.seller {
                return Err(format!(
                    "gamefi snapshot: unsold listing {} seller {} does not own nft {}",
                    listing.listing_id, listing.seller, listing.nft_id
                ));
            }
        }
        let mut snap = snap;
        snap.total_games = snap.total_games.max(snap.games.len() as u64);
        snap.total_players = snap.total_players.max(snap.players.len() as u64);
        let mut lootboxes = self.lootboxes.lock().unwrap();
        let mut pending_lootboxes = self.pending_lootboxes.lock().unwrap();
        let mut tournaments = self.tournaments.lock().unwrap();
        let mut guilds = self.guilds.lock().unwrap();
        let mut staking_pools = self.staking_pools.lock().unwrap();
        let mut marketplace = self.marketplace.lock().unwrap();
        let mut nfts = self.nfts.lock().unwrap();
        let mut players = self.players.lock().unwrap();
        let mut achievements = self.achievements.lock().unwrap();
        let mut total_players = self.total_players.lock().unwrap();
        let mut total_games = self.total_games.lock().unwrap();
        let mut games = self.games.lock().unwrap();
        *games = snap.games;
        *nfts = snap.nfts;
        *players = snap.players;
        *tournaments = snap.tournaments;
        *guilds = snap.guilds;
        *staking_pools = snap.staking_pools;
        *lootboxes = snap.lootboxes;
        *pending_lootboxes = snap.pending_lootboxes;
        *achievements = snap.achievements;
        *marketplace = snap.marketplace;
        *total_games = snap.total_games;
        *total_players = snap.total_players;
        Ok(())
    }

    // ========================================
    // GAME MANAGEMENT
    // ========================================

    pub fn launch_game(
        &self,
        name: String,
        developer: String,
        token_symbol: String,
        description: String,
        genre: String,
    ) -> Result<String, String> {
        let mut total = self.total_games.lock().unwrap();
        let mut games = self.games.lock().unwrap();
        let game_id = Self::next_id(&games, "game_");

        let game = Game {
            game_id: game_id.clone(),
            name: name.clone(),
            developer,
            token_symbol,
            description,
            genre,
            total_players: 0,
            active_players: 0,
            total_earnings: 0,
            verified: false,
            staking_enabled: false,
            tournament_active: false,
        };

        games.insert(game_id.clone(), game);
        *total = (*total).max(games.len() as u64);

        println!("🎮 Game launched: {} ({})", name, game_id);

        Ok(game_id)
    }

    pub fn get_game(&self, game_id: String) -> Result<Game, String> {
        let games = self.games.lock().unwrap();
        games
            .get(&game_id)
            .cloned()
            .ok_or("Game not found".to_string())
    }

    pub fn list_games(&self) -> Vec<Game> {
        let games = self.games.lock().unwrap();
        games.values().cloned().collect()
    }

    // ========================================
    // PLAYER MANAGEMENT
    // ========================================

    pub fn register_player(&self, address: String, username: String) -> Result<String, String> {
        let mut players = self.players.lock().unwrap();

        if players.contains_key(&address) {
            return Err("Player already registered".to_string());
        }

        let player = Player {
            address: address.clone(),
            username,
            level: 1,
            experience: 0,
            total_earned: 0,
            nfts_owned: Vec::new(),
            games_played: Vec::new(),
            achievements: Vec::new(),
            guild_id: None,
            reputation: 0,
        };

        players.insert(address.clone(), player);

        let mut total = self.total_players.lock().unwrap();
        *total = (*total + 1).max(players.len() as u64);

        println!("👤 Player registered: {}", address);

        Ok(address)
    }

    pub fn get_player(&self, address: String) -> Result<Player, String> {
        let players = self.players.lock().unwrap();
        players
            .get(&address)
            .cloned()
            .ok_or("Player not found".to_string())
    }

    /// Fund the rewards escrow (`system:gamefi:rewards`) with a real
    /// transfer from `funder`. This is the only source of funds for
    /// `reward_player` and free-entry tournament prizes; nothing is
    /// minted. Async; a failed transfer changes nothing.
    pub async fn fund_rewards(
        &self,
        funder: String,
        amount: u128,
        operator: Option<&str>,
    ) -> Result<String, String> {
        // Operator-only, and the operator funds from itself.
        let operator = auth::require_operator(operator)?;
        if operator != funder {
            return Err("403: rewards funder must be the operator itself".to_string());
        }
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if funder.is_empty() || is_system_address(&funder) {
            return Err("Invalid funder address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;
        self.state
            .transfer_balance(&funder, REWARDS_ESCROW, amount)
            .await?;
        Ok(format!(
            "Rewards escrow funded with {} base units by {}",
            amount, funder
        ))
    }

    /// Reward a player: pays `amount` base units from the rewards escrow
    /// (`system:gamefi:rewards`) to the player and grants XP. Fails —
    /// granting neither money nor XP — if the escrow is unfunded/insufficient
    /// (fund it first via `fund_rewards`). A zero amount grants XP only.
    pub async fn reward_player(
        &self,
        player_address: String,
        game_id: String,
        amount: u128,
        experience: u64,
        operator: Option<&str>,
    ) -> Result<String, String> {
        auth::require_operator(operator)?;
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        // Validate the player exists before moving any value.
        {
            let players = self.players.lock().unwrap();
            if !players.contains_key(&player_address) {
                return Err("Player not found".to_string());
            }
        }

        // Real balance effect: rewards escrow -> player (no minting).
        if amount > 0 {
            self.state
                .transfer_balance(REWARDS_ESCROW, &player_address, amount)
                .await
                .map_err(|e| {
                    format!(
                        "Rewards escrow cannot pay {} base units (fund it via fund_rewards): {}",
                        amount, e
                    )
                })?;
        }

        // Mutate bookkeeping only after payment succeeded.
        // Lock order: players -> games.
        let mut players = self.players.lock().unwrap();
        let player = players.get_mut(&player_address).ok_or("Player not found")?;

        player.total_earned = player.total_earned.saturating_add(amount);
        player.experience = player.experience.saturating_add(experience);

        // Level up check
        let new_level = (player.experience / 1000) as u32 + 1;
        if new_level > player.level {
            player.level = new_level;
            println!("🆙 Player {} leveled up to {}!", player_address, new_level);
        }
        drop(players);

        // Update game stats
        let mut games = self.games.lock().unwrap();
        if let Some(game) = games.get_mut(&game_id) {
            game.total_earnings = game.total_earnings.saturating_add(amount);
        }

        println!(
            "💰 Player {} earned {} base units and {} XP!",
            player_address, amount, experience
        );

        Ok("Reward claimed".to_string())
    }

    // ========================================
    // NFT MANAGEMENT
    // ========================================

    /// Batch 25: mint a game NFT. Authorization: caller must be the
    /// game's developer or an operator, for EVERY rarity — Mythic
    /// included (previously anyone could mint Mythic free into any
    /// game id, even a nonexistent game). Cost: caller pays
    /// `mint_cost(rarity)` into the per-game mint escrow before the
    /// NFT exists; insufficient balance mints nothing. The recipient
    /// `owner` is never debited (they did not sign this op).
    pub async fn mint_game_nft(
        &self,
        game_id: String,
        item_type: String,
        name: String,
        rarity: Rarity,
        owner: String,
        caller: Option<&str>,
    ) -> Result<String, String> {
        if owner.is_empty() || is_system_address(&owner) {
            return Err("Invalid NFT owner address".to_string());
        }
        // Game must exist and caller must be its developer/operator.
        self.authorize_game_admin(&game_id, caller)?;
        let caller = caller.map(str::trim).filter(|c| !c.is_empty()).unwrap();
        if is_system_address(caller) {
            return Err("Invalid mint caller address".to_string());
        }
        let cost = mint_cost(&rarity);
        let _value_guard = self.value_lock.lock().await;
        self.state
            .transfer_balance(caller, &mint_escrow(&game_id), cost)
            .await
            .map_err(|e| {
                format!(
                    "NFT mint cost {} base units could not be charged to caller {}: {}",
                    cost, caller, e
                )
            })?;
        self.mint_game_nft_internal(game_id, item_type, name, rarity, owner)
    }

    /// Internal mint with no authorization/cost: lootbox claims only
    /// (buyer already paid the box price; rarity is the committed
    /// draw, not caller-chosen). Never expose this on a route.
    fn mint_game_nft_internal(
        &self,
        game_id: String,
        item_type: String,
        name: String,
        rarity: Rarity,
        owner: String,
    ) -> Result<String, String> {
        let mut nfts = self.nfts.lock().unwrap();
        let token_id = Self::next_id(&nfts, &format!("nft_{}_", game_id));

        let base_power = match rarity {
            Rarity::Common => 10,
            Rarity::Uncommon => 20,
            Rarity::Rare => 40,
            Rarity::Epic => 80,
            Rarity::Legendary => 160,
            Rarity::Mythic => 320,
        };

        let mut stats = HashMap::new();
        stats.insert("power".to_string(), base_power);
        stats.insert("durability".to_string(), 100);
        stats.insert("speed".to_string(), base_power / 2);

        let nft = GameNFT {
            token_id: token_id.clone(),
            game_id,
            item_type,
            name,
            rarity,
            stats,
            owner: owner.clone(),
            tradeable: true,
            level: 1,
            experience: 0,
            enchantments: Vec::new(),
        };

        nfts.insert(token_id.clone(), nft);

        // Update player
        let mut players = self.players.lock().unwrap();
        if let Some(player) = players.get_mut(&owner) {
            player.nfts_owned.push(token_id.clone());
        }

        println!("✨ NFT minted: {} for player {}", token_id, owner);

        Ok(token_id)
    }

    fn authorize_game_admin(&self, game_id: &str, caller: Option<&str>) -> Result<(), String> {
        let games = self.games.lock().unwrap();
        let game = games
            .get(game_id)
            .ok_or_else(|| format!("Game not found: {}", game_id))?;
        match caller.map(str::trim).filter(|s| !s.is_empty()) {
            Some(c) if c == game.developer || auth::is_operator(c) => Ok(()),
            Some(c) => Err(format!(
                "403: caller {} is not developer ({}) or operator for game {}",
                c, game.developer, game_id
            )),
            None => Err("403: developer or operator authorization required".to_string()),
        }
    }

    /// Batch 25: upgrade an NFT. Owner-only (existing) and now
    /// berbiaya: owner pays `upgrade_cost(experience)` into the
    /// per-game upgrade escrow before XP/stats move; insufficient
    /// balance changes nothing. XP per call is capped.
    pub async fn upgrade_nft(
        &self,
        nft_id: String,
        experience: u64,
        caller: Option<&str>,
    ) -> Result<String, String> {
        if experience == 0 {
            return Err("experience must be greater than zero".to_string());
        }
        if experience > MAX_UPGRADE_XP_PER_CALL {
            return Err(format!(
                "experience {} exceeds per-call cap {}",
                experience, MAX_UPGRADE_XP_PER_CALL
            ));
        }
        // Validate ownership before charging (guard dropped pre-await).
        let (owner, game_id) = {
            let nfts = self.nfts.lock().unwrap();
            let nft = nfts.get(&nft_id).ok_or("NFT not found")?;
            match caller.map(str::trim).filter(|c| !c.is_empty()) {
                Some(c) if c == nft.owner => {}
                Some(c) => {
                    return Err(format!(
                        "403: caller {} is not the owner ({}) of NFT {}",
                        c, nft.owner, nft_id
                    ));
                }
                None => return Err("403: owner/caller authorization required".to_string()),
            }
            (nft.owner.clone(), nft.game_id.clone())
        };
        let cost = upgrade_cost(experience);
        let _value_guard = self.value_lock.lock().await;
        self.state
            .transfer_balance(&owner, &upgrade_escrow(&game_id), cost)
            .await
            .map_err(|e| {
                format!(
                    "NFT upgrade cost {} base units could not be charged to owner {}: {}",
                    cost, owner, e
                )
            })?;
        let mut nfts = self.nfts.lock().unwrap();
        let nft = nfts.get_mut(&nft_id).ok_or("NFT not found")?;
        // Ownership could not have changed under the value lock for
        // value-moving paths; re-check before mutating regardless.
        if nft.owner != owner {
            return Err("NFT owner changed during upgrade".to_string());
        }
        nft.experience = nft.experience.saturating_add(experience);
        let new_level = ((nft.experience / 500) + 1) as u32;
        if new_level > nft.level {
            let levels_gained = new_level - nft.level;
            nft.level = new_level;
            for (_, stat_value) in nft.stats.iter_mut() {
                *stat_value = stat_value.saturating_add(5u64.saturating_mul(levels_gained as u64));
            }
            println!("⬆️ NFT {} upgraded to level {}!", nft_id, new_level);
        }
        Ok(format!("NFT upgraded to level {}", nft.level))
    }

    pub fn get_nft(&self, nft_id: String) -> Result<GameNFT, String> {
        let nfts = self.nfts.lock().unwrap();
        nfts.get(&nft_id)
            .cloned()
            .ok_or("NFT not found".to_string())
    }

    pub fn list_player_nfts(&self, owner: String) -> Vec<GameNFT> {
        let nfts = self.nfts.lock().unwrap();
        nfts.values()
            .filter(|nft| nft.owner == owner)
            .cloned()
            .collect()
    }

    // ========================================
    // TOURNAMENT SYSTEM
    // ========================================

    pub fn create_tournament(
        &self,
        game_id: String,
        name: String,
        prize_pool: u128,
        entry_fee: u128,
        max_players: u32,
        caller: Option<&str>,
    ) -> Result<String, String> {
        self.authorize_game_admin(&game_id, caller)?;
        let mut tournaments = self.tournaments.lock().unwrap();
        let tournament_id = Self::next_id(&tournaments, &format!("tour_{}_", game_id));

        let current_time = Self::current_timestamp();

        let tournament = Tournament {
            tournament_id: tournament_id.clone(),
            game_id: game_id.clone(),
            name,
            prize_pool,
            entry_fee,
            max_players,
            registered_players: Vec::new(),
            winners: Vec::new(),
            status: TournamentStatus::Open,
            start_time: current_time + 3600, // Starts in 1 hour
            end_time: current_time + 7200,   // Ends in 2 hours
        };

        tournaments.insert(tournament_id.clone(), tournament);

        // Update game
        let mut games = self.games.lock().unwrap();
        if let Some(game) = games.get_mut(&game_id) {
            game.tournament_active = true;
        }

        println!("🏆 Tournament created: {}", tournament_id);

        Ok(tournament_id)
    }

    /// Join a tournament. If `entry_fee > 0`, the fee is debited from the
    /// player into `system:gamefi:tournament:{id}` before registration;
    /// a failed debit (insufficient funds) does not register the player.
    pub async fn join_tournament(
        &self,
        tournament_id: String,
        player_address: String,
    ) -> Result<String, String> {
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        // Validate (guard dropped before the await below).
        let entry_fee = {
            let tournaments = self.tournaments.lock().unwrap();
            let tournament = tournaments
                .get(&tournament_id)
                .ok_or("Tournament not found")?;
            if !matches!(tournament.status, TournamentStatus::Open) {
                return Err("Tournament is not open for registration".to_string());
            }
            if tournament.registered_players.len() >= tournament.max_players as usize {
                return Err("Tournament is full".to_string());
            }
            if tournament.registered_players.contains(&player_address) {
                return Err("Already registered".to_string());
            }
            tournament.entry_fee
        };

        // Real balance effect: player -> tournament escrow.
        if entry_fee > 0 {
            self.state
                .transfer_balance(
                    &player_address,
                    &tournament_escrow(&tournament_id),
                    entry_fee,
                )
                .await?;
        }

        // Mutate only after the fee (if any) was collected. The value lock
        // serializes joins, so capacity/duplicate state cannot have raced.
        let mut tournaments = self.tournaments.lock().unwrap();
        let tournament = tournaments
            .get_mut(&tournament_id)
            .ok_or("Tournament not found")?;
        tournament.registered_players.push(player_address.clone());

        println!(
            "🎮 Player {} joined tournament {}",
            player_address, tournament_id
        );

        Ok("Joined tournament".to_string())
    }

    /// Complete a tournament and pay winners real balances.
    ///
    /// Batch 25 winner binding (there is no on-chain game-result
    /// oracle, so this is the strongest proof available and its
    /// limit is documented, not hidden): every winner must be a
    /// **registered entrant** of this tournament (entry fee escrowed
    /// on join when `entry_fee > 0`), winners and ranks are distinct
    /// with ranks exactly 1..=n, no winner may be the completing
    /// operator or the game developer, and the total prize is
    /// bounded by BOTH the advertised `prize_pool` fixed at creation
    /// and the escrow actually collected/funded. The operator can
    /// therefore no longer direct escrow to an arbitrary address or
    /// invent a prize amount at completion time. Residual trust:
    /// operator + a registered alt account, or operator/developer
    /// collusion on who "won", remains possible until a real result
    /// proof exists (GameFi rules decision pending).
    ///
    /// Prizes pay from the tournament escrow (collected entry fees)
    /// when `entry_fee > 0`, otherwise from the rewards escrow.
    /// Insufficient escrow rejects the whole completion (no silent
    /// partial cap). A tournament can be completed only once.
    pub async fn complete_tournament(
        &self,
        tournament_id: String,
        winners: Vec<TournamentWinner>,
        operator: Option<&str>,
    ) -> Result<String, String> {
        let operator = auth::require_operator(operator)?;
        if winners.is_empty() {
            return Err("winners list must not be empty".to_string());
        }
        if winners
            .iter()
            .any(|w| w.player.is_empty() || is_system_address(&w.player))
        {
            return Err("Invalid winner address".to_string());
        }
        // Distinct players, ranks exactly 1..=n.
        {
            let mut players: Vec<&str> = winners.iter().map(|w| w.player.as_str()).collect();
            players.sort_unstable();
            players.dedup();
            if players.len() != winners.len() {
                return Err("duplicate winner player".to_string());
            }
            let mut ranks: Vec<u32> = winners.iter().map(|w| w.rank).collect();
            ranks.sort_unstable();
            let expected: Vec<u32> = (1..=winners.len() as u32).collect();
            if ranks != expected {
                return Err("winner ranks must be exactly 1..=n, distinct".to_string());
            }
        }
        let total_prize: u128 = winners
            .iter()
            .try_fold(0u128, |acc, w| acc.checked_add(w.prize))
            .ok_or("total prize overflow")?;
        let _value_guard = self.value_lock.lock().await;

        // Validate against tournament + game (guards dropped pre-await).
        let (entry_fee, prize_pool) = {
            let tournaments = self.tournaments.lock().unwrap();
            let tournament = tournaments
                .get(&tournament_id)
                .ok_or("Tournament not found")?;
            match tournament.status {
                TournamentStatus::Completed => {
                    return Err("Tournament already completed".to_string())
                }
                TournamentStatus::Cancelled => return Err("Tournament is cancelled".to_string()),
                TournamentStatus::Open | TournamentStatus::InProgress => {}
            }
            for winner in &winners {
                if !tournament.registered_players.contains(&winner.player) {
                    return Err(format!(
                        "winner {} is not a registered entrant of tournament {}",
                        winner.player, tournament_id
                    ));
                }
                if winner.player == operator {
                    return Err("operator cannot be a tournament winner".to_string());
                }
            }
            let games = self.games.lock().unwrap();
            if let Some(game) = games.get(&tournament.game_id) {
                if winners.iter().any(|w| w.player == game.developer) {
                    return Err("game developer cannot be a tournament winner".to_string());
                }
            }
            (tournament.entry_fee, tournament.prize_pool)
        };
        if total_prize > prize_pool {
            return Err(format!(
                "total prize {} exceeds advertised prize_pool {}",
                total_prize, prize_pool
            ));
        }
        let escrow = if entry_fee > 0 {
            tournament_escrow(&tournament_id)
        } else {
            REWARDS_ESCROW.to_string()
        };
        let available = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
        if total_prize > available {
            return Err(format!(
                "tournament escrow {} holds {} but total prize is {}; fund/collect first (no partial payout)",
                escrow, available, total_prize
            ));
        }

        // Pay each winner in full (total pre-validated against escrow).
        let mut paid: Vec<(String, u128)> = Vec::with_capacity(winners.len());
        for winner in &winners {
            if winner.prize > 0 {
                self.state
                    .transfer_balance(&escrow, &winner.player, winner.prize)
                    .await?;
            }
            paid.push((winner.player.clone(), winner.prize));
        }

        // Mutate bookkeeping only after payouts. Lock order:
        // tournaments -> players.
        let mut tournaments = self.tournaments.lock().unwrap();
        let tournament = tournaments
            .get_mut(&tournament_id)
            .ok_or("Tournament not found")?;
        tournament.status = TournamentStatus::Completed;
        tournament.winners = winners;
        drop(tournaments);

        let mut players = self.players.lock().unwrap();
        for (address, amount) in paid {
            if let Some(player) = players.get_mut(&address) {
                player.total_earned = player.total_earned.saturating_add(amount);
            }
            println!("🏆 Winner {} earned {} base units!", address, amount);
        }

        Ok("Tournament completed".to_string())
    }

    pub fn get_tournament(&self, tournament_id: String) -> Result<Tournament, String> {
        let tournaments = self.tournaments.lock().unwrap();
        tournaments
            .get(&tournament_id)
            .cloned()
            .ok_or("Tournament not found".to_string())
    }

    pub fn list_tournaments(&self) -> Vec<Tournament> {
        let tournaments = self.tournaments.lock().unwrap();
        tournaments.values().cloned().collect()
    }

    // ========================================
    // GUILD SYSTEM
    // ========================================

    pub fn create_guild(&self, name: String, leader: String) -> Result<String, String> {
        let mut guilds = self.guilds.lock().unwrap();
        let guild_id = Self::next_id(&guilds, "guild_");

        let guild = Guild {
            guild_id: guild_id.clone(),
            name: name.clone(),
            leader: leader.clone(),
            members: vec![leader.clone()],
            level: 1,
            treasury: 0,
            wins: 0,
            losses: 0,
        };

        guilds.insert(guild_id.clone(), guild);

        // Update player
        let mut players = self.players.lock().unwrap();
        if let Some(player) = players.get_mut(&leader) {
            player.guild_id = Some(guild_id.clone());
        }

        println!("🛡️ Guild created: {} by {}", name, leader);

        Ok(guild_id)
    }

    pub fn join_guild(&self, guild_id: String, player_address: String) -> Result<String, String> {
        let mut guilds = self.guilds.lock().unwrap();
        let guild = guilds.get_mut(&guild_id).ok_or("Guild not found")?;

        if guild.members.contains(&player_address) {
            return Err("Already in guild".to_string());
        }

        guild.members.push(player_address.clone());

        // Update player
        let mut players = self.players.lock().unwrap();
        if let Some(player) = players.get_mut(&player_address) {
            player.guild_id = Some(guild_id.clone());
        }

        Ok("Joined guild".to_string())
    }

    pub fn get_guild(&self, guild_id: String) -> Result<Guild, String> {
        let guilds = self.guilds.lock().unwrap();
        guilds
            .get(&guild_id)
            .cloned()
            .ok_or("Guild not found".to_string())
    }

    pub fn list_guilds(&self) -> Vec<Guild> {
        let guilds = self.guilds.lock().unwrap();
        guilds.values().cloned().collect()
    }

    // ========================================
    // STAKING SYSTEM
    // ========================================

    pub fn create_staking_pool(
        &self,
        game_id: String,
        token_symbol: String,
        apy: u64,
        caller: Option<&str>,
    ) -> Result<String, String> {
        self.authorize_game_admin(&game_id, caller)?;
        if apy > MAX_GAMEFI_APY {
            return Err(format!(
                "APY {}% exceeds maximum allowed {}%",
                apy, MAX_GAMEFI_APY
            ));
        }
        let mut pools = self.staking_pools.lock().unwrap();
        let pool_id = Self::next_id(&pools, &format!("pool_{}_", game_id));

        let pool = StakingPool {
            pool_id: pool_id.clone(),
            game_id: game_id.clone(),
            token_symbol,
            total_staked: 0,
            apy,
            stakers: HashMap::new(),
        };

        pools.insert(pool_id.clone(), pool);

        // Update game
        let mut games = self.games.lock().unwrap();
        if let Some(game) = games.get_mut(&game_id) {
            game.staking_enabled = true;
        }

        Ok(pool_id)
    }

    fn accrued_since(amount: u128, apy: u64, staked_at: u128, now: u128) -> u128 {
        let hours_staked = now.saturating_sub(staked_at) / 3600;
        amount
            .saturating_mul(apy as u128)
            .saturating_mul(hours_staked)
            / (100 * 365 * 24)
    }

    /// Stake native ZRAX: debits player -> `system:gamefi:stake:{pool_id}`.
    /// Settles elapsed rewards into `pending_rewards` before increasing stake
    /// so accrued rewards are never silently wiped.
    pub async fn stake(
        &self,
        pool_id: String,
        player_address: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        let (new_staker_amount, new_total_staked) = {
            let pools = self.staking_pools.lock().unwrap();
            let pool = pools.get(&pool_id).ok_or("Pool not found")?;
            let current = pool
                .stakers
                .get(&player_address)
                .map(|s| s.amount)
                .unwrap_or(0);
            (
                current.checked_add(amount).ok_or("Stake amount overflow")?,
                pool.total_staked
                    .checked_add(amount)
                    .ok_or("Pool total overflow")?,
            )
        };

        // Real balance effect: player -> principal staking escrow.
        self.state
            .transfer_balance(&player_address, &staking_principal_escrow(&pool_id), amount)
            .await?;

        // Mutate only after the debit succeeded; settle elapsed yield first.
        let now = Self::current_timestamp();
        let mut pools = self.staking_pools.lock().unwrap();
        let pool = pools.get_mut(&pool_id).ok_or("Pool not found")?;
        let pool_apy = pool.apy;
        let entry = pool
            .stakers
            .entry(player_address.clone())
            .or_insert(StakerInfo {
                amount: 0,
                staked_at: now,
                rewards_claimed: 0,
                pending_rewards: 0,
            });
        if entry.amount > 0 {
            let newly = Self::accrued_since(entry.amount, pool_apy, entry.staked_at, now);
            entry.pending_rewards = entry.pending_rewards.saturating_add(newly);
        }
        entry.amount = new_staker_amount;
        entry.staked_at = now;
        pool.total_staked = new_total_staked;

        println!("💎 Player {} staked {} base units", player_address, amount);

        Ok("Staked successfully".to_string())
    }

    /// Unstake principal: pays out from `system:gamefi:stake:{pool_id}` -> player
    /// while preserving any accrued yield inside `pending_rewards`.
    pub async fn unstake(
        &self,
        pool_id: String,
        player_address: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        {
            let pools = self.staking_pools.lock().unwrap();
            let pool = pools.get(&pool_id).ok_or("Pool not found")?;
            let staker = pool.stakers.get(&player_address).ok_or("Not staking")?;
            if staker.amount < amount {
                return Err(format!(
                    "Insufficient staked balance: has {}, requested {}",
                    staker.amount, amount
                ));
            }
        }

        self.state
            .transfer_balance(&staking_principal_escrow(&pool_id), &player_address, amount)
            .await?;

        let now = Self::current_timestamp();
        let mut pools = self.staking_pools.lock().unwrap();
        let pool = pools.get_mut(&pool_id).ok_or("Pool not found")?;
        let pool_apy = pool.apy;
        if let Some(staker) = pool.stakers.get_mut(&player_address) {
            let newly = Self::accrued_since(staker.amount, pool_apy, staker.staked_at, now);
            staker.pending_rewards = staker.pending_rewards.saturating_add(newly);
            staker.amount = staker.amount.saturating_sub(amount);
            staker.staked_at = now;
        }
        pool.total_staked = pool.total_staked.saturating_sub(amount);

        Ok("Unstaked successfully".to_string())
    }

    /// Operator funds a pool's isolated reward escrow (`system:gamefi:reward:{pool_id}`).
    pub async fn fund_staking_rewards(
        &self,
        pool_id: String,
        funder: String,
        amount: u128,
        operator: Option<&str>,
    ) -> Result<String, String> {
        let op = auth::require_operator(operator)?;
        if op != funder {
            return Err("403: operator must equal funder".to_string());
        }
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let _value_guard = self.value_lock.lock().await;
        {
            let pools = self.staking_pools.lock().unwrap();
            if !pools.contains_key(&pool_id) {
                return Err("Pool not found".to_string());
            }
        }
        self.state
            .transfer_balance(&funder, &staking_reward_escrow(&pool_id), amount)
            .await?;
        Ok("Staking rewards funded".to_string())
    }

    /// Claim staking rewards strictly from `system:gamefi:reward:{pool_id}`
    /// (never drains staked user principal).
    pub async fn claim_staking_rewards(
        &self,
        pool_id: String,
        player_address: String,
    ) -> Result<u128, String> {
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        let (rewards, current_time) = {
            let pools = self.staking_pools.lock().unwrap();
            let pool = pools.get(&pool_id).ok_or("Pool not found")?;
            let staker = pool.stakers.get(&player_address).ok_or("Not staking")?;
            let current_time = Self::current_timestamp();
            let newly =
                Self::accrued_since(staker.amount, pool.apy, staker.staked_at, current_time);
            let total_due = staker.pending_rewards.saturating_add(newly);
            (total_due, current_time)
        };

        if rewards == 0 {
            return Ok(0);
        }
        let escrow = staking_reward_escrow(&pool_id);
        let available = self.state.try_get_balance(&escrow).await?.unwrap_or(0);
        if available == 0 {
            return Err(format!(
                "Staking reward escrow is empty; {} base units of rewards are due but unfunded",
                rewards
            ));
        }
        let paid = rewards.min(available);

        // Real balance effect: reward escrow -> player, capped above.
        self.state
            .transfer_balance(&escrow, &player_address, paid)
            .await?;

        // Mutate only after payment. Lock order: staking_pools -> players.
        {
            let mut pools = self.staking_pools.lock().unwrap();
            let pool = pools.get_mut(&pool_id).ok_or("Pool not found")?;
            if let Some(staker) = pool.stakers.get_mut(&player_address) {
                staker.rewards_claimed = staker.rewards_claimed.saturating_add(paid);
                staker.pending_rewards = rewards.saturating_sub(paid);
                staker.staked_at = current_time;
            }
        }
        let mut players = self.players.lock().unwrap();
        if let Some(player) = players.get_mut(&player_address) {
            player.total_earned = player.total_earned.saturating_add(paid);
        }

        println!(
            "💰 Player {} claimed {} staking rewards ({} due)",
            player_address, paid, rewards
        );

        Ok(paid)
    }

    // ========================================
    // LOOTBOX SYSTEM
    // ========================================

    pub fn create_lootbox(
        &self,
        game_id: String,
        name: String,
        price: u128,
        caller: Option<&str>,
    ) -> Result<String, String> {
        self.authorize_game_admin(&game_id, caller)?;
        let mut lootboxes = self.lootboxes.lock().unwrap();
        let box_id = Self::next_id(&lootboxes, &format!("box_{}_", game_id));

        let mut rarity_weights = HashMap::new();
        rarity_weights.insert("Common".to_string(), 50);
        rarity_weights.insert("Uncommon".to_string(), 25);
        rarity_weights.insert("Rare".to_string(), 15);
        rarity_weights.insert("Epic".to_string(), 7);
        rarity_weights.insert("Legendary".to_string(), 2);
        rarity_weights.insert("Mythic".to_string(), 1);

        let lootbox = Lootbox {
            box_id: box_id.clone(),
            game_id,
            name,
            price,
            rarity_weights,
            total_opened: 0,
        };

        lootboxes.insert(box_id.clone(), lootbox);

        Ok(box_id)
    }

    /// Purchase/open a lootbox (phase 5 commit, phase 6 charged,
    /// batch 25 commitment mandatory): validates the commitment,
    /// charges `price` player -> prize pool
    /// `system:gamefi:lootbox:{box_id}` (insufficient balance
    /// rejects with nothing recorded and `total_opened` unchanged),
    /// then records a pending purchase committed to `commitment`
    /// (hex sha256 of a buyer secret the buyer must keep) at the
    /// current chain height. No rarity is decided here — the outcome
    /// is derived at claim time from the hash of block
    /// `purchase_height + 2`, unknown at purchase time.
    pub async fn open_lootbox(
        &self,
        box_id: String,
        player_address: String,
        commitment: Option<String>,
    ) -> Result<PendingLootbox, String> {
        if player_address.is_empty() || is_system_address(&player_address) {
            return Err("Invalid player address".to_string());
        }
        // Batch 25: commitment is MANDATORY. A derived/public
        // commitment plus an optional secret gave the buyer two
        // draws after reveal (with-secret vs empty-secret seeds).
        // Validate before charging or counting the open.
        let commitment = match commitment {
            Some(c) => {
                let c = c.trim().trim_start_matches("0x").to_lowercase();
                if c.len() != 64 || hex::decode(&c).is_err() {
                    return Err(
                        "commitment must be hex sha256 (64 hex chars) of the buyer secret"
                            .to_string(),
                    );
                }
                c
            }
            None => {
                return Err(
                    "commitment is required: hex sha256 (64 hex chars) of a buyer secret kept until claim"
                        .to_string(),
                )
            }
        };
        let _value_guard = self.value_lock.lock().await;
        // Corrupt tip errors instead of pinning the
        // purchase to a fake genesis height 0.
        let purchase_height = self
            .state
            .try_latest_block()
            .await?
            .map(|b| u64::try_from(b.height).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let (price, seq) = {
            let lootboxes = self.lootboxes.lock().unwrap();
            let lootbox = lootboxes.get(&box_id).ok_or("Lootbox not found")?;
            (lootbox.price, lootbox.total_opened + 1)
        };
        // Charge price into the prize pool first; failure = no purchase.
        if price > 0 {
            self.state
                .transfer_balance(&player_address, &lootbox_escrow(&box_id), price)
                .await
                .map_err(|e| {
                    format!(
                        "Lootbox purchase failed (insufficient balance for price {}?): {}",
                        price, e
                    )
                })?;
        }

        let purchase_id = hex::encode(Sha256::digest(
            format!(
                "nusa-lootbox-purchase:v1:{}:{}:{}:{}:{}",
                box_id, player_address, commitment, purchase_height, seq
            )
            .as_bytes(),
        ));
        let pending = PendingLootbox {
            purchase_id: purchase_id.clone(),
            box_id: box_id.clone(),
            player_address: player_address.clone(),
            commitment,
            purchase_height,
            reveal_height: purchase_height + 2,
            claimed: false,
            price_paid: price,
            prize_paid: 0,
        };
        let duplicate = {
            let mut pending_map = self.pending_lootboxes.lock().unwrap();
            if pending_map.contains_key(&purchase_id) {
                true
            } else {
                pending_map.insert(purchase_id, pending.clone());
                false
            }
        };
        if duplicate {
            // Refund the charge: duplicate purchase recorded nothing.
            if price > 0 {
                let _ = self
                    .state
                    .transfer_balance(&lootbox_escrow(&box_id), &player_address, price)
                    .await;
            }
            return Err("duplicate lootbox purchase".to_string());
        }
        {
            let mut lootboxes = self.lootboxes.lock().unwrap();
            if let Some(lootbox) = lootboxes.get_mut(&box_id) {
                lootbox.total_opened = seq;
            }
        }
        Ok(pending)
    }

    /// Phase 6: look up a lootbox purchase (price/prize paid, status).
    pub fn lootbox_purchase(&self, purchase_id: &str) -> Option<PendingLootbox> {
        self.pending_lootboxes
            .lock()
            .unwrap()
            .get(purchase_id)
            .cloned()
    }

    /// Claim a lootbox purchase after its reveal block exists.
    /// Rarity rolls are derived deterministically from
    /// `sha256("nusa-lootbox:v1" | purchase_id | commitment |
    /// reveal_block_hash | secret)` — identical on every node, since
    /// the reveal block hash is chain data. Batch 25: `secret` is
    /// REQUIRED and must hash to the purchase commitment — exactly
    /// one draw exists (no empty-secret alternative seed). Grants 3 NFT items and
    /// (phase 6) pays the rarity cash prize from the box prize pool,
    /// capped by its balance; see `lootbox_purchase` for prize_paid.
    pub async fn claim_lootbox(
        &self,
        purchase_id: String,
        player_address: String,
        secret: Option<String>,
    ) -> Result<Vec<String>, String> {
        let pending = {
            let map = self.pending_lootboxes.lock().unwrap();
            map.get(&purchase_id)
                .cloned()
                .ok_or("Lootbox purchase not found")?
        };
        if pending.player_address != player_address {
            return Err("403: lootbox purchase belongs to another player".to_string());
        }
        if pending.claimed {
            return Err("Lootbox already claimed".to_string());
        }
        let secret = match secret.filter(|v| !v.is_empty()) {
            Some(secret) => secret,
            None => {
                return Err(
                    "secret is required: the buyer secret matching the purchase commitment (single draw, no empty-secret claim)"
                        .to_string(),
                )
            }
        };
        {
            let digest = hex::encode(Sha256::digest(secret.as_bytes()));
            if digest != pending.commitment {
                return Err("secret does not match lootbox commitment".to_string());
            }
        }
        // Batch 40: corrupt reveal block errors distinctly
        // instead of looking "not yet finalized" forever.
        let reveal = self
            .state
            .try_get_block(pending.reveal_height as u128)
            .await?
            .ok_or_else(|| {
                format!(
                    "reveal block {} not yet available; claim after it is finalized",
                    pending.reveal_height
                )
            })?;

        let seed_material = format!(
            "nusa-lootbox:v1:{}:{}:{}:{}",
            pending.purchase_id, pending.commitment, reveal.hash, secret
        );
        let (game_id, weights) = {
            let lootboxes = self.lootboxes.lock().unwrap();
            let lootbox = lootboxes.get(&pending.box_id).ok_or("Lootbox not found")?;
            (lootbox.game_id.clone(), lootbox.rarity_weights.clone())
        };

        // Derive rarities + cash prize (phase 6) before mutating.
        let rarities: Vec<Rarity> = (0..3)
            .map(|i| {
                let roll_hash = Sha256::digest(format!("{}:{}", seed_material, i).as_bytes());
                let roll = (u64::from_be_bytes(roll_hash[0..8].try_into().unwrap()) % 100) as u32;
                Self::rarity_for_roll(roll, &weights)
            })
            .collect();
        let prize_due: u128 = rarities
            .iter()
            .map(|r| pending.price_paid * lootbox_prize_bps(r) / 10_000)
            .sum();
        let pool = lootbox_escrow(&pending.box_id);
        // Serialize with other value ops before reading the pool, so
        // concurrent claims cannot both cap against the same balance.
        let _value_guard = self.value_lock.lock().await;
        let pool_balance = self.state.try_get_balance(&pool).await?.unwrap_or(0);
        let prize_paid = std::cmp::min(prize_due, pool_balance);

        // Mark claimed (with prize) before paying/minting so a retry
        // cannot double-grant.
        {
            let mut map = self.pending_lootboxes.lock().unwrap();
            let entry = map
                .get_mut(&purchase_id)
                .ok_or("Lootbox purchase not found")?;
            if entry.claimed {
                return Err("Lootbox already claimed".to_string());
            }
            entry.claimed = true;
            entry.prize_paid = prize_paid;
        }
        if prize_paid > 0 {
            if let Err(e) = self
                .state
                .transfer_balance(&pool, &player_address, prize_paid)
                .await
            {
                // Unmark so the claim can be retried.
                let mut map = self.pending_lootboxes.lock().unwrap();
                if let Some(entry) = map.get_mut(&purchase_id) {
                    entry.claimed = false;
                    entry.prize_paid = 0;
                }
                return Err(format!("Lootbox prize payout failed: {}", e));
            }
        }

        let mut rewards = Vec::new();
        for (i, rarity) in rarities.into_iter().enumerate() {
            let nft_id = self.mint_game_nft_internal(
                game_id.clone(),
                "Item".to_string(),
                format!("Loot #{}", i),
                rarity,
                player_address.clone(),
            )?;
            rewards.push(nft_id);
        }
        println!(
            "📦 Player {} claimed lootbox {} (reveal block {}): {} items",
            player_address,
            pending.box_id,
            pending.reveal_height,
            rewards.len()
        );
        Ok(rewards)
    }

    /// Map a 0..100 roll through rarity weights in a fixed order
    /// (deterministic regardless of HashMap iteration).
    fn rarity_for_roll(roll: u32, weights: &HashMap<String, u32>) -> Rarity {
        let order = [
            ("Common", Rarity::Common),
            ("Uncommon", Rarity::Uncommon),
            ("Rare", Rarity::Rare),
            ("Epic", Rarity::Epic),
            ("Legendary", Rarity::Legendary),
            ("Mythic", Rarity::Mythic),
        ];
        let total: u32 = order
            .iter()
            .map(|(name, _)| weights.get(*name).copied().unwrap_or(0))
            .sum();
        if total == 0 {
            return Rarity::Common;
        }
        let scaled = roll * total / 100;
        let mut cumulative = 0u32;
        for (name, rarity) in order {
            cumulative += weights.get(name).copied().unwrap_or(0);
            if scaled < cumulative {
                return rarity;
            }
        }
        Rarity::Mythic
    }

    // ========================================
    // MARKETPLACE
    // ========================================

    pub fn list_nft_for_sale(
        &self,
        nft_id: String,
        seller: String,
        price: u128,
    ) -> Result<String, String> {
        let nfts = self.nfts.lock().unwrap();
        let nft = nfts.get(&nft_id).ok_or("NFT not found")?;

        if nft.owner != seller {
            return Err("Not the owner".to_string());
        }

        if !nft.tradeable {
            return Err("NFT not tradeable".to_string());
        }
        drop(nfts);

        let mut marketplace = self.marketplace.lock().unwrap();
        let listing_id = Self::next_id(&marketplace, "listing_");

        let current_time = Self::current_timestamp();

        let listing = Marketplace {
            listing_id: listing_id.clone(),
            nft_id,
            seller,
            price,
            listed_at: current_time,
            sold: false,
        };

        marketplace.insert(listing_id.clone(), listing);

        Ok(listing_id)
    }

    /// Buy a listed NFT: transfers the listing price buyer -> seller
    /// (real balance), then transfers NFT ownership. A failed payment
    /// (insufficient funds) leaves the listing unsold and ownership
    /// unchanged. Zero-price listings transfer ownership only.
    pub async fn buy_nft(&self, listing_id: String, buyer: String) -> Result<String, String> {
        if buyer.is_empty() || is_system_address(&buyer) {
            return Err("Invalid buyer address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        // Validate (guards dropped before the await below). Lock order:
        // marketplace -> nfts.
        let (nft_id, seller, price) = {
            let marketplace = self.marketplace.lock().unwrap();
            let listing = marketplace.get(&listing_id).ok_or("Listing not found")?;
            if listing.sold {
                return Err("Already sold".to_string());
            }
            if listing.seller == buyer {
                return Err("Buyer is the seller".to_string());
            }
            if is_system_address(&listing.seller) {
                return Err("Invalid seller address".to_string());
            }
            let nfts = self.nfts.lock().unwrap();
            let nft = nfts.get(&listing.nft_id).ok_or("NFT not found")?;
            if nft.owner != listing.seller {
                return Err("Seller no longer owns the NFT".to_string());
            }
            (
                listing.nft_id.clone(),
                listing.seller.clone(),
                listing.price,
            )
        };

        // Real balance effect: buyer -> seller.
        if price > 0 {
            self.state.transfer_balance(&buyer, &seller, price).await?;
        }

        // Mutate only after payment succeeded. The value lock serializes
        // buys, so the listing cannot have been sold in between.
        {
            let mut marketplace = self.marketplace.lock().unwrap();
            if let Some(listing) = marketplace.get_mut(&listing_id) {
                listing.sold = true;
            }
        }
        {
            let mut nfts = self.nfts.lock().unwrap();
            if let Some(nft) = nfts.get_mut(&nft_id) {
                nft.owner = buyer.clone();
            }
        }
        let mut players = self.players.lock().unwrap();
        if let Some(seller_player) = players.get_mut(&seller) {
            seller_player.total_earned = seller_player.total_earned.saturating_add(price);
            seller_player.nfts_owned.retain(|id| id != &nft_id);
        }
        if let Some(buyer_player) = players.get_mut(&buyer) {
            buyer_player.nfts_owned.push(nft_id.clone());
        }

        println!("🛒 NFT {} sold to {} for {}", nft_id, buyer, price);

        Ok("NFT purchased".to_string())
    }

    pub fn get_marketplace_listings(&self) -> Vec<Marketplace> {
        let marketplace = self.marketplace.lock().unwrap();
        marketplace
            .values()
            .filter(|listing| !listing.sold)
            .cloned()
            .collect()
    }

    // ========================================
    // STATS & UTILITIES
    // ========================================

    pub fn get_stats(&self) -> HashMap<String, u64> {
        let mut stats = HashMap::new();
        stats.insert("total_games".to_string(), *self.total_games.lock().unwrap());
        stats.insert(
            "total_players".to_string(),
            *self.total_players.lock().unwrap(),
        );
        stats.insert(
            "total_nfts".to_string(),
            self.nfts.lock().unwrap().len() as u64,
        );
        stats.insert(
            "total_tournaments".to_string(),
            self.tournaments.lock().unwrap().len() as u64,
        );
        stats.insert(
            "total_guilds".to_string(),
            self.guilds.lock().unwrap().len() as u64,
        );
        stats
    }

    fn current_timestamp() -> u128 {
        crate::core::module_log::deterministic_now_secs() as u128
    }
}

// ========================================
// REQUEST/RESPONSE MODELS
// ========================================

#[derive(Deserialize)]
pub struct LaunchGameRequest {
    pub name: String,
    pub developer: String,
    pub token_symbol: String,
    pub description: String,
    pub genre: String,
}

#[derive(Deserialize)]
pub struct RegisterPlayerRequest {
    pub address: String,
    pub username: String,
}

#[derive(Deserialize)]
pub struct RewardPlayerRequest {
    /// Operator paying the reward (signer; OPERATOR_ADDRESSES).
    #[serde(default)]
    pub operator: Option<String>,
    pub player_address: String,
    pub game_id: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
    pub experience: u64,
}

#[derive(Deserialize)]
pub struct FundRewardsRequest {
    /// Operator funding from itself (signer; must equal funder).
    #[serde(default)]
    pub operator: Option<String>,
    pub funder: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
}

#[derive(Deserialize)]
pub struct MintNFTRequest {
    pub game_id: String,
    pub item_type: String,
    pub name: String,
    pub rarity: String,
    pub owner: String,
    /// Batch 25: authorized caller (game developer or operator;
    /// signer-bound, pays the mint cost). `developer`/`operator`
    /// are accepted aliases; legacy owner-only bodies bind
    /// owner == signer and then require owner to be developer.
    #[serde(default)]
    pub caller: Option<String>,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateTournamentRequest {
    pub game_id: String,
    pub name: String,
    #[serde(with = "u128_flex")]
    pub prize_pool: u128,
    #[serde(with = "u128_flex")]
    pub entry_fee: u128,
    pub max_players: u32,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub creator: Option<String>,
}

#[derive(Deserialize)]
pub struct JoinRequest {
    pub id: String,
    pub player_address: String,
}

#[derive(Deserialize)]
pub struct CompleteTournamentRequest {
    /// Operator completing the tournament (signer).
    #[serde(default)]
    pub operator: Option<String>,
    pub tournament_id: String,
    pub winners: Vec<TournamentWinner>,
}

#[derive(Deserialize)]
pub struct CreateGuildRequest {
    pub name: String,
    pub leader: String,
}

#[derive(Deserialize)]
pub struct CreateStakingPoolRequest {
    pub game_id: String,
    pub token_symbol: String,
    pub apy: u64,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub creator: Option<String>,
}

#[derive(Deserialize)]
pub struct StakeRequest {
    pub pool_id: String,
    pub player_address: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
}

#[derive(Deserialize)]
pub struct FundStakingRewardsRequest {
    #[serde(default)]
    pub operator: Option<String>,
    pub funder: String,
    pub pool_id: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
}

#[derive(Deserialize)]
pub struct CreateLootboxRequest {
    pub game_id: String,
    pub name: String,
    #[serde(with = "u128_flex")]
    pub price: u128,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub operator: Option<String>,
    #[serde(default)]
    pub creator: Option<String>,
}

#[derive(Deserialize)]
pub struct OpenLootboxRequest {
    pub box_id: String,
    pub player_address: String,
    /// Required (batch 25) hex sha256(secret) commitment; claim
    /// requires the secret. Missing commitment is rejected.
    #[serde(default)]
    pub commitment: Option<String>,
}

#[derive(Deserialize)]
pub struct ClaimLootboxRequest {
    pub purchase_id: String,
    pub player_address: String,
    /// Buyer secret matching the purchase commitment (required,
    /// batch 25 single draw).
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Deserialize)]
pub struct ListNFTRequest {
    pub nft_id: String,
    pub seller: String,
    #[serde(with = "u128_flex")]
    pub price: u128,
}

#[derive(Deserialize)]
pub struct BuyNFTRequest {
    pub listing_id: String,
    pub buyer: String,
}

#[derive(Deserialize)]
pub struct UpgradeNFTRequest {
    pub nft_id: String,
    pub experience: u64,
    #[serde(default)]
    pub caller: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

// ========================================
// REST API ROUTES
// ========================================

pub fn gamefi_routes(
    service: Arc<GameFiService>,
) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
    // Game routes
    let launch_game = warp::path!("gamefi" / "game" / "launch")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_launch_game);

    let get_game = warp::path!("gamefi" / "game" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_game);

    let list_games = warp::path!("gamefi" / "games")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_games);

    // Player routes
    let register_player = warp::path!("gamefi" / "player" / "register")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_register_player);

    let get_player = warp::path!("gamefi" / "player" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_player);

    let reward_player = warp::path!("gamefi" / "player" / "reward")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_reward_player);

    let fund_rewards = warp::path!("gamefi" / "rewards" / "fund")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_fund_rewards);

    // NFT routes
    let mint_nft = warp::path!("gamefi" / "nft" / "mint")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_mint_nft);

    let upgrade_nft = warp::path!("gamefi" / "nft" / "upgrade")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_upgrade_nft);

    let get_nft = warp::path!("gamefi" / "nft" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_nft);

    let list_player_nfts = warp::path!("gamefi" / "nft" / "player" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_player_nfts);

    // Tournament routes
    let create_tournament = warp::path!("gamefi" / "tournament" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_tournament);

    let join_tournament = warp::path!("gamefi" / "tournament" / "join")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_join_tournament);

    let complete_tournament = warp::path!("gamefi" / "tournament" / "complete")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_complete_tournament);

    let get_tournament = warp::path!("gamefi" / "tournament" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_tournament);

    let list_tournaments = warp::path!("gamefi" / "tournaments")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_tournaments);

    // Guild routes
    let create_guild = warp::path!("gamefi" / "guild" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_guild);

    let join_guild = warp::path!("gamefi" / "guild" / "join")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_join_guild);

    let get_guild = warp::path!("gamefi" / "guild" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_guild);

    let list_guilds = warp::path!("gamefi" / "guilds")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_guilds);

    // Staking routes
    let create_staking_pool = warp::path!("gamefi" / "staking" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_staking_pool);

    let stake = warp::path!("gamefi" / "staking" / "stake")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_stake);

    let unstake = warp::path!("gamefi" / "staking" / "unstake")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_unstake);

    let fund_staking = warp::path!("gamefi" / "staking" / "fund")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_fund_staking_rewards);

    let claim_rewards = warp::path!("gamefi" / "staking" / "claim" / String / String)
        .and(warp::post())
        .and(with_service(service.clone()))
        .and_then(handle_claim_rewards);

    // Lootbox routes
    let create_lootbox = warp::path!("gamefi" / "lootbox" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_lootbox);

    let open_lootbox = warp::path!("gamefi" / "lootbox" / "open")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_open_lootbox);

    let claim_lootbox = warp::path!("gamefi" / "lootbox" / "claim")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_claim_lootbox);

    // Marketplace routes
    let list_nft_for_sale = warp::path!("gamefi" / "marketplace" / "list")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_list_nft_for_sale);

    let buy_nft = warp::path!("gamefi" / "marketplace" / "buy")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_buy_nft);

    let get_marketplace_listings = warp::path!("gamefi" / "marketplace" / "listings")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_marketplace_listings);

    // Stats
    let get_stats = warp::path!("gamefi" / "stats")
        .and(warp::get())
        .and(with_service(service))
        .and_then(handle_get_stats);

    // Combine all routes
    launch_game
        .or(get_game)
        .or(list_games)
        .or(register_player)
        .or(get_player)
        .or(reward_player)
        .or(fund_rewards)
        .or(mint_nft)
        .or(upgrade_nft)
        .or(get_nft)
        .or(list_player_nfts)
        .or(create_tournament)
        .or(join_tournament)
        .or(complete_tournament)
        .or(get_tournament)
        .or(list_tournaments)
        .or(create_guild)
        .or(join_guild)
        .or(get_guild)
        .or(list_guilds)
        .or(create_staking_pool)
        .or(stake)
        .or(unstake)
        .or(fund_staking)
        .or(claim_rewards)
        .or(create_lootbox)
        .or(open_lootbox)
        .or(claim_lootbox)
        .or(list_nft_for_sale)
        .or(buy_nft)
        .or(get_marketplace_listings)
        .or(get_stats)
}

fn with_service(
    service: Arc<GameFiService>,
) -> impl Filter<Extract = (Arc<GameFiService>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || service.clone())
}

// Handler implementations (continuing in next part due to length...)

async fn handle_launch_game(
    req: LaunchGameRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.launch_game(
        req.name,
        req.developer,
        req.token_symbol,
        req.description,
        req.genre,
    ) {
        Ok(game_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(game_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_game(
    game_id: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.get_game(game_id) {
        Ok(game) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(game),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Game> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_games(service: Arc<GameFiService>) -> Result<impl Reply, Rejection> {
    let games = service.list_games();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(games),
        error: None::<String>,
    }))
}

async fn handle_register_player(
    req: RegisterPlayerRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.register_player(req.address, req.username) {
        Ok(address) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(address),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_player(
    address: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.get_player(address) {
        Ok(player) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(player),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Player> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_reward_player(
    req: RewardPlayerRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .reward_player(
            req.player_address,
            req.game_id,
            req.amount,
            req.experience,
            req.operator.as_deref(),
        )
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_fund_rewards(
    req: FundRewardsRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .fund_rewards(req.funder, req.amount, req.operator.as_deref())
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_mint_nft(
    req: MintNFTRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    // Batch 25: unknown rarity is rejected, not silently Common.
    let rarity = match req.rarity.to_ascii_lowercase().as_str() {
        "common" => Rarity::Common,
        "uncommon" => Rarity::Uncommon,
        "rare" => Rarity::Rare,
        "epic" => Rarity::Epic,
        "legendary" => Rarity::Legendary,
        "mythic" => Rarity::Mythic,
        other => {
            return Ok(warp::reply::json(&ApiResponse::<String> {
                success: false,
                data: None,
                error: Some(format!(
                    "invalid rarity {:?}: common|uncommon|rare|epic|legendary|mythic",
                    other
                )),
            }))
        }
    };
    let caller = req
        .caller
        .or(req.developer)
        .or(req.operator)
        .or_else(|| Some(req.owner.clone()));
    match service
        .mint_game_nft(
            req.game_id,
            req.item_type,
            req.name,
            rarity,
            req.owner,
            caller.as_deref(),
        )
        .await
    {
        Ok(nft_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(nft_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_upgrade_nft(
    req: UpgradeNFTRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let caller = req.caller.or(req.owner);
    match service
        .upgrade_nft(req.nft_id, req.experience, caller.as_deref())
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_nft(
    nft_id: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.get_nft(nft_id) {
        Ok(nft) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(nft),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<GameNFT> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_player_nfts(
    owner: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let nfts = service.list_player_nfts(owner);
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(nfts),
        error: None::<String>,
    }))
}

async fn handle_create_tournament(
    req: CreateTournamentRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let caller = req.operator.or(req.developer).or(req.creator);
    match service.create_tournament(
        req.game_id,
        req.name,
        req.prize_pool,
        req.entry_fee,
        req.max_players,
        caller.as_deref(),
    ) {
        Ok(tournament_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tournament_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_join_tournament(
    req: JoinRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.join_tournament(req.id, req.player_address).await {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_complete_tournament(
    req: CompleteTournamentRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .complete_tournament(req.tournament_id, req.winners, req.operator.as_deref())
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_tournament(
    tournament_id: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.get_tournament(tournament_id) {
        Ok(tournament) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tournament),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Tournament> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_tournaments(service: Arc<GameFiService>) -> Result<impl Reply, Rejection> {
    let tournaments = service.list_tournaments();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(tournaments),
        error: None::<String>,
    }))
}

async fn handle_create_guild(
    req: CreateGuildRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.create_guild(req.name, req.leader) {
        Ok(guild_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(guild_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_join_guild(
    req: JoinRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.join_guild(req.id, req.player_address) {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_guild(
    guild_id: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.get_guild(guild_id) {
        Ok(guild) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(guild),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Guild> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_guilds(service: Arc<GameFiService>) -> Result<impl Reply, Rejection> {
    let guilds = service.list_guilds();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(guilds),
        error: None::<String>,
    }))
}

async fn handle_create_staking_pool(
    req: CreateStakingPoolRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let caller = req.operator.or(req.developer).or(req.creator);
    match service.create_staking_pool(req.game_id, req.token_symbol, req.apy, caller.as_deref()) {
        Ok(pool_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(pool_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_stake(
    req: StakeRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .stake(req.pool_id, req.player_address, req.amount)
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_unstake(
    req: StakeRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .unstake(req.pool_id, req.player_address, req.amount)
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_fund_staking_rewards(
    req: FundStakingRewardsRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .fund_staking_rewards(req.pool_id, req.funder, req.amount, req.operator.as_deref())
        .await
    {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_claim_rewards(
    pool_id: String,
    player_address: String,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.claim_staking_rewards(pool_id, player_address).await {
        Ok(rewards) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rewards),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<u128> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_create_lootbox(
    req: CreateLootboxRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let caller = req.operator.or(req.developer).or(req.creator);
    match service.create_lootbox(req.game_id, req.name, req.price, caller.as_deref()) {
        Ok(box_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(box_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_open_lootbox(
    req: OpenLootboxRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .open_lootbox(req.box_id, req.player_address, req.commitment)
        .await
    {
        Ok(pending) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(serde_json::json!({
                "purchase_id": pending.purchase_id,
                "box_id": pending.box_id,
                "player_address": pending.player_address,
                "commitment": pending.commitment,
                "purchase_height": pending.purchase_height,
                "reveal_height": pending.reveal_height,
                "price_paid": pending.price_paid.to_string(),
                "prize_pool": lootbox_escrow(&pending.box_id),
                "status": "pending",
                "claim": "POST /gamefi/lootbox/claim {purchase_id, player_address, secret} after reveal_height is finalized (secret required, must match commitment)",
            })),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<serde_json::Value> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_claim_lootbox(
    req: ClaimLootboxRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service
        .claim_lootbox(req.purchase_id, req.player_address, req.secret)
        .await
    {
        Ok(rewards) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rewards),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Vec<String>> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_nft_for_sale(
    req: ListNFTRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.list_nft_for_sale(req.nft_id, req.seller, req.price) {
        Ok(listing_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(listing_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_buy_nft(
    req: BuyNFTRequest,
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    match service.buy_nft(req.listing_id, req.buyer).await {
        Ok(msg) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(msg),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_marketplace_listings(
    service: Arc<GameFiService>,
) -> Result<impl Reply, Rejection> {
    let listings = service.get_marketplace_listings();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(listings),
        error: None::<String>,
    }))
}

async fn handle_get_stats(service: Arc<GameFiService>) -> Result<impl Reply, Rejection> {
    let stats = service.get_stats();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(stats),
        error: None::<String>,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_with_game(state: Arc<WorldState>) -> (GameFiService, String) {
        let svc = GameFiService::new(state);
        let game_id = svc
            .launch_game(
                "g1".to_string(),
                "dev".to_string(),
                "TOK".to_string(),
                "desc".to_string(),
                "rpg".to_string(),
            )
            .unwrap();
        (svc, game_id)
    }

    #[tokio::test]
    async fn stake_debits_player_and_claim_is_capped_by_escrow() {
        let operator = operator_addr();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 20_000).await;
        state.set_balance(&operator, 20_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".to_string(), "alice".to_string())
            .unwrap();
        let pool_id = svc
            .create_staking_pool(game_id, "TOK".to_string(), 100, Some("dev"))
            .unwrap();

        // Insufficient funds: nothing recorded, balance untouched.
        assert!(svc
            .stake(pool_id.clone(), "alice".to_string(), 20_001)
            .await
            .is_err());
        assert_eq!(state.get_balance("alice").await, Some(20_000));
        assert_eq!(
            state.get_balance(&staking_principal_escrow(&pool_id)).await,
            None
        );

        svc.stake(pool_id.clone(), "alice".to_string(), 10_000)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(10_000));
        assert_eq!(
            state.get_balance(&staking_principal_escrow(&pool_id)).await,
            Some(10_000)
        );

        // Fund isolated reward escrow with 5_000: claim must pull from reward escrow ONLY
        // and NEVER touch alice's 10_000 principal escrow.
        svc.fund_staking_rewards(pool_id.clone(), operator.clone(), 5_000, Some(&operator))
            .await
            .unwrap();

        // Backdate the stake by 2 years via snapshot/restore so due reward (20_000)
        // exceeds the 5_000 reward escrow: claim pays only 5_000, leaving principal intact.
        let mut snap = svc.snapshot();
        let two_years_ago = GameFiService::current_timestamp() - 2 * 365 * 24 * 3600;
        snap["staking_pools"][&pool_id]["stakers"]["alice"]["staked_at"] =
            serde_json::json!(two_years_ago as u64);
        svc.restore(snap).await.unwrap();

        let paid = svc
            .claim_staking_rewards(pool_id.clone(), "alice".to_string())
            .await
            .unwrap();
        assert_eq!(paid, 5_000);
        assert_eq!(state.get_balance("alice").await, Some(15_000));
        assert_eq!(
            state.get_balance(&staking_reward_escrow(&pool_id)).await,
            Some(0)
        );
        assert_eq!(
            state.get_balance(&staking_principal_escrow(&pool_id)).await,
            Some(10_000)
        );
    }

    #[tokio::test]
    async fn buy_nft_transfers_price_buyer_to_seller() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("buyer", 1_000).await;
        state.set_balance("broke", 10).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("seller".to_string(), "seller".to_string())
            .unwrap();
        svc.register_player("buyer".to_string(), "buyer".to_string())
            .unwrap();
        state.set_balance("dev", mint_cost(&Rarity::Rare)).await;
        let nft_id = svc
            .mint_game_nft(
                game_id,
                "weapon".to_string(),
                "sword".to_string(),
                Rarity::Rare,
                "seller".to_string(),
                Some("dev"),
            )
            .await
            .unwrap();
        let listing_id = svc
            .list_nft_for_sale(nft_id.clone(), "seller".to_string(), 300)
            .unwrap();

        // Insufficient funds: listing stays unsold, owner unchanged.
        assert!(svc
            .buy_nft(listing_id.clone(), "broke".to_string())
            .await
            .is_err());
        assert_eq!(svc.get_nft(nft_id.clone()).unwrap().owner, "seller");
        assert_eq!(svc.get_marketplace_listings().len(), 1);
        assert_eq!(state.get_balance("broke").await, Some(10));

        svc.buy_nft(listing_id, "buyer".to_string()).await.unwrap();
        assert_eq!(state.get_balance("buyer").await, Some(700));
        assert_eq!(state.get_balance("seller").await, Some(300));
        assert_eq!(svc.get_nft(nft_id).unwrap().owner, "buyer");
        assert!(svc.get_marketplace_listings().is_empty());
    }

    fn operator_addr() -> String {
        // Same operator set the bridge tests install (env is global).
        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let addr = crate::core::NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes());
        let key12 = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
        let addr12 = crate::core::NusaTxV1::address_from_pubkey(&key12.verifying_key().to_bytes());
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", addr, addr12));
        addr
    }

    #[tokio::test]
    async fn reward_player_requires_funded_rewards_escrow() {
        let operator = operator_addr();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance(&operator, 5_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".to_string(), "alice".to_string())
            .unwrap();

        // Non-operator reward attempt is rejected outright.
        assert!(svc
            .reward_player(
                "alice".to_string(),
                game_id.clone(),
                500,
                100,
                Some("alice")
            )
            .await
            .is_err());
        // Unfunded escrow: reward fails, no XP or earnings granted.
        assert!(svc
            .reward_player(
                "alice".to_string(),
                game_id.clone(),
                500,
                100,
                Some(&operator)
            )
            .await
            .is_err());
        let player = svc.get_player("alice".to_string()).unwrap();
        assert_eq!(player.total_earned, 0);
        assert_eq!(player.experience, 0);

        svc.fund_rewards(operator.clone(), 2_000, Some(&operator))
            .await
            .unwrap();
        assert_eq!(state.get_balance(&operator).await, Some(3_000));
        assert_eq!(state.get_balance(REWARDS_ESCROW).await, Some(2_000));

        svc.reward_player("alice".to_string(), game_id, 500, 100, Some(&operator))
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(500));
        assert_eq!(state.get_balance(REWARDS_ESCROW).await, Some(1_500));
        assert_eq!(
            svc.get_player("alice".to_string()).unwrap().total_earned,
            500
        );
    }

    #[tokio::test]
    async fn tournament_entry_fees_escrowed_and_prizes_capped() {
        let operator = operator_addr();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        state.set_balance("bob", 1_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".to_string(), "alice".to_string())
            .unwrap();
        svc.register_player("bob".to_string(), "bob".to_string())
            .unwrap();
        let tid = svc
            .create_tournament(game_id, "cup".to_string(), 10_000, 200, 8, Some("dev"))
            .unwrap();

        svc.join_tournament(tid.clone(), "alice".to_string())
            .await
            .unwrap();
        svc.join_tournament(tid.clone(), "bob".to_string())
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(800));
        assert_eq!(state.get_balance(&tournament_escrow(&tid)).await, Some(400));

        // Batch 25: prizes (300 + 300) exceeding the 400 collected
        // reject the whole completion (no silent partial cap), and
        // an unregistered/arbitrary winner is rejected outright.
        assert!(svc
            .complete_tournament(
                tid.clone(),
                vec![
                    TournamentWinner {
                        player: "alice".to_string(),
                        rank: 1,
                        prize: 300
                    },
                    TournamentWinner {
                        player: "bob".to_string(),
                        rank: 2,
                        prize: 300
                    },
                ],
                Some(&operator),
            )
            .await
            .is_err());
        assert!(svc
            .complete_tournament(
                tid.clone(),
                vec![TournamentWinner {
                    player: "mallory".to_string(),
                    rank: 1,
                    prize: 400
                }],
                Some(&operator),
            )
            .await
            .is_err());
        assert_eq!(state.get_balance(&tournament_escrow(&tid)).await, Some(400));
        // Within escrow + prize_pool: paid in full.
        svc.complete_tournament(
            tid.clone(),
            vec![
                TournamentWinner {
                    player: "alice".to_string(),
                    rank: 1,
                    prize: 300,
                },
                TournamentWinner {
                    player: "bob".to_string(),
                    rank: 2,
                    prize: 100,
                },
            ],
            Some(&operator),
        )
        .await
        .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(1_100));
        assert_eq!(state.get_balance("bob").await, Some(900));
        assert_eq!(state.get_balance(&tournament_escrow(&tid)).await, Some(0));

        // Cannot be completed (and paid) twice.
        assert!(svc
            .complete_tournament(
                tid,
                vec![TournamentWinner {
                    player: "alice".to_string(),
                    rank: 1,
                    prize: 1
                }],
                Some(&operator),
            )
            .await
            .is_err());
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip_and_full_replace() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".to_string(), "alice".to_string())
            .unwrap();
        let pool_id = svc
            .create_staking_pool(game_id.clone(), "TOK".to_string(), 50, Some("dev"))
            .unwrap();
        svc.stake(pool_id.clone(), "alice".to_string(), 400)
            .await
            .unwrap();

        let snap = svc.snapshot();
        assert_eq!(snap["v"], 1);
        assert_eq!(snap["staking_pools"][&pool_id]["total_staked"], 400);

        // Restore into a service with unrelated state: fully replaced.
        let other_state = Arc::new(WorldState::new_in_memory());
        // Batch 67: restore checks escrow coverage against the
        // ledger, so the receiving ledger must hold the staked
        // principal (restoring into an unfunded ledger is the
        // phantom-stake scenario now rejected).
        other_state
            .set_balance(&staking_principal_escrow(&pool_id), 400)
            .await;
        let (restored, _other_game) = service_with_game(other_state);
        restored
            .register_player("mallory".to_string(), "mallory".to_string())
            .unwrap();
        restored.restore(snap).await.unwrap();

        assert!(restored.get_player("mallory".to_string()).is_err());
        assert!(restored.get_player("alice".to_string()).is_ok());
        assert_eq!(restored.list_games().len(), 1);
        assert_eq!(restored.list_games()[0].game_id, game_id);
        assert_eq!(restored.get_stats()["total_players"], 1);

        // Bad version rejected, state untouched.
        assert!(restored.restore(serde_json::json!({"v": 2})).await.is_err());
        assert_eq!(restored.get_stats()["total_players"], 1);
    }

    #[tokio::test]
    async fn lootbox_future_block_hash_claim() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await; // phase 6: price charged
        let (svc, game_id) = service_with_game(state.clone());
        let box_id = svc
            .create_lootbox(game_id, "box".to_string(), 100, Some("dev"))
            .unwrap();
        let secret = "correct horse battery staple";
        let commitment = hex::encode(Sha256::digest(secret.as_bytes()));
        let pending = svc
            .open_lootbox(box_id, "alice".to_string(), Some(commitment))
            .await
            .unwrap();
        assert_eq!(pending.reveal_height, pending.purchase_height + 2);
        // Reveal block does not exist yet (only genesis): claim fails.
        assert!(svc
            .claim_lootbox(
                pending.purchase_id.clone(),
                "alice".to_string(),
                Some(secret.to_string()),
            )
            .await
            .is_err());
        // Insert blocks up to reveal height (in-memory chain).
        let mut prev = crate::core::state::genesis_block_hash();
        for h in 1..=pending.reveal_height {
            let hash = format!("0x{:064x}", h * 7919);
            state
                .insert_block(h as u128, &hash, &prev, 1_700_000_000 + h as i64, 0)
                .await
                .unwrap();
            prev = hash;
        }
        // Wrong secret / wrong player rejected.
        assert!(svc
            .claim_lootbox(
                pending.purchase_id.clone(),
                "alice".to_string(),
                Some("wrong".to_string()),
            )
            .await
            .is_err());
        assert!(svc
            .claim_lootbox(
                pending.purchase_id.clone(),
                "mallory".to_string(),
                Some(secret.to_string()),
            )
            .await
            .is_err());
        let rewards = svc
            .claim_lootbox(
                pending.purchase_id.clone(),
                "alice".to_string(),
                Some(secret.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(rewards.len(), 3);
        // Double claim rejected.
        assert!(svc
            .claim_lootbox(
                pending.purchase_id,
                "alice".to_string(),
                Some(secret.to_string())
            )
            .await
            .is_err());
    }

    /// Phase 6: price charged to prize pool, insufficient balance
    /// rejected cleanly, rarity prize paid from pool (capped).
    #[tokio::test]
    async fn lootbox_price_charged_and_prize_paid_from_pool() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        state.set_balance("broke", 50).await;
        let (svc, game_id) = service_with_game(state.clone());
        let box_id = svc
            .create_lootbox(game_id, "box".to_string(), 100, Some("dev"))
            .unwrap();
        let pool = lootbox_escrow(&box_id);

        let secret = "lootbox-secret-25";
        let commitment = hex::encode(Sha256::digest(secret.as_bytes()));
        // Batch 25: no commitment = rejected before any charge.
        assert!(svc
            .open_lootbox(box_id.clone(), "alice".to_string(), None)
            .await
            .is_err());
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        // Insufficient balance: rejected, nothing recorded/charged.
        assert!(svc
            .open_lootbox(
                box_id.clone(),
                "broke".to_string(),
                Some(commitment.clone())
            )
            .await
            .is_err());
        assert_eq!(state.get_balance("broke").await, Some(50));
        assert_eq!(state.get_balance(&pool).await, None);

        // Force Mythic-only weights via snapshot so prize is
        // deterministic: 3 items * 500% * 100 = 1500 due, pool has
        // only the 100 charged -> capped at 100.
        let mut snap = svc.snapshot();
        snap["lootboxes"][&box_id]["rarity_weights"] = serde_json::json!({
            "Common": 0, "Uncommon": 0, "Rare": 0,
            "Epic": 0, "Legendary": 0, "Mythic": 100
        });
        svc.restore(snap).await.unwrap();

        let pending = svc
            .open_lootbox(box_id.clone(), "alice".to_string(), Some(commitment))
            .await
            .unwrap();
        assert_eq!(pending.price_paid, 100);
        assert_eq!(state.get_balance("alice").await, Some(900));
        assert_eq!(state.get_balance(&pool).await, Some(100));

        // Reveal block, then claim: prize capped at pool balance.
        let mut prev = crate::core::state::genesis_block_hash();
        for h in 1..=pending.reveal_height {
            let hash = format!("0x{:064x}", h * 104729);
            state
                .insert_block(h as u128, &hash, &prev, 1_700_000_000 + h as i64, 0)
                .await
                .unwrap();
            prev = hash;
        }
        // Batch 25: claim without secret = no second draw.
        assert!(svc
            .claim_lootbox(pending.purchase_id.clone(), "alice".to_string(), None)
            .await
            .is_err());
        let rewards = svc
            .claim_lootbox(
                pending.purchase_id.clone(),
                "alice".to_string(),
                Some(secret.to_string()),
            )
            .await
            .unwrap();
        assert_eq!(rewards.len(), 3);
        let purchase = svc.lootbox_purchase(&pending.purchase_id).unwrap();
        assert_eq!(purchase.prize_paid, 100);
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        assert_eq!(state.get_balance(&pool).await, Some(0));
    }

    #[tokio::test]
    async fn c3_12_unstake_principal_isolation_reward_settlement_and_auth() {
        let operator = operator_addr();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 20_000).await;
        state.set_balance(&operator, 20_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".into(), "alice".into()).unwrap();

        // Unauthorized callers rejected on create_staking_pool / create_tournament / create_lootbox,
        // and APY > MAX_GAMEFI_APY rejected even for dev/operator.
        assert!(svc
            .create_staking_pool(game_id.clone(), "TOK".into(), 100, Some("attacker"))
            .is_err());
        assert!(svc
            .create_staking_pool(
                game_id.clone(),
                "TOK".into(),
                MAX_GAMEFI_APY + 1,
                Some("dev")
            )
            .is_err());
        assert!(svc
            .create_tournament(game_id.clone(), "cup".into(), 100, 10, 4, Some("attacker"))
            .is_err());
        assert!(svc
            .create_lootbox(game_id.clone(), "box".into(), 10, Some("attacker"))
            .is_err());

        // NFT upgrade checks ownership and charges the owner.
        state.set_balance("dev", mint_cost(&Rarity::Epic)).await;
        state.set_balance("alice", 20_000 + upgrade_cost(500)).await;
        let nft_id = svc
            .mint_game_nft(
                game_id.clone(),
                "weapon".into(),
                "blade".into(),
                Rarity::Epic,
                "alice".into(),
                Some("dev"),
            )
            .await
            .unwrap();
        assert_eq!(state.get_balance("dev").await, Some(0));
        assert_eq!(
            state.get_balance(&mint_escrow(&game_id)).await,
            Some(mint_cost(&Rarity::Epic))
        );
        assert!(svc
            .upgrade_nft(nft_id.clone(), 500, Some("attacker"))
            .await
            .is_err());
        assert!(svc.upgrade_nft(nft_id, 500, Some("alice")).await.is_ok());
        assert_eq!(state.get_balance("alice").await, Some(20_000));
        assert_eq!(
            state.get_balance(&upgrade_escrow(&game_id)).await,
            Some(upgrade_cost(500))
        );

        // Staking + unstake + pending reward preservation across top-up & unstake.
        let pool_id = svc
            .create_staking_pool(game_id, "TOK".into(), 100, Some("dev"))
            .unwrap();
        svc.stake(pool_id.clone(), "alice".into(), 10_000)
            .await
            .unwrap();
        svc.fund_staking_rewards(pool_id.clone(), operator.clone(), 10_000, Some(&operator))
            .await
            .unwrap();

        // Simulate 1 year elapsed -> 10_000 accrued.
        let mut snap = svc.snapshot();
        let one_year_ago = GameFiService::current_timestamp() - 365 * 24 * 3600;
        snap["staking_pools"][&pool_id]["stakers"]["alice"]["staked_at"] =
            serde_json::json!(one_year_ago as u64);
        svc.restore(snap).await.unwrap();

        // Top-up stake settles elapsed yield into pending_rewards before resetting staked_at.
        svc.stake(pool_id.clone(), "alice".into(), 2_000)
            .await
            .unwrap();
        // Unstake 12_000 returns full principal from principal escrow without failing on reward escrow.
        svc.unstake(pool_id.clone(), "alice".into(), 12_000)
            .await
            .unwrap();
        assert_eq!(
            state.get_balance(&staking_principal_escrow(&pool_id)).await,
            Some(0)
        );
        assert_eq!(state.get_balance("alice").await, Some(20_000));

        // Claiming afterward STILL pays the settled 10_000 pending rewards from reward escrow!
        let claimed = svc
            .claim_staking_rewards(pool_id.clone(), "alice".into())
            .await
            .unwrap();
        assert_eq!(claimed, 10_000);
        assert_eq!(
            state.get_balance(&staking_reward_escrow(&pool_id)).await,
            Some(0)
        );
        assert_eq!(state.get_balance("alice").await, Some(30_000));
    }

    /// Batch 25: Mythic mint needs developer/operator + cost;
    /// tournament escrow cannot go to operator/developer/arbitrary.
    #[tokio::test]
    async fn batch25_mythic_mint_authorized_and_paid() {
        let operator = operator_addr();
        let state = Arc::new(WorldState::new_in_memory());
        let (svc, game_id) = service_with_game(state.clone());
        svc.register_player("alice".into(), "alice".into()).unwrap();
        // Random caller, even funded, cannot mint Mythic.
        state
            .set_balance("mallory", mint_cost(&Rarity::Mythic))
            .await;
        assert!(svc
            .mint_game_nft(
                game_id.clone(),
                "weapon".into(),
                "godblade".into(),
                Rarity::Mythic,
                "mallory".into(),
                Some("mallory"),
            )
            .await
            .is_err());
        // Developer without the 100 ZRAX cost mints nothing.
        assert!(svc
            .mint_game_nft(
                game_id.clone(),
                "weapon".into(),
                "godblade".into(),
                Rarity::Mythic,
                "alice".into(),
                Some("dev"),
            )
            .await
            .is_err());
        assert!(svc.list_player_nfts("alice".into()).is_empty());
        // Nonexistent game rejected even for operator.
        state
            .set_balance(&operator, mint_cost(&Rarity::Mythic))
            .await;
        assert!(svc
            .mint_game_nft(
                "game_404".into(),
                "weapon".into(),
                "x".into(),
                Rarity::Mythic,
                "alice".into(),
                Some(&operator),
            )
            .await
            .is_err());
        // Funded developer mints; cost lands in mint escrow, owner
        // is not debited.
        state.set_balance("dev", mint_cost(&Rarity::Mythic)).await;
        let nft_id = svc
            .mint_game_nft(
                game_id.clone(),
                "weapon".into(),
                "godblade".into(),
                Rarity::Mythic,
                "alice".into(),
                Some("dev"),
            )
            .await
            .unwrap();
        assert_eq!(svc.get_nft(nft_id).unwrap().owner, "alice");
        assert_eq!(state.get_balance("dev").await, Some(0));
        assert_eq!(
            state.get_balance(&mint_escrow(&game_id)).await,
            Some(mint_cost(&Rarity::Mythic))
        );
        assert_eq!(state.get_balance("alice").await, None);
        // Upgrade without funds fails and grants no XP.
        let nft_id = svc.list_player_nfts("alice".into())[0].token_id.clone();
        assert!(svc
            .upgrade_nft(nft_id.clone(), 500, Some("alice"))
            .await
            .is_err());
        assert_eq!(svc.get_nft(nft_id).unwrap().experience, 0);

        // Tournament: operator/developer cannot be winners even if
        // registered; total above prize_pool rejected.
        state.set_balance("alice", 1_000).await;
        state.set_balance(&operator, 1_000).await;
        let tid = svc
            .create_tournament(game_id, "cup".into(), 500, 100, 8, Some("dev"))
            .unwrap();
        svc.join_tournament(tid.clone(), "alice".into())
            .await
            .unwrap();
        svc.join_tournament(tid.clone(), operator.clone())
            .await
            .unwrap();
        assert!(svc
            .complete_tournament(
                tid.clone(),
                vec![TournamentWinner {
                    player: operator.clone(),
                    rank: 1,
                    prize: 200
                }],
                Some(&operator),
            )
            .await
            .is_err());
        assert!(svc
            .complete_tournament(
                tid.clone(),
                vec![TournamentWinner {
                    player: "alice".into(),
                    rank: 1,
                    prize: 501
                }],
                Some(&operator),
            )
            .await
            .is_err());
        svc.complete_tournament(
            tid,
            vec![TournamentWinner {
                player: "alice".into(),
                rank: 1,
                prize: 200,
            }],
            Some(&operator),
        )
        .await
        .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(1_100));
    }

    #[tokio::test]
    async fn batch56_id_never_overwrites_after_gapped_restore() {
        let state = Arc::new(WorldState::new_in_memory());
        let svc = GameFiService::new(state.clone());
        let g1 = svc
            .launch_game(
                "A".into(),
                "dev".into(),
                "AAA".into(),
                "d".into(),
                "rpg".into(),
            )
            .unwrap();
        let g2 = svc
            .launch_game(
                "B".into(),
                "dev".into(),
                "BBB".into(),
                "d".into(),
                "rpg".into(),
            )
            .unwrap();
        assert_eq!((g1.as_str(), g2.as_str()), ("game_1", "game_2"));
        // Gapped snapshot: only game_2 survives, counter reset.
        let mut snap = svc.snapshot();
        snap["games"].as_object_mut().unwrap().remove("game_1");
        snap["total_games"] = serde_json::Value::from(0);
        let svc2 = GameFiService::new(state.clone());
        svc2.restore(snap).await.unwrap();
        let g3 = svc2
            .launch_game(
                "C".into(),
                "dev".into(),
                "CCC".into(),
                "d".into(),
                "rpg".into(),
            )
            .unwrap();
        assert_ne!(g3, "game_2", "must not overwrite restored game_2");
        assert_eq!(svc2.get_game("game_2".into()).unwrap().name, "B");
        // Key/id mismatch rejected, live state unchanged.
        let mut bad = svc2.snapshot();
        let game = bad["games"]["game_2"].clone();
        bad["games"]
            .as_object_mut()
            .unwrap()
            .insert("game_99".into(), game);
        assert!(svc2.restore(bad).await.is_err());
        assert_eq!(svc2.get_game("game_2".into()).unwrap().name, "B");
        assert!(svc2.get_game("game_99".into()).is_err());
    }

    #[tokio::test]
    async fn batch67_restore_rejects_phantom_escrow_obligations() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 10_000).await;
        state.set_balance("bob", 10_000).await;
        let (svc, game_id) = service_with_game(state.clone());
        let pool_id = svc
            .create_staking_pool(game_id.clone(), "TOK".into(), 50, Some("dev"))
            .unwrap();
        svc.stake(pool_id.clone(), "alice".into(), 400)
            .await
            .unwrap();
        let tid = svc
            .create_tournament(game_id.clone(), "cup".into(), 10_000, 200, 8, Some("dev"))
            .unwrap();
        svc.join_tournament(tid.clone(), "alice".into())
            .await
            .unwrap();
        svc.join_tournament(tid.clone(), "bob".into())
            .await
            .unwrap();
        let box_id = svc
            .create_lootbox(game_id.clone(), "box".into(), 100, Some("dev"))
            .unwrap();
        let commitment = hex::encode(Sha256::digest(b"batch67-secret"));
        svc.open_lootbox(box_id.clone(), "alice".into(), Some(commitment))
            .await
            .unwrap();
        let snap = svc.snapshot();

        // Valid snapshot restores against the same ledger.
        let svc2 = GameFiService::new(state.clone());
        svc2.restore(snap.clone()).await.unwrap();

        // Phantom stake: inflate total_staked + staker amount
        // beyond principal escrow.
        let mut bad = snap.clone();
        bad["staking_pools"][&pool_id]["total_staked"] = serde_json::json!(401);
        bad["staking_pools"][&pool_id]["stakers"]["alice"]["amount"] = serde_json::json!(401);
        assert!(svc2.restore(bad).await.is_err());
        // total_staked != sum of stakers.
        let mut bad = snap.clone();
        bad["staking_pools"][&pool_id]["total_staked"] = serde_json::json!(399);
        assert!(svc2.restore(bad).await.is_err());
        // Phantom entrant: third entrant without escrowed fee.
        let mut bad = snap.clone();
        bad["tournaments"][&tid]["registered_players"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("mallory"));
        assert!(svc2.restore(bad).await.is_err());
        // Duplicate entrant.
        let mut bad = snap.clone();
        bad["tournaments"][&tid]["registered_players"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("alice"));
        assert!(svc2.restore(bad).await.is_err());
        // Phantom lootbox purchase price beyond pool.
        let mut bad = snap.clone();
        let pid = bad["pending_lootboxes"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        bad["pending_lootboxes"][&pid]["price_paid"] = serde_json::json!(101);
        assert!(svc2.restore(bad).await.is_err());
        // Reveal height tamper.
        let mut bad = snap.clone();
        bad["pending_lootboxes"][&pid]["reveal_height"] = serde_json::json!(99);
        assert!(svc2.restore(bad).await.is_err());
        // Live state untouched by every rejected restore, and the
        // valid snapshot still restores + unstake pays principal.
        svc2.restore(snap).await.unwrap();
        svc2.unstake(pool_id.clone(), "alice".into(), 400)
            .await
            .unwrap();
        assert_eq!(
            state.get_balance(&staking_principal_escrow(&pool_id)).await,
            Some(0)
        );
    }
}
