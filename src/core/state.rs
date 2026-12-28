#![allow(dead_code)]

use bigdecimal::BigDecimal;
use num_traits::ToPrimitive;
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgArguments, PgPoolOptions, PgQueryResult, PgRow};
use sqlx::FromRow;
use sqlx::{PgConnection, PgPool, Postgres, Row};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const DEFAULT_LIVENESS_WINDOW_BLOCKS: u64 = 100;
pub const DEFAULT_LIVENESS_MAX_MISSED_PCT: u64 = 50;
pub const DEFAULT_UNJAIL_COOLDOWN_BLOCKS: u64 = 50;

pub fn resolve_liveness_window_blocks(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(1_000_000))
        .unwrap_or(DEFAULT_LIVENESS_WINDOW_BLOCKS)
}
pub fn liveness_window_blocks() -> u64 {
    resolve_liveness_window_blocks(std::env::var("LIVENESS_WINDOW_BLOCKS").ok().as_deref())
}
pub fn resolve_liveness_max_missed_pct(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(1, 99))
        .unwrap_or(DEFAULT_LIVENESS_MAX_MISSED_PCT)
}
pub fn liveness_max_missed_pct() -> u64 {
    resolve_liveness_max_missed_pct(std::env::var("LIVENESS_MAX_MISSED_PCT").ok().as_deref())
}
pub fn resolve_receipt_retention_blocks(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .map(|v| v.clamp(0, 1_000_000))
        .unwrap_or(0)
}

/// prev_hash of the genesis block (height 0).
/// Batch 34: committed state-hash scheme identifier, bound
/// into the Merkle tree (scheme leaf) and the consensus
/// `config_hash`. Changing it is a coordinated-upgrade
/// break: old nodes mismatch at handshake, fail-closed.
pub const STATE_HASH_SCHEME: &str = "merkle-v2-consensus-auth-nonces";
pub const STATE_SNAPSHOT_VERSION: u32 = 3;

// Namespaces are persisted in the existing nonce store. Unprefixed legacy
// rows have ambiguous provenance and are retained only as local replay
// history, never imported or committed as finalized consensus state.
const CONSENSUS_AUTH_NONCE_PREFIX: &str = "consensus-auth-v2/";
const LOCAL_AUTH_NONCE_PREFIX: &str = "local-auth-v2/";
const AUTH_NONCE_SCHEMA_KEY: &str = "system:auth-nonce-schema";

fn consensus_nonce_address(address: &str) -> String {
    format!("{CONSENSUS_AUTH_NONCE_PREFIX}{address}")
}

fn local_nonce_address(address: &str) -> String {
    format!("{LOCAL_AUTH_NONCE_PREFIX}{address}")
}

fn consensus_nonce_signer(address: &str) -> Option<&str> {
    address.strip_prefix(CONSENSUS_AUTH_NONCE_PREFIX)
}

pub const GENESIS_PREV_HASH: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Deterministic hash of the genesis block. Every fresh chain starts with
/// this block at height 0 so the first produced block is height 1 and its
/// prev_hash points here instead of a placeholder like "0x0".
pub fn genesis_block_hash() -> String {
    // Phase 3: chain identity override for private/test chains
    // (NUSA_GENESIS_HASH=0x...). Peers with a different genesis hash are
    // rejected in the P2P handshake. Unset = canonical genesis below.
    if let Ok(h) = std::env::var("NUSA_GENESIS_HASH") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            return h;
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-chain genesis block v1");
    format!("0x{:x}", hasher.finalize())
}

// ===== Canonical Zarax Tokenomics & Sustainable UBI Constants =====
pub const NUSA_DECIMALS: u8 = 12;
pub const NUSA_UNIT: u128 = 1_000_000_000_000;
/// Hard cap decided by Zahran on 21 Dec 2026: total ZRAX supply
/// stays 19,000,000 (the floated 5,000,000 cap and 1,000,000
/// Satoshi-wallet burn were NOT adopted). Enforced on every native
/// mint path via `total_minted <= MAX_SUPPLY` (gate 4).
pub const MAX_SUPPLY: u128 = 19_000_000 * NUSA_UNIT;
pub const DEV_FUND_ACCOUNT: &str = "system:dev-fund";
pub const FOUNDER_VESTING_ACCOUNT: &str = "system:founder-vesting";
pub const COMMUNITY_AIRDROP_ACCOUNT: &str = "system:community-airdrop";
pub const UBI_POOL_ACCOUNT: &str = "system:ubi-pool";
pub const TREASURY_ACCOUNT: &str = "system:treasury";
/// Batch 66 — allocation LOCKED by Founder Zahran (22 Dec 2026):
/// cap 19,000,000 = dev fund 2,000,000 + Founder 1,000,000 +
/// public emission 14,000,000. No other genesis bucket exists;
/// extra `GENESIS_ALLOCATIONS`/faucet mints in production would
/// eat the public-emission bucket and are refused/forced off
/// (see `main.rs` / faucet gate), so the four buckets sum to
/// the cap exactly.
pub const DEV_FUND_GENESIS_ALLOCATION: u128 = 2_000_000 * NUSA_UNIT;
pub const FOUNDER_GENESIS_ALLOCATION: u128 = 1_000_000 * NUSA_UNIT;
pub const GENESIS_ALLOCATION_TOTAL: u128 =
    DEV_FUND_GENESIS_ALLOCATION + FOUNDER_GENESIS_ALLOCATION + COMMUNITY_AIRDROP_ALLOCATION;
pub const COMMUNITY_AIRDROP_ALLOCATION: u128 = 2_000_000 * NUSA_UNIT;
pub const PUBLIC_EMISSION_ALLOCATION: u128 = 14_000_000 * NUSA_UNIT;
/// Safe-default vesting for BOTH genesis buckets (recorded
/// default, adjustable by Founder before genesis — changing it
/// is a coordinated upgrade via `config_hash`): 6-month cliff
/// (nothing releasable), then 24 equal monthly releases
/// (months 7..=30), fully vested at month 30. Releases require
/// multisig co-signatures (see `core::auth` vesting multisig);
/// unconfigured multisig/Founder address fails closed in
/// production and no release is possible without it anywhere.
pub const VESTING_CLIFF_MONTHS: u64 = 6;
pub const VESTING_RELEASE_MONTHS: u64 = 24;
pub const VESTING_MONTH_SECS: i64 = 30 * 86_400;
/// Batch 71 — emission retune option A, LOCKED by Founder
/// Zahran (22 Dec 2026): BFT validators are the ONLY emission
/// path; the PoW miner is disabled fail-closed (see
/// `consensus::miner`). Initial reward 5 ZRAX, halving every
/// 1,400,000 blocks, canonical block time 12s (production
/// floor in `consensus::p2p`). Era 0 emits 5 x 1.4M = 7M;
/// the geometric series sums to exactly the 14M public
/// bucket, so the cap never truncates a scheduled reward:
/// genesis 5M + scheduled emission 14M = MAX_SUPPLY 19M.
pub const INITIAL_BLOCK_REWARD: u128 = 5 * NUSA_UNIT;
pub const HALVING_INTERVAL_BLOCKS: u64 = 1_400_000;
/// Canonical block time (seconds) for the emission schedule:
/// one era = 1.4M x 12s = 194.4 days (~0.53 years).
pub const BLOCK_TIME_SECS: i64 = 12;
/// Emission scheme identifier, bound into the consensus
/// `config_hash`: a pre-batch-71 node (50 ZRAX / 190k era /
/// PoW miner mint path) computes a different hash and is
/// rejected at handshake, fail-closed.
pub const EMISSION_SCHEME: &str =
    "bft-only-v2:reward-5-halving-1400000-blocktime-12s-community-2m-public-14m";
/// PoW mining mint path: permanently disabled by Founder
/// decision (batch 71). Kept as a named constant so the
/// config hash, supply summary and docs all state it
/// explicitly instead of the miner silently disappearing.
pub const POW_MINING_ENABLED: bool = false;
/// Number of emission eras (0..=62). Era 62's ideal total is
/// 1 base unit; after it the schedule pays exactly 0.
pub const EMISSION_ERAS: u64 = 63;
/// Last height that pays a (dust) reward: 63 x 1,400,000.
pub const LAST_EMISSION_HEIGHT: u64 = EMISSION_ERAS * HALVING_INTERVAL_BLOCKS;
/// Final-block sweep (base units): per-era totals are
/// `floor(era_ideal)` (see `block_reward_for_height`), which
/// leaves 26 base units of the 14M bucket unscheduled; they
/// are paid on the final emission block so scheduled public
/// emission totals EXACTLY 14,000,000 ZRAX, no more, no less.
pub const FINAL_EMISSION_SWEEP_UNITS: u128 = 26;
pub const DEFLATION_THRESHOLD_SUPPLY: u128 = 9_500_000 * NUSA_UNIT;
pub const BLOCK_REWARD_UBI_PCT: u128 = 2;
pub const TX_FEE_UBI_PCT: u128 = 30;
pub const TX_FEE_BURN_PCT_DEFLATION: u128 = 50;
pub const CONTRACT_DEPLOY_UBI_PCT: u128 = 1;
/// Batch 72 — dynamic UBI (Founder direction 22 Dec 2026):
/// the daily claim is an equal split of the pool across
/// operator-verified claimants, capped at 5 ZRAX. The amount
/// is fixed at the first successful claim of each UTC day
/// (`pool_balance / verified_count`, floored, capped) so every
/// claimant that day receives exactly the same amount; more
/// verified claimants => a smaller share, never new minting
/// (claims debit the pool escrow only, cap 19M untouched).
/// Below the 0.01 ZRAX floor a claim is refused rather than
/// paying dust. Operator-manual verification remains the
/// default admission path (batch 23); a real provider
/// (World ID/Gitcoin) is still a Founder decision.
pub const UBI_CLAIM_AMOUNT: u128 = 5 * NUSA_UNIT;
pub const UBI_MIN_CLAIM_AMOUNT: u128 = NUSA_UNIT / 100;
pub const UBI_SCHEME: &str = "dynamic-daily-equal-split-v1:cap-5-min-0.01-operator-verify";
pub const UBI_COOLDOWN_SECS: i64 = 86_400;

/// Equal-split daily UBI amount for a pool balance and a
/// verified-claimant count. Pure and deterministic: every
/// validator computing it from the same replicated state
/// gets the same amount.
pub fn ubi_daily_amount(pool_balance: u128, verified_count: usize) -> u128 {
    if verified_count == 0 {
        return 0;
    }
    (pool_balance / verified_count as u128).min(UBI_CLAIM_AMOUNT)
}
pub const TOKENOMICS_STATE_KEY: &str = "system:tokenomics";
pub const UBI_STATE_KEY: &str = "system:ubi";
/// `module_state` key for the local-only `/v1/wasm` host storage
/// (batch 16). That route is excluded from replication, so its
/// row is node-local and MUST stay out of `module_state_hash` —
/// otherwise a local contract write would look like
/// replicated-state divergence to other validators (same reason
/// local auth nonces are excluded).
pub const WASM_STORAGE_STATE_KEY: &str = "wasm-storage";
/// `module_state` key for the `/wasm` registry (bytecode +
/// commitment + host storage). Batch 19: `wasm/deploy` and
/// `wasm/execute` are replicated module ops, so this row IS
/// replicated state and is bound into `module_state_hash` like
/// every other module snapshot. Legacy registries written by
/// pre-batch-19 local deploys still load, but validators must
/// start from an identical registry (state-sync snapshot) or
/// the prev-state-hash check will — correctly — flag the
/// divergence instead of silently forking contract state.
pub const WASM_RPC_REGISTRY_STATE_KEY: &str = "wasm-rpc-registry";
/// `module_state` key for replicated EVM state (batch 73):
/// contract accounts (nonce/code/storage) + EVM receipts/logs.
/// Bound into `module_state_hash` / the Merkle root like every
/// other replicated module snapshot; balances stay in the
/// native accounts table (authoritative, supply-accounted).
pub const EVM_STATE_KEY: &str = "evm-state-v1";
/// Batch 74: EVM execution scheme, bound into the consensus
/// `config_hash`. Pairing (EIP-197) and BLAKE2f now execute,
/// gas follows the Cancun-era schedule with SSTORE refunds,
/// and KZG/BLS12-381 precompiles fail closed — a pre-batch-74
/// node would compute different receipts/state for the same
/// EVM transaction, so it is rejected at handshake instead of
/// diverging. (Batch 73's EVM was never bound; this also
/// separates pre-73 nodes.)
pub const EVM_SCHEME: &str =
    "evm-v4:zarax-zrax-zraxd-identity-pairing-eip197-blake2f-cancun-gas-sstore-refunds-warm-cold-eip2929-intrinsic-gas-access-list-eip2930-kzg-bls-fail-closed";
/// Batch 78: generic module-state storage format, bound into
/// the consensus `config_hash`. EVM contract accounts persist
/// as per-account module-state rows (plus one receipts row and
/// a small format marker); other modules still persist one
/// canonical JSON value each. This changes the Merkle leaf
/// set and therefore the state-root format versus batch 76/77,
/// so old nodes are rejected at handshake instead of diverging
/// silently. A legacy batch-73..77 EVM blob migrates to rows
/// deterministically on the first EVM save under this format.
///
/// Batch 81 (v4): every remaining replicated non-EVM module
/// (token, marketplace, dex, lending, stablecoin, bridge,
/// oracle, rollups, gamefi, shielded, private-contracts,
/// wasm-rpc-registry, validator delegations, system UBI and
/// tokenomics) persists as per-entity rows
/// (`module-row-v4:<module>:<path…>`, see `core::module_rows`)
/// instead of one whole-module JSON blob. The leaf set
/// changes versus batch 80, so pre-81 nodes are rejected at
/// handshake instead of diverging; a legacy blob migrates
/// deterministically to rows on the first save under this
/// format (boot persist for the RPC modules). Local-only
/// `wasm-storage` remains a blob (excluded from the hash).
pub const MODULE_STATE_FORMAT: &str =
    "module-state-v4:evm-per-account-rows-receipt-per-tx-rows-non-evm-per-entity-rows-legacy-migrates-on-first-save";
/// Batch 76: stake delegation scheme, bound into `config_hash`.
pub const DELEGATION_SCHEME: &str = "delegation-v1:pro-rata-reward-slash-unbonding-no-commission";
/// Replicated delegation records (batch 76). Batch 81: this
/// key is the legacy blob key; records now persist as
/// per-delegation rows under `module-row-v4:` (see
/// `core::module_rows`), bound into
/// `module_state_hash`/Merkle root and snapshot/restore with
/// the rest of replicated state.
pub const DELEGATIONS_STATE_KEY: &str = "validator-delegations-v1";
pub const LOCAL_ONLY_MODULE_STATE_KEYS: &[&str] = &[WASM_STORAGE_STATE_KEY];

/// Batch 23: UBI self-verification is OFF by default. A claimant
/// supplying an invented `proof_id` (any string >= 6 chars labelled
/// worldid/gitcoin) is NOT verification — no external provider is
/// checked anywhere in this codebase, and the choice of a real
/// provider (World ID / Gitcoin Passport / operator registry) is
/// still pending Zahran's decision. Until then the only path into
/// the verified registry is operator verification (`/ubi/verify`,
/// operator role + signer binding), so `UBI_REQUIRE_OPERATOR_VERIFY`
/// defaults to true. Only an explicit `false` re-enables the legacy
/// self-verify path, and only outside production
/// (`NUSA_NETWORK=mainnet|testnet` or `NUSA_PRODUCTION=true|1`
/// clamp it back to true, mirroring the batch-22 stake/block-time
/// production floors). Bound into the consensus config hash.
pub fn resolve_ubi_require_operator_verify(raw: Option<&str>, production: bool) -> bool {
    if production {
        return true;
    }
    !matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("false")
    )
}

/// Whether this process runs with a production marker (same
/// definition as the batch-22 floors).
pub fn production_env() -> bool {
    std::env::var("NUSA_NETWORK")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
        })
        .unwrap_or(false)
        || std::env::var("NUSA_PRODUCTION")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false)
}

/// Effective `UBI_REQUIRE_OPERATOR_VERIFY` for this process.
pub fn ubi_require_operator_verify() -> bool {
    resolve_ubi_require_operator_verify(
        std::env::var("UBI_REQUIRE_OPERATOR_VERIFY").ok().as_deref(),
        production_env(),
    )
}

/// Overflow-safe percentage `(amount * pct) / 100`.
pub fn pct_of(amount: u128, pct: u128) -> u128 {
    (amount / 100)
        .saturating_mul(pct)
        .saturating_add((amount % 100).saturating_mul(pct) / 100)
}

/// Deterministic halving schedule (batch 71, option A):
/// 5 ZRAX for heights 1..=1,400,000, halving every
/// 1,400,000 blocks, 0 at height 0 and after
/// `LAST_EMISSION_HEIGHT`.
///
/// Exactness: a plain `INITIAL >> era` shift truncates from
/// era 13 (5e12 base units is only divisible by 2^12) and
/// would strand base units of the 14M bucket.
/// Instead each block pays the difference of floored
/// cumulative era emission,
/// `floor((t+1)*INITIAL/2^era) - floor(t*INITIAL/2^era)`
/// (t = 0-based index inside the era), so:
/// - eras 0..=12 pay the constant `INITIAL >> era` exactly
///   (5, 2.5, 1.25, ... ZRAX);
/// - later eras pay floor/ceil of the ideal per-block
///   reward, differing by at most 1 base unit, and each era
///   total is exactly `floor(1,400,000*INITIAL/2^era)`;
/// - era totals sum to 14M ZRAX minus 26 base units, paid
///   as `FINAL_EMISSION_SWEEP_UNITS` on the last emission
///   block. Scheduled total == PUBLIC_EMISSION_ALLOCATION
///   exactly; the MAX_SUPPLY cap therefore never truncates
///   a scheduled reward on a chain whose only mints are the
///   genesis buckets + this schedule (production).
pub fn block_reward_for_height(height: u64) -> u128 {
    if height == 0 || height > LAST_EMISSION_HEIGHT {
        return 0;
    }
    let era = (height - 1) / HALVING_INTERVAL_BLOCKS;
    let t = ((height - 1) % HALVING_INTERVAL_BLOCKS) as u128;
    // (t+1) <= 1.4M and INITIAL = 5e12, so the product is
    // <= 7e18: no u128 overflow for any era.
    let cumulative = |blocks: u128| (blocks * INITIAL_BLOCK_REWARD) >> era;
    let mut reward = cumulative(t + 1) - cumulative(t);
    if height == LAST_EMISSION_HEIGHT {
        reward += FINAL_EMISSION_SWEEP_UNITS;
    }
    reward
}

/// Scheduled emission total of one era (base units),
/// including the final sweep in the last era. Sum over
/// eras 0..EMISSION_ERAS == PUBLIC_EMISSION_ALLOCATION.
pub fn public_emission_era_total(era: u64) -> u128 {
    if era >= EMISSION_ERAS {
        return 0;
    }
    let total = ((HALVING_INTERVAL_BLOCKS as u128) * INITIAL_BLOCK_REWARD) >> era;
    if era == EMISSION_ERAS - 1 {
        total + FINAL_EMISSION_SWEEP_UNITS
    } else {
        total
    }
}

/// Total scheduled public emission (base units): exactly
/// `PUBLIC_EMISSION_ALLOCATION` (14,000,000 ZRAX).
pub fn scheduled_public_emission_total() -> u128 {
    (0..EMISSION_ERAS).map(public_emission_era_total).sum()
}

/// Block reward capped so `total_minted` never exceeds `MAX_SUPPLY` (19,000,000 ZRAX).
pub fn capped_block_reward(height: u64, total_minted: u128) -> u128 {
    block_reward_for_height(height).min(MAX_SUPPLY.saturating_sub(total_minted))
}

/// Split block reward: `(98% validator, 2% system:ubi-pool)`.
pub fn split_block_reward(reward: u128) -> (u128, u128) {
    let ubi = pct_of(reward, BLOCK_REWARD_UBI_PCT);
    (reward.saturating_sub(ubi), ubi)
}

/// Split transaction gas fee:
/// - Before 50% supply (`< 9,500,000 ZRAX` minted): `(70% validator, 30% UBI, 0% burn)`
/// - At/after 50% supply (`>= 9,500,000 ZRAX` minted): `(20% validator, 30% UBI, 50% burn)`
pub fn split_tx_fee(fee: u128, total_minted: u128) -> (u128, u128, u128) {
    let ubi = pct_of(fee, TX_FEE_UBI_PCT);
    if total_minted >= DEFLATION_THRESHOLD_SUPPLY {
        let burn = pct_of(fee, TX_FEE_BURN_PCT_DEFLATION);
        let validator = fee.saturating_sub(ubi).saturating_sub(burn);
        (validator, ubi, burn)
    } else {
        (fee.saturating_sub(ubi), ubi, 0)
    }
}

/// 1% of smart contract deployment fee goes to `system:ubi-pool`.
pub fn contract_deploy_ubi_fee(deploy_fee: u128) -> u128 {
    pct_of(deploy_fee, CONTRACT_DEPLOY_UBI_PCT)
}

/// Cumulative vested amount of a genesis bucket at `now_ts`:
/// 0 through the 6-month cliff, then `allocation * k / 24`
/// after k monthly releases (k = months elapsed - cliff,
/// capped at 24), exact full allocation from month 30.
/// `genesis_ts <= 0` (genesis not started) vests nothing.
pub fn vesting_vested_amount(allocation: u128, genesis_ts: i64, now_ts: i64) -> u128 {
    if genesis_ts <= 0 || now_ts <= genesis_ts {
        return 0;
    }
    let months = ((now_ts - genesis_ts) / VESTING_MONTH_SECS) as u64;
    if months <= VESTING_CLIFF_MONTHS {
        return 0;
    }
    let releases = (months - VESTING_CLIFF_MONTHS).min(VESTING_RELEASE_MONTHS);
    // allocation <= 2M * 1e12, releases <= 24: product fits u128
    // with huge headroom; checked anyway, fail to 0 never happens
    // for the canonical allocations.
    allocation
        .checked_mul(releases as u128)
        .map(|v| v / VESTING_RELEASE_MONTHS as u128)
        .unwrap_or(0)
}

/// `(releasable_now, locked_balance, vested_total)` for a bucket
/// whose account holds `balance` and from which `released`
/// cumulative units already left via multisig releases.
/// Releasable never exceeds the actual balance (a tampered /
/// drained account cannot release phantom units).
pub fn allocation_vesting(
    allocation: u128,
    genesis_ts: i64,
    now_ts: i64,
    balance: u128,
    released: u128,
) -> (u128, u128, u128) {
    let vested = vesting_vested_amount(allocation, genesis_ts, now_ts);
    let releasable = vested.saturating_sub(released).min(balance);
    (releasable, balance.saturating_sub(releasable), vested)
}

/// Supply accounting (gate 4): ONE invariant for every native-unit
/// creation path — `total_minted <= MAX_SUPPLY` (19M, unchanged) and
/// every credited unit is counted exactly once in `total_minted`:
/// genesis buckets dev 2M + Founder 1M (in `Default`), `GENESIS_ALLOCATIONS`
/// (`apply_genesis_allocation`, marker map below; refused in
/// production), BFT validator block rewards
/// (`apply_block_economics`, capped — the ONLY production
/// emission path since batch 71; the PoW miner mint path is
/// disabled fail-closed) and the dev-only faucet
/// (`mint_with_cap`, strict reject over cap; forced off in
/// production/mainnet/testnet). Everything
/// else that credits a native balance is a transfer of already-minted
/// units (UBI claim = pool debit, bridge/rollup/gamefi/governance/
/// shielded = escrow debit, tx-fee validator/UBI shares = re-credit of
/// the sender-debited fee, slashing = stake -> treasury) and must NOT
/// touch `total_minted`. Fee burn (post-50% supply) is the only burn:
/// the burned share is debited from the sender and credited nowhere,
/// counted in `total_burned`, so `total_supply = minted - burned`.
/// Raw `add_balance`/`create_account`/`set_balance` remain unaccounted
/// primitives for tests/bench/snapshot-restore only — production
/// credit paths must go through the accounted helpers above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenomicsState {
    pub genesis_timestamp: i64,
    pub total_minted: u128,
    /// Genesis allocations already counted into `total_minted`,
    /// address -> amount. Marker makes restart re-application a
    /// no-op (no double-count, no re-credit) and lets a legacy chain
    /// whose allocations were credited unaccounted be backfilled into
    /// `total_minted` exactly once (counted, not re-credited).
    pub genesis_allocations: BTreeMap<String, u128>,
    pub total_burned: u128,
    pub total_block_rewards: u128,
    pub total_ubi_funded: u128,
    pub total_validator_fees: u128,
    pub last_reward_height: u64,
    /// Batch 66: cumulative multisig-released units per genesis
    /// bucket + spent release ids (approval replay guard: the
    /// same co-signatures resubmitted by another submitter with
    /// a fresh op nonce still cannot release twice).
    pub dev_fund_released: u128,
    pub founder_released: u128,
    pub community_released: u128,
    pub vesting_release_ids: std::collections::BTreeSet<String>,
}

impl Default for TokenomicsState {
    fn default() -> Self {
        Self {
            genesis_timestamp: 0,
            total_minted: GENESIS_ALLOCATION_TOTAL,
            genesis_allocations: BTreeMap::new(),
            total_burned: 0,
            total_block_rewards: 0,
            total_ubi_funded: 0,
            total_validator_fees: 0,
            last_reward_height: 0,
            dev_fund_released: 0,
            founder_released: 0,
            community_released: 0,
            vesting_release_ids: std::collections::BTreeSet::new(),
        }
    }
}

impl TokenomicsState {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "v": 1,
            "genesis_timestamp": self.genesis_timestamp,
            "total_minted": self.total_minted.to_string(),
            "genesis_allocations": self.genesis_allocations.iter()
                .map(|(a, v)| (a.clone(), serde_json::Value::String(v.to_string())))
                .collect::<serde_json::Map<String, serde_json::Value>>(),
            "total_burned": self.total_burned.to_string(),
            "total_block_rewards": self.total_block_rewards.to_string(),
            "total_ubi_funded": self.total_ubi_funded.to_string(),
            "total_validator_fees": self.total_validator_fees.to_string(),
            "last_reward_height": self.last_reward_height,
            "dev_fund_released": self.dev_fund_released.to_string(),
            "founder_released": self.founder_released.to_string(),
            "community_released": self.community_released.to_string(),
            "vesting_release_ids": self.vesting_release_ids.iter().collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &serde_json::Value) -> Result<Self, String> {
        let parse_u128 = |key: &str, default_val: u128| -> Result<u128, String> {
            match v.get(key) {
                Some(serde_json::Value::String(s)) => s
                    .parse::<u128>()
                    .map_err(|_| format!("invalid tokenomics field {}", key)),
                Some(serde_json::Value::Number(n)) => n
                    .as_u64()
                    .map(|x| x as u128)
                    .ok_or_else(|| format!("invalid tokenomics numeric field {}", key)),
                None => Ok(default_val),
                _ => Err(format!("invalid tokenomics field {}", key)),
            }
        };
        let mut genesis_allocations = BTreeMap::new();
        if let Some(obj) = v.get("genesis_allocations") {
            let obj = obj
                .as_object()
                .ok_or_else(|| "invalid tokenomics field genesis_allocations".to_string())?;
            for (addr, amt) in obj {
                let amt = amt
                    .as_str()
                    .and_then(|s| s.parse::<u128>().ok())
                    .ok_or_else(|| format!("invalid genesis allocation amount for {}", addr))?;
                genesis_allocations.insert(addr.clone(), amt);
            }
        }
        // Batch 39: present-but-invalid is corrupt, not 0 —
        // last_reward_height silently resetting to 0 would
        // re-mint block rewards for past heights. Absent
        // keeps the legacy default.
        let genesis_timestamp = match v.get("genesis_timestamp") {
            None => 0,
            Some(x) => x
                .as_i64()
                .ok_or_else(|| "invalid tokenomics field genesis_timestamp".to_string())?,
        };
        let last_reward_height = match v.get("last_reward_height") {
            None => 0,
            Some(x) => x
                .as_u64()
                .ok_or_else(|| "invalid tokenomics field last_reward_height".to_string())?,
        };
        let vesting_release_ids = match v.get("vesting_release_ids") {
            None => std::collections::BTreeSet::new(),
            Some(x) => x
                .as_array()
                .ok_or_else(|| "invalid tokenomics field vesting_release_ids".to_string())?
                .iter()
                .map(|id| {
                    id.as_str()
                        .filter(|id| !id.is_empty() && id.len() <= 128)
                        .map(|id| id.to_string())
                        .ok_or_else(|| "invalid vesting release id".to_string())
                })
                .collect::<Result<std::collections::BTreeSet<String>, String>>()?,
        };
        let state = Self {
            genesis_timestamp,
            total_minted: parse_u128("total_minted", GENESIS_ALLOCATION_TOTAL)?,
            genesis_allocations,
            total_burned: parse_u128("total_burned", 0)?,
            total_block_rewards: parse_u128("total_block_rewards", 0)?,
            total_ubi_funded: parse_u128("total_ubi_funded", 0)?,
            total_validator_fees: parse_u128("total_validator_fees", 0)?,
            last_reward_height,
            dev_fund_released: parse_u128("dev_fund_released", 0)?,
            founder_released: parse_u128("founder_released", 0)?,
            community_released: parse_u128("community_released", 0)?,
            vesting_release_ids,
        };
        // Fail closed on persisted supply state that already breaks
        // the invariant (tampered snapshot / manual DB edit): no
        // caller may mint, claim economics, or report supply from it.
        if state.total_minted > MAX_SUPPLY {
            return Err(format!(
                "supply invariant violated: total_minted {} exceeds MAX_SUPPLY {}",
                state.total_minted, MAX_SUPPLY
            ));
        }
        if state.total_burned > state.total_minted {
            return Err(format!(
                "supply invariant violated: total_burned {} exceeds total_minted {}",
                state.total_burned, state.total_minted
            ));
        }
        let genesis_sum = state
            .genesis_allocations
            .values()
            .try_fold(0u128, |acc, v| acc.checked_add(*v))
            .ok_or_else(|| "genesis allocations overflow".to_string())?;
        if genesis_sum > state.total_minted {
            return Err(format!(
                "supply invariant violated: genesis allocations {} exceed total_minted {}",
                genesis_sum, state.total_minted
            ));
        }
        // Batch 66: genesis buckets are inside total_minted from
        // the start; a snapshot minted below the 3M genesis total
        // is a pre-batch-66 (950k dev) or tampered state and must
        // not silently continue under the locked allocation —
        // coordinated fresh genesis / manual migration only.
        if state.total_minted < GENESIS_ALLOCATION_TOTAL {
            return Err(format!(
                "supply invariant violated: total_minted {} below genesis allocation total {} (pre-batch-66 state?)",
                state.total_minted, GENESIS_ALLOCATION_TOTAL
            ));
        }
        if state.dev_fund_released > DEV_FUND_GENESIS_ALLOCATION
            || state.founder_released > FOUNDER_GENESIS_ALLOCATION
            || state.community_released > COMMUNITY_AIRDROP_ALLOCATION
        {
            return Err(
                "supply invariant violated: vesting released exceeds its genesis allocation"
                    .to_string(),
            );
        }
        Ok(state)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockEconomicsReceipt {
    pub height: u64,
    pub block_reward: u128,
    pub validator_reward: u128,
    pub ubi_reward: u128,
    pub validator_fees: u128,
    pub ubi_fees: u128,
    pub burned_fees: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbiIdentityRecord {
    pub provider: String,
    pub proof_id: String,
    pub verified_at: i64,
    pub last_claim_ts: Option<i64>,
    pub last_claim_height: Option<u64>,
    pub total_claimed: u128,
    pub claim_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UbiState {
    pub verified_identities: BTreeMap<String, UbiIdentityRecord>,
    pub used_proof_ids: BTreeMap<String, String>,
    pub total_distributed: u128,
    pub total_claims: u64,
    /// Batch 72 dynamic UBI: UTC day number
    /// (`now_ts / 86_400`) the stored `daily_amount` was
    /// fixed for, and how many claims paid that amount.
    /// `None`/0 on legacy (pre-batch-72) state.
    pub daily_epoch: Option<i64>,
    pub daily_amount: u128,
    pub daily_claims: u64,
}

impl UbiState {
    pub fn to_json(&self) -> serde_json::Value {
        let identities: serde_json::Map<String, serde_json::Value> = self
            .verified_identities
            .iter()
            .map(|(addr, rec)| {
                (
                    addr.clone(),
                    serde_json::json!({
                        "provider": rec.provider,
                        "proof_id": rec.proof_id,
                        "verified_at": rec.verified_at,
                        "last_claim_ts": rec.last_claim_ts,
                        "last_claim_height": rec.last_claim_height,
                        "total_claimed": rec.total_claimed.to_string(),
                        "claim_count": rec.claim_count,
                    }),
                )
            })
            .collect();
        let proofs: serde_json::Map<String, serde_json::Value> = self
            .used_proof_ids
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
            .collect();
        serde_json::json!({
            "v": 1,
            "verified_identities": identities,
            "used_proof_ids": proofs,
            "total_distributed": self.total_distributed.to_string(),
            "total_claims": self.total_claims,
            "daily_epoch": self.daily_epoch,
            "daily_amount": self.daily_amount.to_string(),
            "daily_claims": self.daily_claims,
        })
    }

    pub fn from_json(v: &serde_json::Value) -> Result<Self, String> {
        // Batch 39 fail-closed: present-but-invalid fields
        // used to default to 0/empty — a corrupt
        // last_claim_ts reset the UBI cooldown (double
        // claim), a dropped used_proof_ids entry made a
        // proof reusable (Sybil), a wiped verified registry
        // diverged from peer nodes. Absent fields keep
        // legacy defaults; present fields must parse.
        fn opt_i64(rec: &serde_json::Value, key: &str) -> Result<Option<i64>, String> {
            match rec.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(x) => x
                    .as_i64()
                    .map(Some)
                    .ok_or_else(|| format!("invalid ubi field {}", key)),
            }
        }
        fn opt_u64(rec: &serde_json::Value, key: &str) -> Result<Option<u64>, String> {
            match rec.get(key) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(x) => x
                    .as_u64()
                    .map(Some)
                    .ok_or_else(|| format!("invalid ubi field {}", key)),
            }
        }
        let mut verified_identities = BTreeMap::new();
        if let Some(obj) = v.get("verified_identities") {
            let obj = obj
                .as_object()
                .ok_or_else(|| "invalid ubi field verified_identities".to_string())?;
            for (addr, rec_val) in obj {
                let provider = match rec_val.get("provider") {
                    None => "registry".to_string(),
                    Some(x) => x
                        .as_str()
                        .ok_or_else(|| format!("invalid ubi provider for {}", addr))?
                        .to_string(),
                };
                let proof_id = match rec_val.get("proof_id") {
                    None => String::new(),
                    Some(x) => x
                        .as_str()
                        .ok_or_else(|| format!("invalid ubi proof_id for {}", addr))?
                        .to_string(),
                };
                let total_claimed = match rec_val.get("total_claimed") {
                    None => 0,
                    Some(x) => x
                        .as_str()
                        .and_then(|t| t.parse::<u128>().ok())
                        .ok_or_else(|| format!("invalid ubi total_claimed for {}", addr))?,
                };
                verified_identities.insert(
                    addr.clone(),
                    UbiIdentityRecord {
                        provider,
                        proof_id,
                        verified_at: opt_i64(rec_val, "verified_at")?.unwrap_or(0),
                        last_claim_ts: opt_i64(rec_val, "last_claim_ts")?,
                        last_claim_height: opt_u64(rec_val, "last_claim_height")?,
                        total_claimed,
                        claim_count: opt_u64(rec_val, "claim_count")?.unwrap_or(0),
                    },
                );
            }
        }
        let mut used_proof_ids = BTreeMap::new();
        if let Some(obj) = v.get("used_proof_ids") {
            let obj = obj
                .as_object()
                .ok_or_else(|| "invalid ubi field used_proof_ids".to_string())?;
            for (k, val) in obj {
                let s = val
                    .as_str()
                    .ok_or_else(|| format!("invalid ubi used_proof_ids entry {}", k))?;
                used_proof_ids.insert(k.clone(), s.to_string());
            }
        }
        let total_distributed = match v.get("total_distributed") {
            None => 0,
            Some(x) => x
                .as_str()
                .and_then(|t| t.parse::<u128>().ok())
                .ok_or_else(|| "invalid ubi field total_distributed".to_string())?,
        };
        let total_claims = opt_u64(v, "total_claims")?.unwrap_or(0);
        let daily_epoch = opt_i64(v, "daily_epoch")?;
        let daily_amount = match v.get("daily_amount") {
            None => 0,
            Some(x) => x
                .as_str()
                .and_then(|t| t.parse::<u128>().ok())
                .ok_or_else(|| "invalid ubi field daily_amount".to_string())?,
        };
        let daily_claims = opt_u64(v, "daily_claims")?.unwrap_or(0);
        // Batch 69 UBI state invariants (tampered snapshot must
        // not mint verified identities, reuse proofs, or rewrite
        // claim history): every identity is a non-system account
        // with a known provider and a bounded proof id whose
        // proof key binds back to the same address; every used
        // proof belongs to an existing identity. Batch 72:
        // claims pay a dynamic daily amount in
        // [UBI_MIN_CLAIM_AMOUNT, UBI_CLAIM_AMOUNT], so a
        // record's total must lie in
        // [count*min, count*cap] (legacy fixed-5 history is
        // inside that range); the stored daily amount itself
        // is bounded by the cap and a day's claims cannot
        // exceed the verified registry.
        let mut sum_claimed: u128 = 0;
        let mut sum_claims: u64 = 0;
        for (addr, rec) in &verified_identities {
            if addr.trim().is_empty() || addr.starts_with("system:") {
                return Err(format!("invalid ubi identity address {}", addr));
            }
            if !matches!(
                rec.provider.as_str(),
                "worldid" | "gitcoin_passport" | "registry"
            ) {
                return Err(format!(
                    "invalid ubi provider {} for {}",
                    rec.provider, addr
                ));
            }
            if rec.proof_id.is_empty() || rec.proof_id.len() > 128 {
                return Err(format!("invalid ubi proof_id for {}", addr));
            }
            let proof_key = format!("{}:{}", rec.provider, rec.proof_id);
            if used_proof_ids.get(&proof_key).map(|a| a.as_str()) != Some(addr.as_str()) {
                return Err(format!(
                    "ubi proof {} not bound to identity {}",
                    proof_key, addr
                ));
            }
            let lo = (rec.claim_count as u128).saturating_mul(UBI_MIN_CLAIM_AMOUNT);
            let hi = (rec.claim_count as u128).saturating_mul(UBI_CLAIM_AMOUNT);
            if rec.total_claimed < lo || rec.total_claimed > hi {
                return Err(format!(
                    "ubi total_claimed {} outside [{}, {}] for {} claims by {}",
                    rec.total_claimed, lo, hi, rec.claim_count, addr
                ));
            }
            if rec.claim_count == 0 && rec.last_claim_ts.is_some() {
                return Err(format!("ubi identity {} has claim ts but no claims", addr));
            }
            sum_claimed = sum_claimed
                .checked_add(rec.total_claimed)
                .ok_or_else(|| "ubi total_claimed overflow".to_string())?;
            sum_claims = sum_claims
                .checked_add(rec.claim_count)
                .ok_or_else(|| "ubi claim_count overflow".to_string())?;
        }
        for (proof_key, addr) in &used_proof_ids {
            if !verified_identities.contains_key(addr) {
                return Err(format!(
                    "ubi used proof {} bound to unknown identity {}",
                    proof_key, addr
                ));
            }
        }
        if daily_amount > UBI_CLAIM_AMOUNT
            || (daily_epoch.is_none() && (daily_amount != 0 || daily_claims != 0))
            || (daily_epoch.is_some() && daily_amount < UBI_MIN_CLAIM_AMOUNT)
            || daily_claims as usize > verified_identities.len()
        {
            return Err("invalid ubi daily amount/epoch/claims".to_string());
        }
        if total_distributed != sum_claimed || total_claims != sum_claims {
            return Err(format!(
                "ubi totals mismatch: distributed {}/{} claims {}/{}",
                total_distributed, sum_claimed, total_claims, sum_claims
            ));
        }
        Ok(Self {
            verified_identities,
            used_proof_ids,
            total_distributed,
            total_claims,
            daily_epoch,
            daily_amount,
            daily_claims,
        })
    }
}

/// Batch 35: dirty-tracking collections for `MemoryDb`.
///
/// Persist used to encode + diff EVERY record on every commit
/// (CPU O(state); disk was already O(changed) since batch 28).
/// These wrappers record exactly which keys/indices were
/// mutated since the last successful persist, so persist
/// encodes only those. Safety is structural, not by
/// convention:
///
/// - The inner collection is private to this module; code in
///   `state.rs` cannot touch it directly.
/// - Reads go through shared methods (`get`, `iter`,
///   `values`, `len`, vec indexing). There is no `DerefMut`
///   to the payload, no `IndexMut`, no `iter_mut` on
///   maps/sets: every mutation
///   goes through a method here that marks the key dirty
///   (over-approximating: `get_mut`/`entry` mark even if the
///   caller ends up not changing the value; persist compares
///   the encoded blob hash and skips the disk write).
/// - Removals keep a tombstone in the dirty set (dirty key
///   absent from the map = delete the record).
/// - `clear` / `replace_all` tombstone every old key plus
///   mark every new key, so wholesale replacement (snapshot
///   import) cannot resurrect stale records on reload.
/// - `retain` takes a read-only predicate and tombstones
///   exactly the removed keys (vec: marks from the first
///   removed index, since later indices shift).
/// - Cloning carries the dirty set with the data, which is
///   what makes ambient-tx / op-savepoint rollback correct:
///   restoring the pre-transaction clone restores exactly the
///   dirty set that matched the untouched disk. The one
///   exception is snapshot restore/import onto a *different*
///   disk state; that path sets `MemoryDb::full_dirty`
///   (fail-closed full encode+diff) instead of trusting the
///   carried dirty set.
/// - Deserializing yields `full = true`: a reconstructed
///   collection has no trustworthy dirty set, so persist
///   must full-scan rather than silently skip records.
mod tracked {
    use std::collections::{HashMap, HashSet};
    use std::hash::{Hash, Hasher};
    use std::ops::{Deref, DerefMut, Index};
    use std::sync::Arc;

    /// Batch 39: copy-on-write sharding. Before this, cloning
    /// `MemoryDb` for every ambient block transaction and
    /// every per-op savepoint deep-cloned EVERY collection —
    /// O(state) string/JSON clones per block and per module
    /// op, the dominant execution cost once accounts/txs/
    /// blocks grow. Now the payload of each collection lives
    /// in `Arc` shards (maps/sets) or `Arc` chunks (vecs):
    ///
    /// - Clone (ambient snapshot, op savepoint, state
    ///   snapshot) = Arc pointer bumps only: payload shards
    ///   AND dirty sets are Arc-shared (dirty set clones
    ///   once on first mark after a snapshot, O(changed),
    ///   never O(state); per-op savepoints inside a block
    ///   with many dirty keys stay O(1) to open). Snapshot isolation is EXACTLY the old
    ///   deep-clone semantics: a snapshot never observes a
    ///   later live mutation, and admission mirrors into
    ///   snapshots behave identically.
    /// - First mutation of a shared shard/chunk clones only
    ///   that shard/chunk (`Arc::make_mut`); unshared shards
    ///   mutate in place. A block touching T accounts clones
    ///   at most min(T, shards) account shards, once, no
    ///   matter how many ops savepoints it opens.
    /// - Shard count adapts to size (1 / 16 / 64 / 256) at
    ///   bulk-build time and splits amortized on growth, so
    ///   small collections pay no sharding overhead and a
    ///   50k-account shard clone is ~200 entries.
    /// - Shard assignment uses a fixed-seed FNV-1a hasher:
    ///   `DefaultHasher` is randomly keyed per instance and
    ///   would route insert/lookup to different shards. The
    ///   assignment is process-local only (never persisted,
    ///   never hashed into state); iteration order was
    ///   already unspecified HashMap order and every
    ///   order-sensitive consumer sorts.
    const MAX_SHARDS: usize = 256;
    const SHARD_TARGET: usize = 256;
    const VEC_CHUNK: usize = 512;

    fn shard_count_for(len: usize) -> usize {
        let mut n = 1;
        while n < MAX_SHARDS && len > n * SHARD_TARGET {
            n *= 4;
        }
        n
    }

    struct FnvHasher(u64);
    impl Hasher for FnvHasher {
        fn finish(&self) -> u64 {
            // SplitMix64 finalizer: FNV low bits are weak for
            // sequential keys (epochs, heights); mix before
            // taking shard bits.
            let mut z = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn write(&mut self, bytes: &[u8]) {
            let mut h = self.0;
            for &b in bytes {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
            self.0 = h;
        }
        fn write_u64(&mut self, n: u64) {
            self.write(&n.to_le_bytes());
        }
        fn write_usize(&mut self, n: usize) {
            self.write(&n.to_le_bytes());
        }
        fn write_i64(&mut self, n: i64) {
            self.write(&n.to_le_bytes());
        }
        fn write_u128(&mut self, n: u128) {
            self.write(&n.to_le_bytes());
        }
    }

    fn shard_of<K: Hash + ?Sized>(k: &K, shards: usize) -> usize {
        if shards <= 1 {
            return 0;
        }
        let mut h = FnvHasher(0xcbf2_9ce4_8422_2325);
        k.hash(&mut h);
        (h.finish() as usize) & (shards - 1)
    }

    #[derive(Clone)]
    pub(super) struct TrackedMap<K, V> {
        shards: Vec<Arc<HashMap<K, V>>>,
        len: usize,
        dirty: Arc<HashSet<K>>,
        full: bool,
        /// Batch 38: dirty set for the incremental Merkle
        /// root, separate from the persist dirty set (persist
        /// clears its own on KV commit; the Merkle set is
        /// cleared only when a root computation consumes it).
        /// Opt-in per collection (`track_merkle`): only
        /// collections feeding `state_merkle_entries` pay the
        /// extra insert. Invariant: a live incremental tree
        /// in `MemoryDb` implies tracking was enabled on
        /// every Merkle-relevant collection before the tree
        /// was installed (the root path enables, then
        /// builds); clones carry flag + set + tree together,
        /// so rollback/snapshot restore stay consistent.
        /// Deserialized collections have tracking off AND no
        /// tree, so the next root full-builds and enables.
        merkle_dirty: Arc<HashSet<K>>,
        track_merkle: bool,
    }

    impl<K, V> Default for TrackedMap<K, V> {
        fn default() -> Self {
            Self {
                shards: vec![Arc::new(HashMap::new())],
                len: 0,
                dirty: Arc::new(HashSet::new()),
                full: false,
                merkle_dirty: Arc::new(HashSet::new()),
                track_merkle: false,
            }
        }
    }

    /// Entry handle (only `or_insert` / `or_default` /
    /// `or_insert_with` are used at call sites). The shard
    /// has already been made unique by `entry()`, so a
    /// vacant insert never disturbs a snapshot.
    pub(super) enum TrackedEntry<'a, K, V> {
        Occupied(&'a mut V),
        Vacant {
            shard: &'a mut HashMap<K, V>,
            key: K,
            len: &'a mut usize,
        },
    }

    impl<'a, K: Eq + Hash, V> TrackedEntry<'a, K, V> {
        pub(super) fn or_insert(self, default: V) -> &'a mut V {
            match self {
                TrackedEntry::Occupied(v) => v,
                TrackedEntry::Vacant { shard, key, len } => {
                    *len += 1;
                    shard.entry(key).or_insert(default)
                }
            }
        }
        pub(super) fn or_insert_with(self, f: impl FnOnce() -> V) -> &'a mut V {
            match self {
                TrackedEntry::Occupied(v) => v,
                TrackedEntry::Vacant { shard, key, len } => {
                    *len += 1;
                    shard.entry(key).or_insert_with(f)
                }
            }
        }
    }
    impl<'a, K: Eq + Hash, V: Default> TrackedEntry<'a, K, V> {
        pub(super) fn or_default(self) -> &'a mut V {
            self.or_insert_with(V::default)
        }
    }

    impl<K: Eq + Hash + Clone, V: Clone> TrackedMap<K, V> {
        pub(super) fn clean(map: HashMap<K, V>) -> Self {
            let len = map.len();
            let n = shard_count_for(len);
            let mut shards: Vec<HashMap<K, V>> = (0..n).map(|_| HashMap::new()).collect();
            for (k, v) in map {
                let s = shard_of(&k, n);
                shards[s].insert(k, v);
            }
            Self {
                shards: shards.into_iter().map(Arc::new).collect(),
                len,
                dirty: Arc::new(HashSet::new()),
                full: false,
                merkle_dirty: Arc::new(HashSet::new()),
                track_merkle: false,
            }
        }
        fn mark(&mut self, k: &K) {
            Arc::make_mut(&mut self.dirty).insert(k.clone());
            if self.track_merkle {
                Arc::make_mut(&mut self.merkle_dirty).insert(k.clone());
            }
        }
        pub(super) fn enable_merkle_tracking(&mut self) {
            self.track_merkle = true;
        }
        pub(super) fn merkle_tracking(&self) -> bool {
            self.track_merkle
        }
        pub(super) fn merkle_dirty_keys(&self) -> &HashSet<K> {
            &self.merkle_dirty
        }
        pub(super) fn clear_merkle_dirty(&mut self) {
            self.merkle_dirty = Arc::new(HashSet::new());
        }
        pub(super) fn len(&self) -> usize {
            self.len
        }
        pub(super) fn is_empty(&self) -> bool {
            self.len == 0
        }
        pub(super) fn get<Q>(&self, k: &Q) -> Option<&V>
        where
            K: std::borrow::Borrow<Q>,
            Q: Eq + Hash + ?Sized,
        {
            self.shards[shard_of(k, self.shards.len())].get(k)
        }
        pub(super) fn contains_key<Q>(&self, k: &Q) -> bool
        where
            K: std::borrow::Borrow<Q>,
            Q: Eq + Hash + ?Sized,
        {
            self.shards[shard_of(k, self.shards.len())].contains_key(k)
        }
        pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
            self.shards.iter().flat_map(|s| s.iter())
        }
        pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
            self.shards.iter().flat_map(|s| s.keys())
        }
        pub(super) fn values(&self) -> impl Iterator<Item = &V> {
            self.shards.iter().flat_map(|s| s.values())
        }
        /// Amortized split: when growth outruns the shard
        /// target, redistribute into 4x shards. Entries move
        /// by clone (snapshots keep the old shards); total
        /// work over a collection's growth is O(n log n)
        /// worst-case, O(1) amortized per insert in
        /// practice because splits are 4x apart.
        fn maybe_split(&mut self) {
            let want = shard_count_for(self.len);
            if want <= self.shards.len() {
                return;
            }
            let mut next: Vec<HashMap<K, V>> = (0..want).map(|_| HashMap::new()).collect();
            for shard in &self.shards {
                for (k, v) in shard.iter() {
                    let s = shard_of(k, want);
                    next[s].insert(k.clone(), v.clone());
                }
            }
            self.shards = next.into_iter().map(Arc::new).collect();
        }
        pub(super) fn insert(&mut self, k: K, v: V) -> Option<V> {
            self.mark(&k);
            let s = shard_of(&k, self.shards.len());
            let prev = Arc::make_mut(&mut self.shards[s]).insert(k, v);
            if prev.is_none() {
                self.len += 1;
                self.maybe_split();
            }
            prev
        }
        pub(super) fn remove<Q>(&mut self, k: &Q) -> Option<V>
        where
            K: std::borrow::Borrow<Q>,
            Q: Eq + Hash + std::borrow::ToOwned<Owned = K> + ?Sized,
        {
            // Tombstone even if absent: deleting a record that
            // exists on disk but not in RAM must not be lost.
            self.mark(&k.to_owned());
            let s = shard_of(k, self.shards.len());
            if !self.shards[s].contains_key(k) {
                return None;
            }
            let prev = Arc::make_mut(&mut self.shards[s]).remove(k);
            if prev.is_some() {
                self.len -= 1;
            }
            prev
        }
        pub(super) fn entry(&mut self, k: K) -> TrackedEntry<'_, K, V> {
            // Split BEFORE handing out the entry reference:
            // growth via entry (create_account) must shard
            // too, or a 50k map built entry-by-entry stays
            // one shard and first COW write clones it all.
            self.maybe_split();
            self.mark(&k);
            let s = shard_of(&k, self.shards.len());
            let shard = Arc::make_mut(&mut self.shards[s]);
            if shard.contains_key(&k) {
                TrackedEntry::Occupied(shard.get_mut(&k).expect("checked"))
            } else {
                TrackedEntry::Vacant {
                    shard,
                    key: k,
                    len: &mut self.len,
                }
            }
        }
        pub(super) fn get_mut<Q>(&mut self, k: &Q) -> Option<&mut V>
        where
            K: std::borrow::Borrow<Q>,
            Q: Eq + Hash + std::borrow::ToOwned<Owned = K> + ?Sized,
        {
            let s = shard_of(k, self.shards.len());
            if !self.shards[s].contains_key(k) {
                return None;
            }
            self.mark(&k.to_owned());
            Arc::make_mut(&mut self.shards[s]).get_mut(k)
        }
        pub(super) fn clear(&mut self) {
            let keys: Vec<K> = self.keys().cloned().collect();
            for k in &keys {
                self.mark(k);
            }
            self.shards = vec![Arc::new(HashMap::new())];
            self.len = 0;
        }
        pub(super) fn retain(&mut self, mut f: impl FnMut(&K, &V) -> bool) {
            let removed: Vec<K> = self
                .iter()
                .filter(|(k, v)| !f(k, v))
                .map(|(k, _)| k.clone())
                .collect();
            for k in removed {
                self.remove(&k);
            }
        }
        pub(super) fn replace_all(&mut self, map: HashMap<K, V>) {
            let keys: Vec<K> = self.keys().chain(map.keys()).cloned().collect();
            for k in &keys {
                self.mark(k);
            }
            let fresh = Self::clean(map);
            self.shards = fresh.shards;
            self.len = fresh.len;
        }
        pub(super) fn dirty_keys(&self) -> &HashSet<K> {
            &self.dirty
        }
        pub(super) fn is_full(&self) -> bool {
            self.full
        }
        pub(super) fn clear_dirty(&mut self) {
            self.dirty = Arc::new(HashSet::new());
            self.full = false;
        }
        /// Test hook: how many shards are still shared with
        /// another clone (proves clone = Arc bumps and a
        /// mutation unshares only its own shard).
        #[cfg(test)]
        pub(super) fn shared_shards(&self) -> usize {
            self.shards
                .iter()
                .filter(|s| Arc::strong_count(s) > 1)
                .count()
        }
        #[cfg(test)]
        pub(super) fn shard_count(&self) -> usize {
            self.shards.len()
        }
    }

    impl<'a, K, V> IntoIterator for &'a TrackedMap<K, V> {
        type Item = (&'a K, &'a V);
        type IntoIter = Box<dyn Iterator<Item = Self::Item> + 'a>;
        fn into_iter(self) -> Self::IntoIter {
            Box::new(self.shards.iter().flat_map(|s| s.iter()))
        }
    }

    impl<K: serde::Serialize + Eq + Hash + Clone, V: serde::Serialize + Clone> serde::Serialize
        for TrackedMap<K, V>
    {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap;
            let mut m = s.serialize_map(Some(self.len))?;
            for (k, v) in self.iter() {
                m.serialize_entry(k, v)?;
            }
            m.end()
        }
    }
    impl<
            'de,
            K: serde::Deserialize<'de> + Eq + Hash + Clone,
            V: serde::Deserialize<'de> + Clone,
        > serde::Deserialize<'de> for TrackedMap<K, V>
    {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let mut out = Self::clean(HashMap::deserialize(d)?);
            out.full = true;
            Ok(out)
        }
    }

    #[derive(Clone)]
    pub(super) struct TrackedSet<T> {
        shards: Vec<Arc<HashSet<T>>>,
        len: usize,
        dirty: Arc<HashSet<T>>,
        full: bool,
        /// Batch 38: see `TrackedMap::merkle_dirty`.
        merkle_dirty: Arc<HashSet<T>>,
        track_merkle: bool,
    }

    impl<T> Default for TrackedSet<T> {
        fn default() -> Self {
            Self {
                shards: vec![Arc::new(HashSet::new())],
                len: 0,
                dirty: Arc::new(HashSet::new()),
                full: false,
                merkle_dirty: Arc::new(HashSet::new()),
                track_merkle: false,
            }
        }
    }

    impl<T: Eq + Hash + Clone> TrackedSet<T> {
        pub(super) fn clean(set: HashSet<T>) -> Self {
            let len = set.len();
            let n = shard_count_for(len);
            let mut shards: Vec<HashSet<T>> = (0..n).map(|_| HashSet::new()).collect();
            for v in set {
                let s = shard_of(&v, n);
                shards[s].insert(v);
            }
            Self {
                shards: shards.into_iter().map(Arc::new).collect(),
                len,
                dirty: Arc::new(HashSet::new()),
                full: false,
                merkle_dirty: Arc::new(HashSet::new()),
                track_merkle: false,
            }
        }
        fn mark(&mut self, v: &T) {
            Arc::make_mut(&mut self.dirty).insert(v.clone());
            if self.track_merkle {
                Arc::make_mut(&mut self.merkle_dirty).insert(v.clone());
            }
        }
        pub(super) fn enable_merkle_tracking(&mut self) {
            self.track_merkle = true;
        }
        pub(super) fn merkle_tracking(&self) -> bool {
            self.track_merkle
        }
        pub(super) fn merkle_dirty_keys(&self) -> &HashSet<T> {
            &self.merkle_dirty
        }
        pub(super) fn clear_merkle_dirty(&mut self) {
            self.merkle_dirty = Arc::new(HashSet::new());
        }
        pub(super) fn len(&self) -> usize {
            self.len
        }
        pub(super) fn contains<Q>(&self, v: &Q) -> bool
        where
            T: std::borrow::Borrow<Q>,
            Q: Eq + Hash + ?Sized,
        {
            self.shards[shard_of(v, self.shards.len())].contains(v)
        }
        pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
            self.shards.iter().flat_map(|s| s.iter())
        }
        fn maybe_split(&mut self) {
            let want = shard_count_for(self.len);
            if want <= self.shards.len() {
                return;
            }
            let mut next: Vec<HashSet<T>> = (0..want).map(|_| HashSet::new()).collect();
            for shard in &self.shards {
                for v in shard.iter() {
                    let s = shard_of(v, want);
                    next[s].insert(v.clone());
                }
            }
            self.shards = next.into_iter().map(Arc::new).collect();
        }
        pub(super) fn insert(&mut self, v: T) -> bool {
            self.mark(&v);
            let s = shard_of(&v, self.shards.len());
            let inserted = Arc::make_mut(&mut self.shards[s]).insert(v);
            if inserted {
                self.len += 1;
                self.maybe_split();
            }
            inserted
        }
        pub(super) fn replace_all(&mut self, set: HashSet<T>) {
            let vals: Vec<T> = self.iter().chain(set.iter()).cloned().collect();
            for v in &vals {
                self.mark(v);
            }
            let fresh = Self::clean(set);
            self.shards = fresh.shards;
            self.len = fresh.len;
        }
        pub(super) fn dirty_keys(&self) -> &HashSet<T> {
            &self.dirty
        }
        pub(super) fn is_full(&self) -> bool {
            self.full
        }
        pub(super) fn clear_dirty(&mut self) {
            self.dirty = Arc::new(HashSet::new());
            self.full = false;
        }
    }

    impl<'a, T> IntoIterator for &'a TrackedSet<T> {
        type Item = &'a T;
        type IntoIter = Box<dyn Iterator<Item = Self::Item> + 'a>;
        fn into_iter(self) -> Self::IntoIter {
            Box::new(self.shards.iter().flat_map(|s| s.iter()))
        }
    }

    impl<T: serde::Serialize + Eq + Hash + Clone> serde::Serialize for TrackedSet<T> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq;
            let mut seq = s.serialize_seq(Some(self.len))?;
            for v in self.iter() {
                seq.serialize_element(v)?;
            }
            seq.end()
        }
    }
    impl<'de, T: serde::Deserialize<'de> + Eq + Hash + Clone> serde::Deserialize<'de>
        for TrackedSet<T>
    {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let mut out = Self::clean(HashSet::deserialize(d)?);
            out.full = true;
            Ok(out)
        }
    }

    /// Vec collection keyed by index on disk. Any mutation at
    /// index `i` marks `dirty_from = min(dirty_from, i)`;
    /// persist re-encodes `dirty_from..len` and deletes the
    /// persisted tail beyond `len`.
    /// Batch 39: payload in `Arc` chunks of `VEC_CHUNK`, so
    /// cloning (ambient/op snapshot) is pointer bumps and a
    /// push against a shared tail clones at most one chunk
    /// instead of the whole block history.
    #[derive(Clone)]
    pub(super) struct TrackedVec<T> {
        chunks: Vec<Arc<Vec<T>>>,
        len: usize,
        dirty_from: Option<usize>,
        full: bool,
        /// Batch 38: Merkle dirty marker, separate from the
        /// persist one (see `TrackedMap::merkle_dirty`).
        /// `merkle_shrunk` records that elements may have
        /// been REMOVED (retain/drain/replace_all), so the
        /// root path must diff the whole category against
        /// the tree and delete stale leaves instead of only
        /// upserting from `merkle_dirty_from`.
        merkle_dirty_from: Option<usize>,
        merkle_shrunk: bool,
        track_merkle: bool,
    }

    impl<T> Default for TrackedVec<T> {
        fn default() -> Self {
            Self {
                chunks: Vec::new(),
                len: 0,
                dirty_from: None,
                full: false,
                merkle_dirty_from: None,
                merkle_shrunk: false,
                track_merkle: false,
            }
        }
    }

    impl<T: Clone> TrackedVec<T> {
        pub(super) fn clean(vec: Vec<T>) -> Self {
            let len = vec.len();
            let chunks = vec
                .chunks(VEC_CHUNK)
                .map(|c| Arc::new(c.to_vec()))
                .collect();
            Self {
                chunks,
                len,
                dirty_from: None,
                full: false,
                merkle_dirty_from: None,
                merkle_shrunk: false,
                track_merkle: false,
            }
        }
        fn mark(&mut self, i: usize) {
            self.dirty_from = Some(match self.dirty_from {
                Some(d) => d.min(i),
                None => i,
            });
            if self.track_merkle {
                self.merkle_dirty_from = Some(match self.merkle_dirty_from {
                    Some(d) => d.min(i),
                    None => i,
                });
            }
        }
        fn mark_shrunk(&mut self) {
            if self.track_merkle {
                self.merkle_shrunk = true;
            }
        }
        pub(super) fn enable_merkle_tracking(&mut self) {
            self.track_merkle = true;
        }
        pub(super) fn merkle_tracking(&self) -> bool {
            self.track_merkle
        }
        pub(super) fn merkle_dirty_from(&self) -> Option<usize> {
            self.merkle_dirty_from
        }
        pub(super) fn merkle_shrunk(&self) -> bool {
            self.merkle_shrunk
        }
        pub(super) fn clear_merkle_dirty(&mut self) {
            self.merkle_dirty_from = None;
            self.merkle_shrunk = false;
        }
        pub(super) fn len(&self) -> usize {
            self.len
        }
        pub(super) fn is_empty(&self) -> bool {
            self.len == 0
        }
        pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
            self.chunks.iter().flat_map(|c| c.iter())
        }
        pub(super) fn to_vec(&self) -> Vec<T> {
            let mut out = Vec::with_capacity(self.len);
            for c in &self.chunks {
                out.extend(c.iter().cloned());
            }
            out
        }
        pub(super) fn push(&mut self, v: T) {
            self.mark(self.len);
            match self.chunks.last_mut() {
                Some(last) if last.len() < VEC_CHUNK => {
                    Arc::make_mut(last).push(v);
                }
                _ => self.chunks.push(Arc::new(vec![v])),
            }
            self.len += 1;
        }
        /// Mutable iteration clones every SHARED chunk once
        /// (governance tally / unbonding slash: rare, and
        /// still bounded by the vec, not the whole state).
        pub(super) fn iter_mut(&mut self) -> std::vec::IntoIter<&mut T> {
            if self.len > 0 {
                self.mark(0);
            }
            // Collected refs: a concrete iterator type, so
            // `iter_mut().find(..)` call sites can hold the
            // found element past the iterator temporary.
            let mut out: Vec<&mut T> = Vec::with_capacity(self.len);
            for c in self.chunks.iter_mut() {
                out.extend(Arc::make_mut(c).iter_mut());
            }
            out.into_iter()
        }
        pub(super) fn retain(&mut self, mut f: impl FnMut(&T) -> bool) {
            let first = self.iter().position(|v| !f(v));
            if let Some(first) = first {
                self.mark(first);
                self.mark_shrunk();
                let kept: Vec<T> = self.iter().filter(|v| f(v)).cloned().collect();
                let fresh = Self::clean(kept);
                self.chunks = fresh.chunks;
                self.len = fresh.len;
            }
        }
        pub(super) fn replace_all(&mut self, vec: Vec<T>) {
            self.mark(0);
            self.mark_shrunk();
            let fresh = Self::clean(vec);
            self.chunks = fresh.chunks;
            self.len = fresh.len;
        }
        /// Take all elements out (caller puts back a filtered
        /// vec via `replace_all` under the same lock).
        pub(super) fn drain_all(&mut self) -> Vec<T> {
            self.mark(0);
            self.mark_shrunk();
            let out = self.to_vec();
            self.chunks = Vec::new();
            self.len = 0;
            out
        }
        pub(super) fn dirty_from(&self) -> Option<usize> {
            self.dirty_from
        }
        pub(super) fn is_full(&self) -> bool {
            self.full
        }
        pub(super) fn clear_dirty(&mut self) {
            self.dirty_from = None;
            self.full = false;
        }
        #[cfg(test)]
        pub(super) fn shared_chunks(&self) -> usize {
            self.chunks
                .iter()
                .filter(|c| Arc::strong_count(c) > 1)
                .count()
        }
        #[cfg(test)]
        pub(super) fn chunk_count(&self) -> usize {
            self.chunks.len()
        }
    }

    impl<T> Index<usize> for TrackedVec<T> {
        type Output = T;
        fn index(&self, i: usize) -> &T {
            assert!(i < self.len, "TrackedVec index out of bounds");
            &self.chunks[i / VEC_CHUNK][i % VEC_CHUNK]
        }
    }

    impl<T: serde::Serialize + Clone> serde::Serialize for TrackedVec<T> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq;
            let mut seq = s.serialize_seq(Some(self.len))?;
            for v in self.iter() {
                seq.serialize_element(v)?;
            }
            seq.end()
        }
    }
    impl<'de, T: serde::Deserialize<'de> + Clone> serde::Deserialize<'de> for TrackedVec<T> {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let mut out = Self::clean(Vec::deserialize(d)?);
            out.full = true;
            Ok(out)
        }
    }

    /// Scalar cell (governance counters). `DerefMut` marks
    /// dirty, so `+= 1` is tracked; wholesale assignment is a
    /// type error at the call site and must use `set`.
    #[derive(Clone, Default)]
    pub(super) struct TrackedCell<T> {
        value: T,
        dirty: bool,
        full: bool,
    }

    impl<T> TrackedCell<T> {
        pub(super) fn clean(value: T) -> Self {
            Self {
                value,
                dirty: false,
                full: false,
            }
        }
        pub(super) fn set(&mut self, value: T) {
            self.value = value;
            self.dirty = true;
        }
        pub(super) fn is_dirty(&self) -> bool {
            self.dirty
        }
        pub(super) fn is_full(&self) -> bool {
            self.full
        }
        pub(super) fn clear_dirty(&mut self) {
            self.dirty = false;
            self.full = false;
        }
    }

    impl<T> Deref for TrackedCell<T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.value
        }
    }
    impl<T> DerefMut for TrackedCell<T> {
        fn deref_mut(&mut self) -> &mut T {
            self.dirty = true;
            &mut self.value
        }
    }

    impl<T: serde::Serialize> serde::Serialize for TrackedCell<T> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.value.serialize(s)
        }
    }
    impl<'de, T: serde::Deserialize<'de>> serde::Deserialize<'de> for TrackedCell<T> {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            Ok(Self {
                value: T::deserialize(d)?,
                dirty: false,
                full: true,
            })
        }
    }
}
use tracked::{TrackedCell, TrackedMap, TrackedSet, TrackedVec};

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct MemAccount {
    balance: u128,
    nonce: u128,
    sequence: u64,
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct MemoryDb {
    // Batch 35: every collection is dirty-tracking (see
    // `mod tracked`); persist encodes only mutated records.
    accounts: TrackedMap<String, MemAccount>,
    blocks: TrackedVec<BlockInfo>,
    transactions: TrackedMap<String, TxInfo>,
    wasm_contracts: TrackedMap<String, WasmContractInfo>,
    module_state: TrackedMap<String, serde_json::Value>,
    auth_nonces: TrackedSet<(String, u64)>,
    block_data: TrackedMap<u128, serde_json::Value>,
    // Phase 5.
    pending_ops: TrackedMap<String, crate::core::module_log::ModuleOp>,
    module_receipts: TrackedMap<String, crate::core::module_log::ModuleReceipt>,
    validator_stakes: TrackedMap<String, ValidatorStake>,
    unbonding: TrackedVec<UnbondingEntry>,
    slashed_evidence: TrackedSet<String>,
    validator_epochs: TrackedMap<u64, ValidatorEpochRecord>,
    consensus_wal: TrackedMap<String, serde_json::Value>,
    // Batch 20: governance on the in-memory backend (was Postgres-
    // only, which made governance-op determinism unprovable
    // in-process). Same records/semantics as the PG tables; the
    // ambient-tx clone/rollback and snapshot clone cover these
    // fields like every other MemoryDb field.
    governance_proposals: TrackedVec<GovernanceProposalRecord>,
    governance_votes: TrackedVec<GovernanceVoteRecord>,
    next_governance_proposal_id: TrackedCell<i64>,
    next_governance_vote_id: TrackedCell<i64>,
    /// Batch 35 fail-closed escape hatch: the dirty sets do
    /// not describe the diff against disk (snapshot restore
    /// onto another state, legacy-format migration), so the
    /// next persist must full encode+diff. Never serialized:
    /// a deserialized db is covered by each collection's
    /// `full` flag instead.
    #[serde(skip)]
    full_dirty: bool,
    /// Batch 38: incremental Merkle tree over the canonical
    /// entries, kept INSIDE `MemoryDb` so every clone
    /// (ambient snapshot, op savepoint, state snapshot)
    /// carries tree + merkle-dirty sets together and every
    /// rollback/restore brings back the matching pair — no
    /// invalidation hooks to forget. `Arc` copy-on-write:
    /// snapshot clones share it for free; a root computation
    /// that must update it while shared clones it once
    /// (pointer bumps + hash-level memcpy). Never
    /// serialized: after load/deserialize it is `None` and
    /// the first root computation full-builds it.
    #[serde(skip)]
    merkle_tree: Option<Arc<super::merkle::IncrementalTree>>,
}

impl MemoryDb {
    /// Batch 38: enable Merkle dirty tracking on every
    /// collection feeding `state_merkle_entries`. Called by
    /// the root path before it reads dirty sets / installs
    /// a tree; idempotent.
    fn enable_merkle_tracking(&mut self) {
        self.accounts.enable_merkle_tracking();
        self.auth_nonces.enable_merkle_tracking();
        self.module_state.enable_merkle_tracking();
        self.validator_stakes.enable_merkle_tracking();
        self.unbonding.enable_merkle_tracking();
        self.slashed_evidence.enable_merkle_tracking();
        self.governance_proposals.enable_merkle_tracking();
        self.governance_votes.enable_merkle_tracking();
    }

    /// Batch 38 fail-closed check: an incremental tree is
    /// only trustworthy if tracking was on for every
    /// Merkle-relevant collection since it was built. The
    /// root path maintains that invariant; if it is ever
    /// violated (new construction path), the caller
    /// full-rebuilds instead of trusting dirty sets.
    fn merkle_tracking_complete(&self) -> bool {
        self.accounts.merkle_tracking()
            && self.auth_nonces.merkle_tracking()
            && self.module_state.merkle_tracking()
            && self.validator_stakes.merkle_tracking()
            && self.unbonding.merkle_tracking()
            && self.slashed_evidence.merkle_tracking()
            && self.governance_proposals.merkle_tracking()
            && self.governance_votes.merkle_tracking()
    }

    /// Batch 38: consume the Merkle dirty markers after a
    /// root computation has folded them into the tree.
    /// Persist dirty sets are untouched.
    fn clear_merkle_dirty(&mut self) {
        self.accounts.clear_merkle_dirty();
        self.auth_nonces.clear_merkle_dirty();
        self.module_state.clear_merkle_dirty();
        self.validator_stakes.clear_merkle_dirty();
        self.unbonding.clear_merkle_dirty();
        self.slashed_evidence.clear_merkle_dirty();
        self.governance_proposals.clear_merkle_dirty();
        self.governance_votes.clear_merkle_dirty();
    }
    /// True when persist cannot trust the dirty sets and must
    /// full encode+diff (rare: restore/migration/deserialize).
    fn needs_full_persist(&self) -> bool {
        self.full_dirty
            || self.accounts.is_full()
            || self.blocks.is_full()
            || self.transactions.is_full()
            || self.wasm_contracts.is_full()
            || self.module_state.is_full()
            || self.auth_nonces.is_full()
            || self.block_data.is_full()
            || self.pending_ops.is_full()
            || self.module_receipts.is_full()
            || self.validator_stakes.is_full()
            || self.unbonding.is_full()
            || self.slashed_evidence.is_full()
            || self.validator_epochs.is_full()
            || self.consensus_wal.is_full()
            || self.governance_proposals.is_full()
            || self.governance_votes.is_full()
            || self.next_governance_proposal_id.is_full()
            || self.next_governance_vote_id.is_full()
    }

    /// Mark everything clean. Only valid when RAM is known to
    /// equal disk: after a successful persist, or right after
    /// loading records from disk.
    fn clear_dirty(&mut self) {
        self.full_dirty = false;
        self.accounts.clear_dirty();
        self.blocks.clear_dirty();
        self.transactions.clear_dirty();
        self.wasm_contracts.clear_dirty();
        self.module_state.clear_dirty();
        self.auth_nonces.clear_dirty();
        self.block_data.clear_dirty();
        self.pending_ops.clear_dirty();
        self.module_receipts.clear_dirty();
        self.validator_stakes.clear_dirty();
        self.unbonding.clear_dirty();
        self.slashed_evidence.clear_dirty();
        self.validator_epochs.clear_dirty();
        self.consensus_wal.clear_dirty();
        self.governance_proposals.clear_dirty();
        self.governance_votes.clear_dirty();
        self.next_governance_proposal_id.clear_dirty();
        self.next_governance_vote_id.clear_dirty();
    }
}

/// Batch 20: one governance proposal (mirrors the
/// `governance_proposals` PG row; timestamps as epoch seconds,
/// pinned to the deterministic execution clock at creation).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GovernanceProposalRecord {
    pub id: i64,
    pub title: String,
    pub description: String,
    pub proposer: String,
    pub amount: u128,
    pub recipient: Option<String>,
    pub votes_for: i64,
    pub votes_against: i64,
    pub status: String,
    pub created_epoch: i64,
    pub voting_ends_epoch: i64,
    pub executed_epoch: Option<i64>,
}

/// Batch 20: one governance vote (mirrors `governance_votes`;
/// UNIQUE(proposal_id, voter) enforced by the insert path).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GovernanceVoteRecord {
    pub id: i64,
    pub proposal_id: i64,
    pub voter: String,
    pub vote_for: bool,
    pub created_epoch: i64,
}

/// Format epoch seconds the way PG `timestamptz::text` renders UTC
/// (`2026-12-21 10:00:00+00`), for snapshot export / API parity.
pub fn format_epoch_pg_text(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S+00").to_string())
        .unwrap_or_default()
}

/// Parse a PG `timestamptz::text` / RFC3339 timestamp back to epoch
/// seconds (snapshot import into the in-memory backend).
pub fn parse_pg_text_epoch(text: &str) -> Result<i64, String> {
    let t = text.trim();
    // Normalize "2026-12-21 10:00:00+00" -> RFC3339.
    let mut norm = t.replacen(' ', "T", 1);
    if norm.ends_with("+00") || norm.ends_with("-00") {
        norm.push_str(":00");
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&norm) {
        return Ok(dt.timestamp());
    }
    // Fractional seconds without colon offset, e.g. +0000.
    for fmt in ["%Y-%m-%d %H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%z"] {
        if let Ok(dt) = chrono::DateTime::parse_from_str(t, fmt) {
            return Ok(dt.timestamp());
        }
    }
    Err(format!("unparseable governance timestamp: {text}"))
}

/// Phase 5: locked validator stake. `status` is "active" or
/// "suspended" (slashed for equivocation/oracle deviation; excluded
/// from the active set at the next epoch boundary even if
/// statically configured). Phase 6: `suspended_at_height` records
/// the block height of the (latest) slash that suspended the
/// validator; unsuspend requires the cooldown to have passed since
/// it. `None` when active, and also for rows suspended before
/// phase 6 (unsuspend then falls back to `updated_height`, the
/// slash height unless the validator topped up while suspended —
/// a later, hence conservative, cooldown start).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ValidatorStake {
    pub validator: String,
    pub stake: u128,
    pub status: String,
    pub updated_height: u64,
    pub suspended_at_height: Option<u64>,
    pub jailed: bool,
    pub jailed_at_height: Option<u64>,
    pub signed_blocks_window: u64,
    pub missed_blocks_window: u64,
}

/// Batch 76: one stake-delegation record. `status` is
/// "active" (counts inside the validator's locked stake and
/// epoch weight, earns a pro-rata share of the proposer's
/// reward+fees, slashable) or "unbonding" (removed from
/// stake, credited back to the delegator at
/// `release_height`, still slashable until release).
/// Amounts serialize as decimal strings (u128 > JSON number
/// precision). Invariant: sum of active records for a
/// validator <= that validator's locked stake; the
/// validator's own stake is the remainder.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DelegationEntry {
    pub validator: String,
    pub delegator: String,
    pub amount: String,
    pub status: String,
    pub release_height: u64,
}

impl DelegationEntry {
    pub fn amount_u128(&self) -> Result<u128, String> {
        self.amount
            .parse::<u128>()
            .map_err(|_| format!("delegation amount unparseable: {}", self.amount))
    }
}

/// Phase 6: epoch validator-set snapshot recorded deterministically
/// when the last block of the previous epoch applies: the active
/// set plus stake weights and the suspended set at that boundary.
/// Quorum arithmetic for the whole epoch uses this snapshot, never
/// live stakes, so mid-epoch stake/unstake/slash/unsuspend changes
/// only take effect at the next boundary on every node identically.
/// `weights` holds base-unit stake per active validator (static
/// validators without a stake row carry the base weight chosen by
/// the recorder); `suspended` lists validators suspended at the
/// boundary (excluded from `validators`/`weights` by derivation,
/// recorded for status/audit and tally filtering).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct ValidatorEpochRecord {
    pub epoch: u64,
    pub validators: Vec<String>,
    pub weights: HashMap<String, u128>,
    pub suspended: Vec<String>,
    pub effective_height: u64,
}

/// Phase 5: stake withdrawn via validator/unstake, credited back to
/// the account when a block at height >= `release_height` applies.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnbondingEntry {
    pub validator: String,
    pub amount: u128,
    pub release_height: u64,
    pub slashed: bool,
}

#[derive(Clone)]
enum Backend {
    Pg(PgPool),
    Memory(Arc<Mutex<MemoryDb>>),
    /// Batch 27: embedded KV (redb behind the `kv_store::KvStore`
    /// trait; `NUSA_STORAGE=rocksdb|kv|redb`). The working set is
    /// the same `MemoryDb` the in-memory backend uses — every
    /// `mem()` branch in this file therefore serves the KV
    /// backend with identical semantics — and durability comes
    /// from atomic batch commits of the changed records to
    /// the KV store at block-commit / op-savepoint-release /
    /// background-flush points (see `KvBackend`).
    Kv(Arc<KvBackend>),
}

/// Batch 27 embedded-KV backend state.
///
/// Durability model: state lives in `db` (RAM) and is
/// persisted to `store` as one key per record
/// (`rec/<collection>/<key>` -> versioned, checksummed bincode
/// blob per record since batch 28; see `kv_encode_records`).
/// A persist diffs records against `last_persisted` and writes
/// only changed/deleted records in ONE atomic KV batch — that batch is
/// the commit point. Persist points:
/// - ambient block-transaction commit (atomic per block),
/// - module-op savepoint release outside a block transaction,
/// - a background flusher (250 ms) for direct mutations outside
///   any transaction (auth-nonce claims, pending-op admission,
///   consensus WAL, local module-state saves),
/// - explicit `WorldState::persist_kv`.
///
/// `gate` prevents the flusher (or any persist) from ever
/// writing uncommitted state: it is held for the whole ambient
/// block transaction and for a non-ambient op savepoint, and the
/// flusher only persists when it can take the gate without
/// waiting. A crash therefore reopens at the last committed
/// batch — never a partial block/op. Batch 28: per-record
/// keys, so disk writes are O(changed records). Batch 35:
/// dirty-tracking collections (see `mod tracked`), so the
/// in-RAM encode+diff is O(changed) too; the O(state) full
/// scan remains only as the fail-closed fallback for
/// snapshot restore / legacy migration / deserialized state.
/// Batch 35: what persist believes is on disk, per collection
/// -> escaped record key -> BLAKE3 of the stored blob. Only
/// equality matters for the diff, so hashes replace the full
/// blobs batch 28 kept in RAM (same trust as the blob's own
/// checksum). Vec collections' persisted length is the inner
/// map's length (indices are dense, enforced at load).
type KvLastPersisted = HashMap<String, HashMap<String, [u8; 32]>>;

struct KvBackend {
    db: Arc<Mutex<MemoryDb>>,
    store: Arc<dyn super::kv_store::KvStore>,
    last_persisted: Mutex<KvLastPersisted>,
    /// Batch 28: legacy `col/<name>` keys found at open (batch-27
    /// format). Deleted in the same atomic batch that first
    /// writes per-record `rec/...` keys, so a crash mid-migration
    /// leaves either the whole old format or the whole new one.
    legacy_col_keys: Mutex<Vec<Vec<u8>>>,
    gate: Arc<tokio::sync::Mutex<()>>,
    /// Batch 35 test hook: records encoded by the last persist.
    /// Proves the dirty path encodes O(changed), not O(state).
    #[cfg(test)]
    last_encode_count: std::sync::atomic::AtomicUsize,
}

impl KvBackend {
    /// Encode the dirty records (batch 35: O(changed) CPU;
    /// full encode+diff only when the dirty sets cannot be
    /// trusted — snapshot restore, legacy migration,
    /// deserialized state), diff against `last_persisted`, and
    /// write changed/deleted records in ONE atomic batch.
    /// Caller must hold `gate` (or be in a context where no
    /// ambient tx / op savepoint can be open, e.g. boot).
    ///
    /// The db lock is held across encode + write + dirty-clear
    /// so a concurrent mutation can never lose its dirty mark
    /// to the clear; encode is O(changed) now, so the lock is
    /// held for the batch write only (previously it was held
    /// for an O(state) encode). On any error the dirty sets
    /// and `last_persisted` are left unchanged, so the next
    /// persist retries exactly the same diff — never a silent
    /// loss. Returns records written+deleted.
    fn persist_locked(&self) -> Result<usize, String> {
        let mut db = self.db.lock().unwrap();
        let mut last = self.last_persisted.lock().unwrap();
        let mut legacy = self.legacy_col_keys.lock().unwrap();
        // Fail-closed guard: a vec whose length disagrees with
        // disk but has no dirty mark means a mutation bypassed
        // tracking (should be impossible through `mod tracked`);
        // fall back to the full scan instead of trusting dirty.
        let vec_untracked = [
            ("blocks", db.blocks.len(), db.blocks.dirty_from()),
            ("unbonding", db.unbonding.len(), db.unbonding.dirty_from()),
            (
                "governance_proposals",
                db.governance_proposals.len(),
                db.governance_proposals.dirty_from(),
            ),
            (
                "governance_votes",
                db.governance_votes.len(),
                db.governance_votes.dirty_from(),
            ),
        ]
        .iter()
        .any(|(col, len, dirty_from)| {
            dirty_from.is_none() && *len != last.get(*col).map(|m| m.len()).unwrap_or(0)
        });
        let full = db.needs_full_persist() || !legacy.is_empty() || vec_untracked;
        if vec_untracked && !db.needs_full_persist() {
            eprintln!("⚠️ kv persist: vec length/dirty mismatch, falling back to full scan");
        }
        // (collection, escaped record key, Some(blob) | None=delete)
        let mut changes: Vec<(String, String, Option<Vec<u8>>)> = Vec::new();
        let mut encodes = 0usize;
        if full {
            let records = kv_encode_records(&db)?;
            #[cfg(test)]
            {
                encodes = records.len();
            }
            let mut present: HashMap<String, HashSet<String>> = HashMap::new();
            for (full_key, blob) in records {
                let rest = full_key.strip_prefix("rec/").unwrap_or(&full_key);
                let (col, reckey) = rest
                    .split_once('/')
                    .ok_or_else(|| format!("kv: malformed encoded key {}", full_key))?;
                present
                    .entry(col.to_string())
                    .or_default()
                    .insert(reckey.to_string());
                changes.push((col.to_string(), reckey.to_string(), Some(blob)));
            }
            for (col, keys) in last.iter() {
                for reckey in keys.keys() {
                    if !present
                        .get(col)
                        .map(|s| s.contains(reckey))
                        .unwrap_or(false)
                    {
                        changes.push((col.clone(), reckey.clone(), None));
                    }
                }
            }
        } else {
            kv_encode_dirty(&db, &last, &mut changes, &mut encodes)?;
        }
        let mut batch: super::kv_store::KvBatch = Vec::new();
        let mut applied: Vec<(String, String, Option<[u8; 32]>)> = Vec::new();
        for (col, reckey, blob) in changes {
            let stored = last.get(&col).and_then(|m| m.get(&reckey));
            match blob {
                Some(blob) => {
                    let hash = *blake3::hash(&blob).as_bytes();
                    if stored != Some(&hash) {
                        batch.push((format!("rec/{}/{}", col, reckey).into_bytes(), Some(blob)));
                        applied.push((col, reckey, Some(hash)));
                    }
                }
                None => {
                    if stored.is_some() {
                        batch.push((format!("rec/{}/{}", col, reckey).into_bytes(), None));
                        applied.push((col, reckey, None));
                    }
                }
            }
        }
        for key in legacy.iter() {
            batch.push((key.clone(), None));
        }
        let written = batch.len();
        if written > 0 {
            self.store.write_batch(&batch)?;
            for (col, reckey, hash) in applied {
                match hash {
                    Some(h) => {
                        last.entry(col).or_default().insert(reckey, h);
                    }
                    None => {
                        if let Some(m) = last.get_mut(&col) {
                            m.remove(&reckey);
                        }
                    }
                }
            }
            legacy.clear();
        }
        // RAM now equals disk for everything that was dirty
        // (written, deleted, or encoded-identical over-approx
        // marks from get_mut/entry).
        db.clear_dirty();
        #[cfg(test)]
        self.last_encode_count
            .store(encodes, std::sync::atomic::Ordering::SeqCst);
        Ok(written)
    }

    #[cfg(test)]
    fn last_encode_count(&self) -> usize {
        self.last_encode_count
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Batch 35: encode only the records the tracked collections
/// marked dirty since the last persist. A dirty key absent
/// from its map is a tombstone (delete). Vec collections
/// encode `dirty_from..len` plus tail deletions beyond `len`.
/// Record key/blob construction mirrors `kv_encode_records`
/// exactly (same escaping, same blob codec), so the dirty and
/// full paths write byte-identical records — the equivalence
/// test asserts a full persist after a dirty persist writes 0.
fn kv_encode_dirty(
    db: &MemoryDb,
    last: &KvLastPersisted,
    out: &mut Vec<(String, String, Option<Vec<u8>>)>,
    encodes: &mut usize,
) -> Result<(), String> {
    fn map<K, V>(
        out: &mut Vec<(String, String, Option<Vec<u8>>)>,
        encodes: &mut usize,
        col: &str,
        m: &TrackedMap<K, V>,
        key: impl Fn(&K) -> String,
        blob: impl Fn(&K, &V) -> Result<Vec<u8>, String>,
    ) -> Result<(), String>
    where
        K: Eq + std::hash::Hash + Clone,
        V: Clone,
    {
        for k in m.dirty_keys() {
            let reckey = kv_escape_key(&key(k));
            match m.get(k) {
                Some(v) => {
                    *encodes += 1;
                    out.push((col.to_string(), reckey, Some(blob(k, v)?)));
                }
                None => out.push((col.to_string(), reckey, None)),
            }
        }
        Ok(())
    }
    fn set<T>(
        out: &mut Vec<(String, String, Option<Vec<u8>>)>,
        encodes: &mut usize,
        col: &str,
        s: &TrackedSet<T>,
        key: impl Fn(&T) -> String,
    ) -> Result<(), String>
    where
        T: Eq + std::hash::Hash + Clone,
    {
        for k in s.dirty_keys() {
            let reckey = kv_escape_key(&key(k));
            if s.contains(k) {
                *encodes += 1;
                out.push((
                    col.to_string(),
                    reckey,
                    Some(kv_blob(KV_RECORD_VERSION, col, &())?),
                ));
            } else {
                out.push((col.to_string(), reckey, None));
            }
        }
        Ok(())
    }
    fn vec<T>(
        out: &mut Vec<(String, String, Option<Vec<u8>>)>,
        encodes: &mut usize,
        last: &KvLastPersisted,
        col: &str,
        v: &TrackedVec<T>,
        blob: impl Fn(&T) -> Result<Vec<u8>, String>,
    ) -> Result<(), String>
    where
        T: Clone,
    {
        if let Some(from) = v.dirty_from() {
            for i in from.min(v.len())..v.len() {
                *encodes += 1;
                out.push((
                    col.to_string(),
                    kv_escape_key(&format!("{:020}", i)),
                    Some(blob(&v[i])?),
                ));
            }
            let persisted = last.get(col).map(|m| m.len()).unwrap_or(0);
            for i in v.len()..persisted {
                out.push((col.to_string(), kv_escape_key(&format!("{:020}", i)), None));
            }
        }
        Ok(())
    }
    map(
        out,
        encodes,
        "accounts",
        &db.accounts,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "accounts", v),
    )?;
    vec(out, encodes, last, "blocks", &db.blocks, |v| {
        kv_blob(KV_RECORD_VERSION, "blocks", v)
    })?;
    map(
        out,
        encodes,
        "transactions",
        &db.transactions,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "transactions", v),
    )?;
    map(
        out,
        encodes,
        "wasm_contracts",
        &db.wasm_contracts,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "wasm_contracts", v),
    )?;
    map(
        out,
        encodes,
        "module_state",
        &db.module_state,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "module_state", &v.to_string()),
    )?;
    set(
        out,
        encodes,
        "auth_nonces",
        &db.auth_nonces,
        |(addr, nonce)| format!("{}/{}", kv_escape_key(addr), nonce),
    )?;
    map(
        out,
        encodes,
        "block_data",
        &db.block_data,
        |h| format!("{:020}", h),
        |_, v| kv_blob(KV_RECORD_VERSION, "block_data", &v.to_string()),
    )?;
    map(
        out,
        encodes,
        "pending_ops",
        &db.pending_ops,
        |k| k.clone(),
        |_, v| {
            let json =
                serde_json::to_string(v).map_err(|e| format!("kv encode pending_ops: {}", e))?;
            kv_blob(KV_RECORD_VERSION, "pending_ops", &json)
        },
    )?;
    map(
        out,
        encodes,
        "module_receipts",
        &db.module_receipts,
        |k| k.clone(),
        |_, v| {
            let json = serde_json::to_string(v)
                .map_err(|e| format!("kv encode module_receipts: {}", e))?;
            kv_blob(KV_RECORD_VERSION, "module_receipts", &json)
        },
    )?;
    map(
        out,
        encodes,
        "validator_stakes",
        &db.validator_stakes,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "validator_stakes", v),
    )?;
    vec(out, encodes, last, "unbonding", &db.unbonding, |v| {
        kv_blob(KV_RECORD_VERSION, "unbonding", v)
    })?;
    set(
        out,
        encodes,
        "slashed_evidence",
        &db.slashed_evidence,
        |k| k.clone(),
    )?;
    map(
        out,
        encodes,
        "validator_epochs",
        &db.validator_epochs,
        |epoch| format!("{:020}", epoch),
        |_, v| kv_blob(KV_RECORD_VERSION, "validator_epochs", v),
    )?;
    map(
        out,
        encodes,
        "consensus_wal",
        &db.consensus_wal,
        |k| k.clone(),
        |_, v| kv_blob(KV_RECORD_VERSION, "consensus_wal", &v.to_string()),
    )?;
    vec(
        out,
        encodes,
        last,
        "governance_proposals",
        &db.governance_proposals,
        |v| kv_blob(KV_RECORD_VERSION, "governance_proposals", v),
    )?;
    vec(
        out,
        encodes,
        last,
        "governance_votes",
        &db.governance_votes,
        |v| kv_blob(KV_RECORD_VERSION, "governance_votes", v),
    )?;
    if db.next_governance_proposal_id.is_dirty() || db.next_governance_vote_id.is_dirty() {
        *encodes += 1;
        out.push((
            "governance_counters".to_string(),
            kv_escape_key("counters"),
            Some(kv_blob(
                KV_RECORD_VERSION,
                "governance_counters",
                &(*db.next_governance_proposal_id, *db.next_governance_vote_id),
            )?),
        ));
    }
    Ok(())
}

/// KV blob codec versions. v1 (batch 27): one `col/<name>` blob
/// per collection. v2 (batch 28): one `rec/<collection>/<key>`
/// blob per record, so a block commit writes only the records
/// that changed instead of rewriting whole collections (write
/// amplification O(changed), not O(state)). A version mismatch
/// at open fails closed instead of misreading state. Batch 35:
/// dirty-tracking (see `mod tracked`) removed the remaining
/// O(state) encode+diff scan from the normal persist path.
const KV_CODEC_VERSION: u8 = 1;
const KV_RECORD_VERSION: u8 = 2;

fn kv_blob<T: serde::Serialize>(version: u8, name: &str, value: &T) -> Result<Vec<u8>, String> {
    let payload = bincode::serialize(value).map_err(|e| format!("kv encode {}: {}", name, e))?;
    let mut blob = Vec::with_capacity(33 + payload.len());
    blob.push(version);
    blob.extend_from_slice(blake3::hash(&payload).as_bytes());
    blob.extend_from_slice(&payload);
    Ok(blob)
}

/// Escape a record key for use as one `/`-separated KV key
/// segment: bytes outside `[A-Za-z0-9._-]` become `%XX`, so an
/// adversarial key (address/module name containing `/` or `%`)
/// can never collide with or escape into another collection.
fn kv_escape_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn kv_unescape_key(key: &str) -> Result<String, String> {
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(format!("kv: truncated % escape in key {}", key));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| format!("kv: bad % escape in key {}", key))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("kv: bad % escape in key {}", key))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("kv: record key {} is not UTF-8", key))
}

/// Encode the whole MemoryDb as per-record KV entries
/// (`rec/<collection>/<escaped key>` -> v2 blob). Vec
/// collections key by zero-padded index (deletions shift later
/// indices; the diff rewrites those and deletes the tail).
/// Batch 35: this is the fail-closed full-scan path (restore /
/// migration / deserialized state) and the equivalence oracle
/// for the dirty path (`kv_encode_dirty` must produce
/// byte-identical records).
fn kv_encode_records(db: &MemoryDb) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    fn put<T: serde::Serialize>(
        out: &mut BTreeMap<String, Vec<u8>>,
        col: &str,
        key: &str,
        value: &T,
    ) -> Result<(), String> {
        let full = format!("rec/{}/{}", col, kv_escape_key(key));
        out.insert(full, kv_blob(KV_RECORD_VERSION, col, value)?);
        Ok(())
    }
    for (k, v) in &db.accounts {
        put(&mut out, "accounts", k, v)?;
    }
    for (i, v) in db.blocks.iter().enumerate() {
        put(&mut out, "blocks", &format!("{:020}", i), v)?;
    }
    for (k, v) in &db.transactions {
        put(&mut out, "transactions", k, v)?;
    }
    for (k, v) in &db.wasm_contracts {
        put(&mut out, "wasm_contracts", k, v)?;
    }
    for (k, v) in &db.module_state {
        put(&mut out, "module_state", k, &v.to_string())?;
    }
    for (addr, nonce) in &db.auth_nonces {
        put(
            &mut out,
            "auth_nonces",
            &format!("{}/{}", kv_escape_key(addr), nonce),
            &(),
        )?;
    }
    for (h, v) in &db.block_data {
        put(
            &mut out,
            "block_data",
            &format!("{:020}", h),
            &v.to_string(),
        )?;
    }
    for (k, v) in &db.pending_ops {
        // JSON string, like module_receipts: ModuleOp has
        // skip_serializing_if Option fields, which bincode
        // writes by omission and then cannot read back (EOF) —
        // a persisted pending op used to brick KV reopen.
        let json = serde_json::to_string(v).map_err(|e| format!("kv encode pending_ops: {}", e))?;
        put(&mut out, "pending_ops", k, &json)?;
    }
    for (k, v) in &db.module_receipts {
        let json =
            serde_json::to_string(v).map_err(|e| format!("kv encode module_receipts: {}", e))?;
        put(&mut out, "module_receipts", k, &json)?;
    }
    for (k, v) in &db.validator_stakes {
        put(&mut out, "validator_stakes", k, v)?;
    }
    for (i, v) in db.unbonding.iter().enumerate() {
        put(&mut out, "unbonding", &format!("{:020}", i), v)?;
    }
    for k in &db.slashed_evidence {
        put(&mut out, "slashed_evidence", k, &())?;
    }
    for (epoch, v) in &db.validator_epochs {
        put(&mut out, "validator_epochs", &format!("{:020}", epoch), v)?;
    }
    for (k, v) in &db.consensus_wal {
        put(&mut out, "consensus_wal", k, &v.to_string())?;
    }
    for (i, v) in db.governance_proposals.iter().enumerate() {
        put(&mut out, "governance_proposals", &format!("{:020}", i), v)?;
    }
    for (i, v) in db.governance_votes.iter().enumerate() {
        put(&mut out, "governance_votes", &format!("{:020}", i), v)?;
    }
    put(
        &mut out,
        "governance_counters",
        "counters",
        &(*db.next_governance_proposal_id, *db.next_governance_vote_id),
    )?;
    Ok(out)
}

fn json_string_map(map: &HashMap<String, serde_json::Value>) -> HashMap<String, String> {
    map.iter()
        .map(|(k, v)| (k.clone(), v.to_string()))
        .collect()
}

fn parse_json_string_map(
    name: &str,
    map: HashMap<String, String>,
) -> Result<HashMap<String, serde_json::Value>, String> {
    map.into_iter()
        .map(|(k, v)| {
            serde_json::from_str(&v)
                .map(|parsed| (k.clone(), parsed))
                .map_err(|e| format!("kv decode {}[{}]: {}", name, k, e))
        })
        .collect()
}

fn kv_decode_blob<T: serde::de::DeserializeOwned>(
    name: &str,
    blob: &[u8],
    expect_version: u8,
) -> Result<T, String> {
    if blob.len() < 33 {
        return Err(format!("kv: {} blob too short", name));
    }
    if blob[0] != expect_version {
        return Err(format!(
            "kv: {} codec version {} != {} (refusing to misread state)",
            name, blob[0], expect_version
        ));
    }
    let payload = &blob[33..];
    if blake3::hash(payload).as_bytes() != &blob[1..33] {
        return Err(format!(
            "kv: {} checksum mismatch (on-disk corruption; refusing to start)",
            name
        ));
    }
    bincode::deserialize(payload).map_err(|e| format!("kv decode {}: {}", name, e))
}

fn kv_decode_collection<T: serde::de::DeserializeOwned>(
    name: &str,
    blob: &[u8],
) -> Result<T, String> {
    kv_decode_blob(name, blob, KV_CODEC_VERSION)
}

/// Rebuild a MemoryDb from per-record `rec/...` entries.
/// Unknown collection / malformed key / corrupt blob all fail
/// closed — silently skipping a record would diverge state.
fn kv_load_records(rows: Vec<(Vec<u8>, Vec<u8>)>) -> Result<MemoryDb, String> {
    let mut db = MemoryDb::default();
    // Vec collections collected by index, assembled sorted.
    let mut blocks: BTreeMap<usize, BlockInfo> = BTreeMap::new();
    let mut unbonding: BTreeMap<usize, UnbondingEntry> = BTreeMap::new();
    let mut proposals: BTreeMap<usize, GovernanceProposalRecord> = BTreeMap::new();
    let mut votes: BTreeMap<usize, GovernanceVoteRecord> = BTreeMap::new();
    fn idx(key: &str, col: &str) -> Result<usize, String> {
        key.parse::<usize>()
            .map_err(|_| format!("kv: {} record key {} is not an index", col, key))
    }
    for (key_bytes, blob) in &rows {
        let full = String::from_utf8(key_bytes.clone())
            .map_err(|_| "kv: record key is not UTF-8".to_string())?;
        let rest = full.strip_prefix("rec/").unwrap_or(&full);
        let (col, raw_key) = rest
            .split_once('/')
            .ok_or_else(|| format!("kv: malformed record key {}", full))?;
        let key = kv_unescape_key(raw_key)?;
        match col {
            "accounts" => {
                db.accounts
                    .insert(key, kv_decode_blob(col, blob, KV_RECORD_VERSION)?);
            }
            "blocks" => {
                blocks.insert(
                    idx(&key, col)?,
                    kv_decode_blob(col, blob, KV_RECORD_VERSION)?,
                );
            }
            "transactions" => {
                db.transactions
                    .insert(key, kv_decode_blob(col, blob, KV_RECORD_VERSION)?);
            }
            "wasm_contracts" => {
                db.wasm_contracts
                    .insert(key, kv_decode_blob(col, blob, KV_RECORD_VERSION)?);
            }
            "module_state" => {
                let json: String = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                let v = serde_json::from_str(&json)
                    .map_err(|e| format!("kv decode module_state[{}]: {}", key, e))?;
                db.module_state.insert(key, v);
            }
            "auth_nonces" => {
                // Key was stored pre-escaped as esc(addr)/nonce,
                // then escaped again as a whole, so after one
                // unescape it is esc(addr)/nonce.
                let (addr_esc, nonce) = key
                    .rsplit_once('/')
                    .ok_or_else(|| format!("kv: malformed auth_nonces key {}", key))?;
                let addr = kv_unescape_key(addr_esc)?;
                let nonce: u64 = nonce
                    .parse()
                    .map_err(|_| format!("kv: malformed auth nonce in key {}", key))?;
                let _: () = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                db.auth_nonces.insert((addr, nonce));
            }
            "block_data" => {
                let h: u128 = key
                    .parse()
                    .map_err(|_| format!("kv: block_data key {} is not a height", key))?;
                let json: String = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                let v = serde_json::from_str(&json)
                    .map_err(|e| format!("kv decode block_data[{}]: {}", h, e))?;
                db.block_data.insert(h, v);
            }
            "pending_ops" => {
                // Batch 35: JSON-string blob (see kv_encode_records).
                // Fall back to the pre-35 bincode ModuleOp blob,
                // which only ever decoded when both pq fields
                // were present; anything else fails closed.
                let op =
                    match kv_decode_blob::<String>(col, blob, KV_RECORD_VERSION).and_then(|json| {
                        serde_json::from_str(&json)
                            .map_err(|e| format!("kv decode pending_ops[{}]: {}", key, e))
                    }) {
                        Ok(op) => op,
                        Err(json_err) => {
                            kv_decode_blob(col, blob, KV_RECORD_VERSION).map_err(|_| json_err)?
                        }
                    };
                db.pending_ops.insert(key, op);
            }
            "module_receipts" => {
                let json: String = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                let r = serde_json::from_str(&json)
                    .map_err(|e| format!("kv decode module_receipts[{}]: {}", key, e))?;
                db.module_receipts.insert(key, r);
            }
            "validator_stakes" => {
                db.validator_stakes
                    .insert(key, kv_decode_blob(col, blob, KV_RECORD_VERSION)?);
            }
            "unbonding" => {
                unbonding.insert(
                    idx(&key, col)?,
                    kv_decode_blob(col, blob, KV_RECORD_VERSION)?,
                );
            }
            "slashed_evidence" => {
                let _: () = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                db.slashed_evidence.insert(key);
            }
            "validator_epochs" => {
                let epoch: u64 = key
                    .parse()
                    .map_err(|_| format!("kv: validator_epochs key {} is not an epoch", key))?;
                db.validator_epochs
                    .insert(epoch, kv_decode_blob(col, blob, KV_RECORD_VERSION)?);
            }
            "consensus_wal" => {
                let json: String = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                let v = serde_json::from_str(&json)
                    .map_err(|e| format!("kv decode consensus_wal[{}]: {}", key, e))?;
                db.consensus_wal.insert(key, v);
            }
            "governance_proposals" => {
                proposals.insert(
                    idx(&key, col)?,
                    kv_decode_blob(col, blob, KV_RECORD_VERSION)?,
                );
            }
            "governance_votes" => {
                votes.insert(
                    idx(&key, col)?,
                    kv_decode_blob(col, blob, KV_RECORD_VERSION)?,
                );
            }
            "governance_counters" => {
                let (p, v): (i64, i64) = kv_decode_blob(col, blob, KV_RECORD_VERSION)?;
                db.next_governance_proposal_id.set(p);
                db.next_governance_vote_id.set(v);
            }
            other => {
                return Err(format!(
                    "kv: unknown record collection {} (refusing to skip state)",
                    other
                ));
            }
        }
    }
    // Vec indices must be dense from 0; a gap means a lost
    // record, which must fail closed, not silently shorten.
    fn assemble<T>(map: BTreeMap<usize, T>, col: &str) -> Result<Vec<T>, String> {
        let mut out = Vec::with_capacity(map.len());
        for (expect, (i, v)) in map.into_iter().enumerate() {
            if i != expect {
                return Err(format!("kv: {} index gap at {} (lost record)", col, expect));
            }
            out.push(v);
        }
        Ok(out)
    }
    db.blocks.replace_all(assemble(blocks, "blocks")?);
    db.unbonding.replace_all(assemble(unbonding, "unbonding")?);
    db.governance_proposals
        .replace_all(assemble(proposals, "governance_proposals")?);
    db.governance_votes
        .replace_all(assemble(votes, "governance_votes")?);
    // Batch 35: loaded state equals disk by construction, so
    // the dirty marks from insert/replace_all above are cleared;
    // the first persist after open encodes nothing unchanged.
    db.clear_dirty();
    Ok(db)
}

/// Rebuild a MemoryDb from the KV store. Batch-28 `rec/...`
/// records win; a batch-27 `col/...`-only store loads via the
/// legacy path and its keys are returned for atomic deletion
/// on first persist (format migration). Both formats present
/// at once is ambiguous (the migration batch is atomic, so
/// this means tampering) and fails closed. Missing = fresh DB;
/// present-but-corrupt fails closed.
fn kv_load_memory_db(
    store: &dyn super::kv_store::KvStore,
) -> Result<(MemoryDb, KvLastPersisted, Vec<Vec<u8>>), String> {
    let rec_rows = store.scan_prefix(b"rec/")?;
    let col_rows = store.scan_prefix(b"col/")?;
    if !rec_rows.is_empty() && !col_rows.is_empty() {
        return Err(
            "kv: both rec/ (v2) and col/ (v1) state present; refusing ambiguous state".to_string(),
        );
    }
    if !rec_rows.is_empty() {
        // Batch 35: last_persisted keeps only blob hashes,
        // nested per collection (see KvLastPersisted).
        let mut last: KvLastPersisted = HashMap::new();
        for (k, v) in &rec_rows {
            let full = String::from_utf8_lossy(k).into_owned();
            let rest = full.strip_prefix("rec/").unwrap_or(&full);
            let (col, reckey) = rest
                .split_once('/')
                .ok_or_else(|| format!("kv: malformed record key {}", full))?;
            last.entry(col.to_string())
                .or_default()
                .insert(reckey.to_string(), *blake3::hash(v).as_bytes());
        }
        let db = kv_load_records(rec_rows)?;
        return Ok((db, last, Vec::new()));
    }
    let legacy_keys: Vec<Vec<u8>> = col_rows.iter().map(|(k, _)| k.clone()).collect();
    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    for (key, value) in col_rows {
        let name = String::from_utf8_lossy(&key[4..]).into_owned();
        blobs.insert(name, value);
    }
    fn get<T: serde::de::DeserializeOwned + Default>(
        blobs: &HashMap<String, Vec<u8>>,
        name: &str,
    ) -> Result<T, String> {
        match blobs.get(name) {
            Some(blob) => kv_decode_collection(name, blob),
            None => Ok(T::default()),
        }
    }
    let (next_governance_proposal_id, next_governance_vote_id): (i64, i64) =
        get(&blobs, "governance_counters")?;
    let db = MemoryDb {
        accounts: TrackedMap::clean(get(&blobs, "accounts")?),
        blocks: TrackedVec::clean(get(&blobs, "blocks")?),
        transactions: TrackedMap::clean(get(&blobs, "transactions")?),
        wasm_contracts: TrackedMap::clean(get(&blobs, "wasm_contracts")?),
        module_state: TrackedMap::clean(parse_json_string_map(
            "module_state",
            get(&blobs, "module_state")?,
        )?),
        auth_nonces: TrackedSet::clean(get(&blobs, "auth_nonces")?),
        block_data: TrackedMap::clean(
            get::<HashMap<u128, String>>(&blobs, "block_data")?
                .into_iter()
                .map(|(h, v)| {
                    serde_json::from_str(&v)
                        .map(|parsed| (h, parsed))
                        .map_err(|e| format!("kv decode block_data[{}]: {}", h, e))
                })
                .collect::<Result<_, _>>()?,
        ),
        pending_ops: TrackedMap::clean(get(&blobs, "pending_ops")?),
        module_receipts: TrackedMap::clean(
            get::<HashMap<String, String>>(&blobs, "module_receipts")?
                .into_iter()
                .map(|(id, json)| {
                    serde_json::from_str(&json)
                        .map(|receipt| (id.clone(), receipt))
                        .map_err(|e| format!("kv decode module_receipts[{}]: {}", id, e))
                })
                .collect::<Result<_, _>>()?,
        ),
        validator_stakes: TrackedMap::clean(get(&blobs, "validator_stakes")?),
        unbonding: TrackedVec::clean(get(&blobs, "unbonding")?),
        slashed_evidence: TrackedSet::clean(get(&blobs, "slashed_evidence")?),
        validator_epochs: TrackedMap::clean(get(&blobs, "validator_epochs")?),
        consensus_wal: TrackedMap::clean(parse_json_string_map(
            "consensus_wal",
            get(&blobs, "consensus_wal")?,
        )?),
        governance_proposals: TrackedVec::clean(get(&blobs, "governance_proposals")?),
        governance_votes: TrackedVec::clean(get(&blobs, "governance_votes")?),
        next_governance_proposal_id: TrackedCell::clean(next_governance_proposal_id),
        next_governance_vote_id: TrackedCell::clean(next_governance_vote_id),
        // Batch 35: legacy-format (or fresh) store — dirty sets
        // do not describe the diff against disk, so the first
        // persist is the full encode+diff that also deletes the
        // legacy col/ keys atomically.
        full_dirty: true,
        // Batch 38: no tree after load; first root builds it.
        merkle_tree: None,
    };
    // last_persisted empty: first persist writes every record
    // and deletes the legacy col/ keys in one atomic batch.
    Ok((db, HashMap::new(), legacy_keys))
}

/// Phase 6: ambient block transaction. Exactly one block apply /
/// speculative execution runs at a time (module_log::execution_guard),
/// and while it runs, EVERY WorldState query — including the ones
/// module handlers make when the op is dispatched over loopback HTTP
/// back into this same process — executes on this one Postgres
/// transaction instead of the pool. Block row, tx rows, payload,
/// receipts/pending removal, account/module_state/governance-adjacent
/// writes made through WorldState, auth nonces and validator stakes
/// therefore commit or roll back together, and a process crash
/// (kill -9 / abort) mid-apply leaves no partial block: Postgres
/// rolls the uncommitted transaction back when the connection drops.
///
/// Caveats (see module_log docs): callers that bypass WorldState —
/// `pool()` raw queries (governance handler today) — are NOT in the
/// transaction until migrated to `with_db_unit`; in-memory module
/// handler state is reconciled by the restore hook on rollback and
/// by reload-from-DB on restart; and because the ambient transaction
/// is process-global (that is what lets loopback dispatch join it
/// without threading a context through HTTP), a concurrent local-only
/// writer would join the block transaction too — local mutations
/// must be serialized with execution via
/// `module_log::local_mutation_guard` (RPC-server wiring).
#[derive(Default)]
struct TxContext {
    inner: tokio::sync::Mutex<Option<AmbientTx>>,
    active: AtomicBool,
    savepoint_seq: AtomicU64,
    /// Batch 36: open memory/KV op-savepoint snapshots, shared
    /// (not owned by the `OpSavepoint` handle) so admission-time
    /// mirrors (`persist_pending_op`, `delete_pending_ops`,
    /// `save_consensus_wal`) can record into every snapshot a
    /// later rollback would restore — the same survival
    /// guarantee the ambient snapshot already gave, now also
    /// for a non-ambient op savepoint. Std mutex: held only
    /// for brief synchronous sections, never across `.await`,
    /// so mirrors can lock it unconditionally without the
    /// deadlock risk the ambient tokio mutex has.
    op_snapshots: std::sync::Mutex<Vec<(u64, Box<MemoryDb>)>>,
    /// Batch 37: ambient memory/KV pre-transaction snapshot,
    /// moved OUT of the tokio `inner` mutex into its own std
    /// mutex (same pattern as `op_snapshots`). The batch-36
    /// mirror had to `try_lock` `inner` — a `with_db_unit`
    /// body or a begin/commit/rollback section holding it
    /// made the mirror silently skip, and a rollback landing
    /// right after could wipe a just-admitted pending op /
    /// WAL write. Std mutex, brief synchronous sections only,
    /// never across `.await`: mirrors now always apply, and
    /// admission (live + snapshots) is atomic against
    /// begin-clone / rollback-restore under this lock.
    /// Lock order everywhere: ambient_snapshot, then
    /// op_snapshots, then the live MemoryDb lock.
    ambient_snapshot: std::sync::Mutex<Option<Box<MemoryDb>>>,
}

enum AmbientTx {
    Pg(sqlx::Transaction<'static, Postgres>),
    /// In-memory backend (tests/dev only). The pre-transaction
    /// clone lives in `TxContext::ambient_snapshot` (batch 37)
    /// so admission mirrors can always reach it; this variant
    /// is only the marker that an ambient transaction is open.
    Memory,
    /// Embedded-KV backend: snapshot in
    /// `TxContext::ambient_snapshot` (exactly like Memory)
    /// plus the persist gate held for the whole block
    /// transaction so the background flusher can never persist
    /// uncommitted block state. Commit = one atomic KV batch
    /// of the changed records.
    Kv {
        _gate: tokio::sync::OwnedMutexGuard<()>,
    },
}

#[derive(Clone)]
pub struct WorldState {
    backend: Backend,
    /// Shared by every clone, so handlers/executor/producer clones
    /// all join the same ambient transaction.
    tx_ctx: Arc<TxContext>,
    /// Batch 7: two-level account read cache (state_cache +
    /// ultra_cache), shared by every clone. Bypassed during an
    /// ambient block transaction; cleared on commit/rollback and
    /// on direct mutations (see state_cache module docs).
    account_cache: Arc<super::state_cache::AccountReadCache>,
    /// Batch 37: per-root Merkle proof cache (tree + canonical
    /// values), shared by every clone. Keyed by root and only
    /// ever served for the exact root asked for — the proof
    /// endpoint asks for the COMMITTED tip root, so a cached
    /// tree stays servable after local state moves past the
    /// tip, and a speculative/uncommitted tree is never
    /// served. Bounded entries + bytes; see
    /// `state_merkle_proof_for_root`.
    merkle_cache: Arc<std::sync::Mutex<MerkleProofCache>>,
    /// Batch 60: serializes Postgres Merkle root/proof
    /// computation within this process, so two concurrent
    /// roots cannot both consume the same dirty set against
    /// the shared `pg_tree` base. Held across the dirty
    /// read + point queries + conditional dirty delete;
    /// never held while taking any other lock except the
    /// brief per-query ambient `inner` lock inside the
    /// `*_on` helpers (no path takes this lock while
    /// holding `inner`).
    pg_merkle_lock: Arc<tokio::sync::Mutex<()>>,
    /// Batch 60: this process's dirty-tracking owner token
    /// (Postgres only; `None` on memory/KV). Stored in
    /// `merkle_dirty_meta` at boot and re-checked on every
    /// PG root: if another process booted against the same
    /// DB and claimed ownership (consuming dirty rows this
    /// process never saw), the check fails and the root
    /// falls back to a full scan + re-claim instead of
    /// trusting a stale incremental base.
    pg_merkle_owner: Option<String>,
}

/// Batch 37: one cached proof tree for one root. Batch 38:
/// the tree is the incremental tree itself (Arc-shared with
/// `MemoryDb`, copy-on-write on update), values retained
/// inside it — caching costs no O(state) clone.
struct CachedProofTree {
    root: String,
    tree: Arc<super::merkle::IncrementalTree>,
    /// Approximate resident bytes (keys + values + tree
    /// hashes) for the cache byte cap.
    bytes: usize,
}

#[derive(Default)]
struct MerkleProofCache {
    /// Most-recently-used first.
    entries: Vec<CachedProofTree>,
    hits: u64,
    misses: u64,
    /// Batch 38 root-computation counters (measured):
    /// full builds vs incremental updates, dirty leaves
    /// folded in, internal nodes recomputed.
    full_builds: u64,
    incremental_updates: u64,
    leaves_changed: u64,
    nodes_recomputed: u64,
    /// Batch 41: last Postgres-built tree, the diff base
    /// for the next PG root. Correctness does not depend
    /// on WHICH prior state it came from (even a rolled
    /// -back ambient read): the next root diffs it against
    /// the full current entry scan, so a stale base only
    /// costs a bigger diff, never a wrong root. `None`
    /// until the first PG build, and never stored when
    /// values were dropped for size (diff needs them).
    pg_tree: Option<Arc<super::merkle::IncrementalTree>>,
    /// Batch 60: whether the Postgres dirty-tracking
    /// schema (table + triggers + owner row) was verified
    /// present and owned by this process. Incremental PG
    /// roots require `pg_tree.is_some() && pg_tracking_trusted`;
    /// any doubt (missing/corrupt dirty schema, owner
    /// mismatch, unknown dirty key, TRUNCATE sentinel)
    /// forces an explicit full-scan root, which re-proves
    /// the base before trust is restored. Fail-closed:
    /// doubt costs a scan, never a wrong root.
    pg_tracking_trusted: bool,
}

/// Batch 37 proof-cache bounds: a handful of recent roots
/// (tip + speculative neighbours), hard byte ceiling so
/// whole-module snapshot values cannot grow it unboundedly.
/// A single state larger than the per-entry cap is simply
/// not cached (proofs rebuild, as before batch 37).
const MERKLE_CACHE_MAX_ENTRIES: usize = 4;
const MERKLE_CACHE_MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;
const MERKLE_CACHE_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Batch 37: `state_merkle_proof_for_root` failure modes.
/// `Diverged` is fail-closed (current state is not at the
/// asked-for root and no cached tree exists for it — never
/// serve a proof against a different root than asked);
/// `Internal` is a storage/self-verification failure.
/// Batch 38: how one root computation was served, for the
/// measured counters in `MerkleProofCache`.
enum MerkleRootDelta {
    FullBuild,
    Incremental(super::merkle::IncrementalStats),
}

#[derive(Debug)]
pub enum ProofForRootError {
    Diverged { current: String },
    Internal(String),
}

/// Batch 38: canonical Merkle entry constructors, shared by
/// the full entry scan (Postgres + first build) and the
/// incremental dirty-leaf path so both literally build the
/// same leaf bytes — equivalence is structural, and the
/// tests additionally prove root equality after mixed
/// mutations, rollbacks and snapshot import.
fn merkle_scheme_entry() -> (String, Vec<u8>) {
    // Scheme + chain/genesis binding leaf: a root from a
    // different scheme, chain or genesis can never collide
    // with this chain's committed hash, even over identical
    // account/module contents.
    (
        "scheme".to_string(),
        format!(
            "{}|chain_id={}|genesis={}",
            STATE_HASH_SCHEME,
            crate::core::nusa_tx::active_chain_id(),
            genesis_block_hash()
        )
        .into_bytes(),
    )
}

fn merkle_account_entry(
    addr: &str,
    balance: &str,
    nonce: &str,
    sequence: i64,
) -> (String, Vec<u8>) {
    (
        format!("account/{}", addr),
        format!("{}|{}|{}", balance, nonce, sequence).into_bytes(),
    )
}

fn merkle_auth_nonce_entry(signer: &str, nonce: u64) -> (String, Vec<u8>) {
    // Escape signer so the tuple encoding cannot alias another leaf.
    (
        format!("auth-nonce/{}/{}", kv_escape_key(signer), nonce),
        b"claimed".to_vec(),
    )
}

fn merkle_module_entry(key: &str, value: &serde_json::Value) -> (String, Vec<u8>) {
    (
        format!("module/{}", key),
        crate::core::module_log::canonical_json(value).into_bytes(),
    )
}

fn merkle_validators_entry(validators: &serde_json::Value) -> (String, Vec<u8>) {
    (
        "validators".to_string(),
        crate::core::module_log::canonical_json(validators).into_bytes(),
    )
}

fn merkle_proposal_json(p: &GovernanceProposalRecord) -> serde_json::Value {
    serde_json::json!({
        "id": p.id, "title": p.title, "description": p.description,
        "proposer": p.proposer, "amount": p.amount.to_string(),
        "recipient": p.recipient, "votes_for": p.votes_for,
        "votes_against": p.votes_against, "status": p.status,
        "created_at": p.created_epoch,
        "voting_ends_at": p.voting_ends_epoch,
        "executed_at": p.executed_epoch,
    })
}

fn merkle_proposal_entry(p: &serde_json::Value) -> (String, Vec<u8>) {
    let id = p.get("id").and_then(|v| v.as_i64()).unwrap_or_default();
    (
        format!("governance/proposal/{}", id),
        crate::core::module_log::canonical_json(p).into_bytes(),
    )
}

fn merkle_vote_entry(proposal_id: i64, voter: &str, vote_for: bool) -> (String, Vec<u8>) {
    (
        format!("governance/vote/{}/{}", proposal_id, kv_escape_key(voter)),
        vote_for.to_string().into_bytes(),
    )
}

/// Batch 38: full canonical entry set from a `MemoryDb`
/// (first incremental build / fail-closed rebuild). Same
/// entries the pre-38 `state_merkle_entries` mem branch
/// produced, via the shared constructors above.
fn merkle_entries_from_db(db: &MemoryDb) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    entries.push(merkle_scheme_entry());
    for (address, nonce) in db.auth_nonces.iter() {
        if let Some(signer) = consensus_nonce_signer(address) {
            entries.push(merkle_auth_nonce_entry(signer, *nonce));
        }
    }
    for (addr, a) in db.accounts.iter() {
        entries.push(merkle_account_entry(
            addr,
            &a.balance.to_string(),
            &a.nonce.to_string(),
            a.sequence as i64,
        ));
    }
    for (k, v) in db.module_state.iter() {
        if LOCAL_ONLY_MODULE_STATE_KEYS.contains(&k.as_str()) {
            continue;
        }
        entries.push(merkle_module_entry(k, v));
    }
    entries.push(merkle_validators_entry(&validators_hash_json(
        &db.validator_stakes.values().cloned().collect::<Vec<_>>(),
        db.unbonding.iter().collect(),
        &db.slashed_evidence.iter().cloned().collect::<Vec<_>>(),
    )));
    for p in db.governance_proposals.iter() {
        entries.push(merkle_proposal_entry(&merkle_proposal_json(p)));
    }
    for v in db.governance_votes.iter() {
        entries.push(merkle_vote_entry(v.proposal_id, &v.voter, v.vote_for));
    }
    entries
}

/// Batch 60: Postgres dirty-tracking for the Merkle root.
///
/// Until batch 59 the PG root scanned every account /
/// module snapshot / proposal / vote on every call
/// (O(state) rows + canonicalization; only the tree step
/// was incremental, batch 41). Now SQL triggers on every
/// table that feeds a Merkle leaf record the changed
/// entry's dirty key in `merkle_dirty`, in the SAME
/// transaction as the write itself:
///
/// - every write path is captured (WorldState methods,
///   governance raw SQL, manual operator SQL, COPY),
///   because the trigger lives in the database, not in
///   one code path;
/// - a rolled-back transaction (ambient block rollback,
///   savepoint, crash) rolls its dirty rows back with it,
///   so no stale dirty survives a rollback. Batch 80: the
///   in-memory cached tree does NOT roll back, so a root
///   computed inside an ambient transaction must not
///   advance the cache or consume dirty rows — otherwise
///   the speculative tree is stranded as the committed
///   base with no dirty rows left to re-derive from
///   (the 400/600 tx/block module-state divergence);
/// - each upsert bumps a monotonic `revision`, and the
///   root consumer deletes a dirty row only if its
///   revision is unchanged since it was read — a writer
///   committing mid-root bumps the revision, the delete
///   no-ops, and the next root re-derives that key
///   (idempotent), so no committed change can be lost
///   between the dirty read and the delete;
/// - TRUNCATE (which fires no row triggers) records a
///   full-rebuild sentinel via statement triggers.
///
/// The root then re-derives ONLY the dirty entries (point
/// / ANY queries through the same canonical constructors
/// as the full scan) and folds them into the previous
/// tree with `apply_updates` — byte-identical root to
/// the full scan, equivalence-tested. The `validators`
/// leaf is one leaf over three small tables, so any
/// validator-table write re-derives that one leaf
/// (O(validators), not O(state)).
///
/// Fail-closed rules: no base tree (boot), untrusted
/// tracking, owner mismatch (another process claimed the
/// DB), the TRUNCATE sentinel, or ANY unparseable dirty
/// key all force an explicit full-scan root; the scan
/// captures the dirty set BEFORE reading state and
/// conditionally deletes exactly that capture, so writes
/// racing the scan survive as dirty for the next root.
/// Schema migration is additive (`IF NOT EXISTS` /
/// `CREATE OR REPLACE`), safe on a pre-batch-60 database;
/// the first root after upgrade full-scans (no base tree
/// in memory yet), so pre-trigger history is never
/// trusted incrementally. Leaf scheme, genesis binding
/// and config hash are untouched — this changes only how
/// the same root is computed, never what it commits to.
const PG_MERKLE_FULL_REBUILD_KEY: &str = "__full_rebuild__";

/// One parsed dirty key: which Merkle entry to re-derive.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PgDirtyKey {
    Account(String),
    AuthNonce(String, i64),
    Module(String),
    Proposal(i64),
    Vote(i64, String),
    Validators,
    FullRebuild,
}

/// Parse + validate one `merkle_dirty.dirty_key`. `None`
/// = corrupt/foreign row: the caller must full-scan
/// (fail-closed), never guess. Keys are the internal
/// dirty encoding written by the triggers below, NOT
/// Merkle leaf keys (a vote's voter is stored raw here;
/// the leaf constructor applies its escaping).
fn parse_pg_dirty_key(key: &str) -> Option<PgDirtyKey> {
    if key == PG_MERKLE_FULL_REBUILD_KEY {
        return Some(PgDirtyKey::FullRebuild);
    }
    if key == "validators" {
        return Some(PgDirtyKey::Validators);
    }
    if let Some(addr) = key.strip_prefix("account/") {
        return (!addr.is_empty()).then(|| PgDirtyKey::Account(addr.to_string()));
    }
    if let Some(rest) = key.strip_prefix("auth-nonce/") {
        let (nonce, address) = rest.split_once('/')?;
        if consensus_nonce_signer(address).is_none_or(str::is_empty) {
            return None;
        }
        return nonce
            .parse::<i64>()
            .ok()
            .map(|n| PgDirtyKey::AuthNonce(address.to_string(), n));
    }
    if let Some(module) = key.strip_prefix("module/") {
        return (!module.is_empty()).then(|| PgDirtyKey::Module(module.to_string()));
    }
    if let Some(id) = key.strip_prefix("proposal/") {
        return id.parse::<i64>().ok().map(PgDirtyKey::Proposal);
    }
    if let Some(rest) = key.strip_prefix("vote/") {
        let (id, voter) = rest.split_once('/')?;
        if voter.is_empty() {
            return None;
        }
        return id
            .parse::<i64>()
            .ok()
            .map(|id| PgDirtyKey::Vote(id, voter.to_string()));
    }
    None
}

/// Batch 60 additive DDL: dirty table + revision sequence,
/// owner meta, trigger functions, and row/TRUNCATE
/// triggers on every table feeding a Merkle leaf
/// (accounts, module_state, governance_proposals,
/// governance_votes, validator_stakes,
/// validator_unbonding, slashed_evidence). Idempotent:
/// safe to run on every boot and as a repair step.
/// Primary-key renames record BOTH the old key (leaf
/// delete) and the new key (leaf upsert).
const PG_MERKLE_DIRTY_DDL: &[&str] = &[
    "CREATE SEQUENCE IF NOT EXISTS merkle_dirty_revision_seq",
    "CREATE TABLE IF NOT EXISTS merkle_dirty (\
       dirty_key TEXT PRIMARY KEY, \
       revision BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS merkle_dirty_meta (\
       id INT PRIMARY KEY CHECK (id = 1), \
       owner TEXT NOT NULL)",
    "CREATE OR REPLACE FUNCTION merkle_dirty_mark(p_key TEXT) \
     RETURNS void LANGUAGE sql AS $$ \
       INSERT INTO merkle_dirty (dirty_key, revision) \
       VALUES (p_key, nextval('merkle_dirty_revision_seq')) \
       ON CONFLICT (dirty_key) DO UPDATE \
       SET revision = nextval('merkle_dirty_revision_seq') $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_account() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       IF TG_OP = 'DELETE' THEN \
         PERFORM merkle_dirty_mark('account/' || OLD.address); \
         RETURN OLD; \
       END IF; \
       IF TG_OP = 'UPDATE' AND OLD.address <> NEW.address THEN \
         PERFORM merkle_dirty_mark('account/' || OLD.address); \
       END IF; \
       PERFORM merkle_dirty_mark('account/' || NEW.address); \
       RETURN NEW; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_module() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       IF TG_OP = 'DELETE' THEN \
         PERFORM merkle_dirty_mark('module/' || OLD.module); \
         RETURN OLD; \
       END IF; \
       IF TG_OP = 'UPDATE' AND OLD.module <> NEW.module THEN \
         PERFORM merkle_dirty_mark('module/' || OLD.module); \
       END IF; \
       PERFORM merkle_dirty_mark('module/' || NEW.module); \
       RETURN NEW; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_proposal() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       IF TG_OP = 'DELETE' THEN \
         PERFORM merkle_dirty_mark('proposal/' || OLD.id::text); \
         RETURN OLD; \
       END IF; \
       IF TG_OP = 'UPDATE' AND OLD.id <> NEW.id THEN \
         PERFORM merkle_dirty_mark('proposal/' || OLD.id::text); \
       END IF; \
       PERFORM merkle_dirty_mark('proposal/' || NEW.id::text); \
       RETURN NEW; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_vote() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       IF TG_OP = 'DELETE' THEN \
         PERFORM merkle_dirty_mark( \
           'vote/' || OLD.proposal_id::text || '/' || OLD.voter); \
         RETURN OLD; \
       END IF; \
       IF TG_OP = 'UPDATE' AND (OLD.proposal_id <> NEW.proposal_id \
           OR OLD.voter <> NEW.voter) THEN \
         PERFORM merkle_dirty_mark( \
           'vote/' || OLD.proposal_id::text || '/' || OLD.voter); \
       END IF; \
       PERFORM merkle_dirty_mark( \
         'vote/' || NEW.proposal_id::text || '/' || NEW.voter); \
       RETURN NEW; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_validators() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       PERFORM merkle_dirty_mark('validators'); \
       IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; \
       RETURN NEW; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_truncate() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       PERFORM merkle_dirty_mark('__full_rebuild__'); \
       RETURN NULL; END $$",
    "CREATE OR REPLACE FUNCTION merkle_dirty_auth_nonce() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
       IF TG_OP = 'DELETE' OR TG_OP = 'UPDATE' THEN \
         IF starts_with(OLD.address, 'consensus-auth-v2/') THEN \
           PERFORM merkle_dirty_mark('auth-nonce/' || OLD.nonce::text || '/' || OLD.address); \
         END IF; \
       END IF; \
       IF TG_OP = 'INSERT' OR TG_OP = 'UPDATE' THEN \
         IF starts_with(NEW.address, 'consensus-auth-v2/') THEN \
           PERFORM merkle_dirty_mark('auth-nonce/' || NEW.nonce::text || '/' || NEW.address); \
         END IF; \
       END IF; RETURN NULL; END $$",
    "DROP TRIGGER IF EXISTS merkle_dirty_auth_nonces ON auth_nonces",
    "CREATE TRIGGER merkle_dirty_auth_nonces \
     AFTER INSERT OR UPDATE OR DELETE ON auth_nonces \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_auth_nonce()",
    "DROP TRIGGER IF EXISTS merkle_dirty_auth_nonces_truncate ON auth_nonces",
    "CREATE TRIGGER merkle_dirty_auth_nonces_truncate \
     AFTER TRUNCATE ON auth_nonces \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_accounts ON accounts",
    "CREATE TRIGGER merkle_dirty_accounts \
     AFTER INSERT OR UPDATE OR DELETE ON accounts \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_account()",
    "DROP TRIGGER IF EXISTS merkle_dirty_accounts_truncate ON accounts",
    "CREATE TRIGGER merkle_dirty_accounts_truncate \
     AFTER TRUNCATE ON accounts \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_module_state ON module_state",
    "CREATE TRIGGER merkle_dirty_module_state \
     AFTER INSERT OR UPDATE OR DELETE ON module_state \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_module()",
    "DROP TRIGGER IF EXISTS merkle_dirty_module_state_truncate \
     ON module_state",
    "CREATE TRIGGER merkle_dirty_module_state_truncate \
     AFTER TRUNCATE ON module_state \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_proposals \
     ON governance_proposals",
    "CREATE TRIGGER merkle_dirty_proposals \
     AFTER INSERT OR UPDATE OR DELETE ON governance_proposals \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_proposal()",
    "DROP TRIGGER IF EXISTS merkle_dirty_proposals_truncate \
     ON governance_proposals",
    "CREATE TRIGGER merkle_dirty_proposals_truncate \
     AFTER TRUNCATE ON governance_proposals \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_votes ON governance_votes",
    "CREATE TRIGGER merkle_dirty_votes \
     AFTER INSERT OR UPDATE OR DELETE ON governance_votes \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_vote()",
    "DROP TRIGGER IF EXISTS merkle_dirty_votes_truncate \
     ON governance_votes",
    "CREATE TRIGGER merkle_dirty_votes_truncate \
     AFTER TRUNCATE ON governance_votes \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_stakes ON validator_stakes",
    "CREATE TRIGGER merkle_dirty_stakes \
     AFTER INSERT OR UPDATE OR DELETE ON validator_stakes \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_validators()",
    "DROP TRIGGER IF EXISTS merkle_dirty_stakes_truncate \
     ON validator_stakes",
    "CREATE TRIGGER merkle_dirty_stakes_truncate \
     AFTER TRUNCATE ON validator_stakes \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_unbonding \
     ON validator_unbonding",
    "CREATE TRIGGER merkle_dirty_unbonding \
     AFTER INSERT OR UPDATE OR DELETE ON validator_unbonding \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_validators()",
    "DROP TRIGGER IF EXISTS merkle_dirty_unbonding_truncate \
     ON validator_unbonding",
    "CREATE TRIGGER merkle_dirty_unbonding_truncate \
     AFTER TRUNCATE ON validator_unbonding \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
    "DROP TRIGGER IF EXISTS merkle_dirty_evidence ON slashed_evidence",
    "CREATE TRIGGER merkle_dirty_evidence \
     AFTER INSERT OR UPDATE OR DELETE ON slashed_evidence \
     FOR EACH ROW EXECUTE FUNCTION merkle_dirty_validators()",
    "DROP TRIGGER IF EXISTS merkle_dirty_evidence_truncate \
     ON slashed_evidence",
    "CREATE TRIGGER merkle_dirty_evidence_truncate \
     AFTER TRUNCATE ON slashed_evidence \
     FOR EACH STATEMENT EXECUTE FUNCTION merkle_dirty_truncate()",
];

pub struct AmbientTxGuard {
    state: WorldState,
    disarmed: bool,
}

impl AmbientTxGuard {
    pub async fn commit(mut self) -> Result<(), String> {
        self.disarmed = true;
        self.state.commit_ambient_tx().await
    }

    pub async fn rollback(mut self) -> Result<(), String> {
        self.disarmed = true;
        self.state.rollback_ambient_tx().await
    }
}

impl Drop for AmbientTxGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.state.tx_ctx.active.store(false, Ordering::SeqCst);
        // Batch 37: memory/KV snapshot is in the std-mutex slot,
        // so Drop-restore never depends on winning `inner`
        // (held across awaits by PG paths / begin / commit).
        // Take + restore under the slot lock: atomic against a
        // concurrent admission mirror.
        if self.state.mem().is_some() {
            let mut slot = self
                .state
                .tx_ctx
                .ambient_snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(snapshot) = slot.take() {
                if let Some(db) = self.state.mem() {
                    *db.lock().unwrap_or_else(|e| e.into_inner()) = *snapshot;
                }
            }
            drop(slot);
            // Clear the marker/gate too when reachable; if
            // `inner` is contended the marker is cleared by
            // the spawned rollback below instead.
            if let Ok(mut guard) = self.state.tx_ctx.inner.try_lock() {
                guard.take();
                return;
            }
        } else if let Ok(mut guard) = self.state.tx_ctx.inner.try_lock() {
            if let Some(ambient) = guard.take() {
                // AmbientTx::Pg(tx): dropping sqlx::Transaction schedules
                // rollback on connection return/drop.
                drop(ambient);
                return;
            }
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let state = self.state.clone();
            handle.spawn(async move {
                let _ = state.rollback_ambient_tx().await;
            });
        }
    }
}

impl WorldState {
    /// Whether an ambient block transaction is currently open on
    /// this state (shared across clones).
    /// Batch 7: drop every cached account read. Called on ambient
    /// commit/rollback (block effects may have changed any balance)
    /// and after direct mutations outside a block transaction.
    pub fn invalidate_account_cache(&self) {
        self.account_cache.clear();
    }

    /// Direct mutations outside a block transaction invalidate the
    /// read cache immediately; inside one, commit/rollback clears
    /// it (and reads bypass it meanwhile).
    fn invalidate_cache_if_not_ambient(&self) {
        if !self.ambient_tx_active() {
            self.invalidate_account_cache();
        }
    }

    /// (lru_hits, lru_misses, ultra_hits, ultra_misses) of the
    /// account read cache; zeros when disabled.
    pub fn account_cache_stats(&self) -> (u64, u64, u64, u64) {
        self.account_cache.stats()
    }

    pub fn ambient_tx_active(&self) -> bool {
        self.tx_ctx.active.load(Ordering::SeqCst)
    }

    /// Open an ambient block transaction protected by an RAII guard:
    /// if dropped without `commit()` or `rollback()` (e.g. panic or
    /// future cancellation), `Drop` clears the active flag and rolls
    /// back the transaction automatically.
    pub async fn begin_ambient_tx_guard(&self) -> Result<AmbientTxGuard, String> {
        self.begin_ambient_tx().await?;
        Ok(AmbientTxGuard {
            state: self.clone(),
            disarmed: false,
        })
    }

    /// Open the ambient block transaction. Caller must hold
    /// `module_log::execution_guard` (serializes apply/speculation);
    /// nested begins are an error. On Postgres this is one real
    /// transaction on one pooled connection; every subsequent
    /// WorldState query joins it until commit/rollback.
    ///
    /// Serial sequences (governance proposal/vote ids, unbonding
    /// ids) are reset to `MAX(id)` first: sequence increments are
    /// not transactional in Postgres, so speculative execution would
    /// otherwise consume ids that the real apply (and a sync-only
    /// node that never speculated) would assign differently,
    /// diverging proposal ids and the state hash. Resetting at the
    /// start of every execution (speculative and real) makes id
    /// assignment deterministic and crash-safe: after a crash
    /// mid-apply the next execution resets again from the unchanged
    /// committed max. This assumes no concurrent local inserts into
    /// those tables during execution (local-mutation lock wiring).
    pub async fn begin_ambient_tx(&self) -> Result<(), String> {
        // Batch 80: on Postgres, serialize against Merkle root
        // computation while the ambient flag flips. A root that
        // started before this transaction must finish against
        // committed state (it may consume dirty rows / advance
        // the cached tree); a root that starts after must see
        // `ambient_tx_active()` and take the non-mutating
        // in-transaction path in `pg_merkle_tree_current`.
        // Without this, a root straddling begin could read
        // partial execution state yet still consume dirty rows
        // and cache the partial tree as the committed base.
        // Lock order: pg_merkle_lock before tx_ctx.inner (the
        // root path takes inner briefly per query under the
        // Merkle lock, never the reverse).
        let _pg_merkle_guard = if matches!(self.backend, Backend::Pg(_)) {
            Some(self.pg_merkle_lock.lock().await)
        } else {
            None
        };
        let mut guard = self.tx_ctx.inner.lock().await;
        if guard.is_some() {
            return Err("ambient block transaction already active (nested begin)".to_string());
        }
        match &self.backend {
            Backend::Memory(db) => {
                // Clone + install under the slot lock (batch 37):
                // an admission either lands before the clone
                // (and is in the snapshot) or mirrors into the
                // installed snapshot — never in between.
                let mut slot = self
                    .tx_ctx
                    .ambient_snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(Box::new(db.lock().unwrap().clone()));
                *guard = Some(AmbientTx::Memory);
            }
            Backend::Kv(kv) => {
                // Hold the persist gate for the whole block
                // transaction: the background flusher must never
                // write uncommitted block state to disk.
                let gate = kv.gate.clone().lock_owned().await;
                let mut slot = self
                    .tx_ctx
                    .ambient_snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(Box::new(kv.db.lock().unwrap().clone()));
                *guard = Some(AmbientTx::Kv { _gate: gate });
            }
            Backend::Pg(pool) => {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|e| format!("begin ambient tx: {}", e))?;
                // Perf (20 Dec): one combined query instead of three.
                sqlx::query(
                    "SELECT \
                     setval(pg_get_serial_sequence('governance_proposals', 'id'), \
                       COALESCE((SELECT MAX(id) FROM governance_proposals), 1), \
                       EXISTS(SELECT 1 FROM governance_proposals)), \
                     setval(pg_get_serial_sequence('governance_votes', 'id'), \
                       COALESCE((SELECT MAX(id) FROM governance_votes), 1), \
                       EXISTS(SELECT 1 FROM governance_votes)), \
                     setval(pg_get_serial_sequence('validator_unbonding', 'id'), \
                       COALESCE((SELECT MAX(id) FROM validator_unbonding), 1), \
                       EXISTS(SELECT 1 FROM validator_unbonding))",
                )
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("reset sequences: {}", e))?;
                *guard = Some(AmbientTx::Pg(tx));
            }
        }
        self.tx_ctx.active.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Commit the ambient transaction: block + effects become
    /// visible atomically. A commit error is ambiguous (the commit
    /// may have landed but the ack was lost); callers must reload
    /// in-memory module state from the DB and re-check the tip
    /// before retrying (apply paths already do / are idempotent by
    /// height).
    pub async fn commit_ambient_tx(&self) -> Result<(), String> {
        // Batch 80: hold the Merkle lock across the ambient
        // flag flip + commit (see `begin_ambient_tx`): a root
        // computation either completes inside the transaction
        // (non-mutating path) or starts after the commit is
        // visible, never straddling it.
        let _pg_merkle_guard = if matches!(self.backend, Backend::Pg(_)) {
            Some(self.pg_merkle_lock.lock().await)
        } else {
            None
        };
        let ambient = {
            let mut guard = self.tx_ctx.inner.lock().await;
            self.tx_ctx.active.store(false, Ordering::SeqCst);
            guard.take()
        };
        // Batch 37: committed state is live; the pre-tx
        // snapshot must not survive to be restored later or
        // mirrored into. Cleared before the KV persist, as
        // before (a failed commit already dropped it).
        if matches!(
            ambient,
            Some(AmbientTx::Memory) | Some(AmbientTx::Kv { .. })
        ) {
            self.tx_ctx
                .ambient_snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
        let result = match ambient {
            Some(AmbientTx::Pg(tx)) => tx
                .commit()
                .await
                .map_err(|e| format!("commit ambient tx: {}", e)),
            Some(AmbientTx::Memory) => Ok(()),
            Some(AmbientTx::Kv { _gate }) => match &self.backend {
                // One atomic KV batch = the block commit point.
                // On error the in-memory state is ahead of disk;
                // last_persisted is unchanged so the flusher /
                // next commit retries the same diff, and the
                // caller sees the error (never a silent loss).
                Backend::Kv(kv) => kv
                    .persist_locked()
                    .map(|_| ())
                    .map_err(|e| format!("commit ambient tx (kv): {}", e)),
                _ => Err("ambient kv tx on non-kv backend".to_string()),
            },
            None => Err("commit with no ambient transaction active".to_string()),
        };
        // Committed (or ambiguously committed) block effects may
        // have changed balances: never serve pre-block cache reads.
        self.invalidate_account_cache();
        result
    }

    /// Roll the ambient transaction back: no block, no effects, no
    /// nonce claims, no receipts survive. In-memory module handler
    /// state is NOT touched here — the caller reloads it via the
    /// restore hook after rollback (module_log does).
    pub async fn rollback_ambient_tx(&self) -> Result<(), String> {
        // Batch 80: same Merkle-lock serialization as commit:
        // a root either completes inside the transaction
        // (non-mutating path, so the rollback cannot strand a
        // speculative tree in the cache) or starts after the
        // rollback is visible.
        let _pg_merkle_guard = if matches!(self.backend, Backend::Pg(_)) {
            Some(self.pg_merkle_lock.lock().await)
        } else {
            None
        };
        let ambient = {
            let mut guard = self.tx_ctx.inner.lock().await;
            self.tx_ctx.active.store(false, Ordering::SeqCst);
            guard.take()
        };
        let result = match ambient {
            Some(AmbientTx::Pg(tx)) => tx
                .rollback()
                .await
                .map_err(|e| format!("rollback ambient tx: {}", e)),
            Some(AmbientTx::Memory) | Some(AmbientTx::Kv { .. }) => {
                // Batch 37: take + restore under the slot lock,
                // atomic against admission mirrors — an op
                // admitted concurrently either mirrored into
                // this snapshot (and survives the restore) or
                // lands after it on the restored live state.
                // KV disk was never touched during the
                // transaction (gate held, persist only on
                // commit): restoring the clone is the full
                // rollback.
                let mut slot = self
                    .tx_ctx
                    .ambient_snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                match slot.take() {
                    Some(snapshot) => {
                        if let Some(db) = self.mem() {
                            *db.lock().unwrap() = *snapshot;
                        }
                        Ok(())
                    }
                    None => Err("ambient snapshot missing on rollback (already taken)".to_string()),
                }
            }
            None => Err("rollback with no ambient transaction active".to_string()),
        };
        self.invalidate_account_cache();
        result
    }

    /// Run `body` as one atomic unit on a single connection: inside
    /// the ambient block transaction it is a SAVEPOINT (a unit
    /// failure — e.g. insufficient balance, or a SQL error the
    /// handler turns into a failed receipt — rolls back only the
    /// unit and does not poison the block transaction); outside a
    /// block transaction it is its own transaction, as before.
    ///
    /// This is the interface handlers with raw SQL (governance)
    /// must use instead of `pool()` so their writes join the block
    /// transaction. Inside `body`, use the passed connection for
    /// every query: calling other WorldState methods from inside
    /// the body would deadlock on the ambient-transaction lock.
    /// Balance moves via WorldState belong outside the unit (they
    /// join the ambient transaction through their own savepoint).
    pub async fn with_db_unit<T>(
        &self,
        body: impl for<'c> FnOnce(
            &'c mut PgConnection,
        )
            -> Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'c>>,
    ) -> Result<T, String> {
        let pool = self
            .pg()
            .ok_or_else(|| "with_db_unit requires Postgres".to_string())?
            .clone();
        if self.ambient_tx_active() {
            let mut guard = self.tx_ctx.inner.lock().await;
            let tx = match guard.as_mut() {
                Some(AmbientTx::Pg(tx)) => tx,
                _ => return Err("ambient transaction vanished".to_string()),
            };
            let sp = PgSavepoint::Unit(self.tx_ctx.savepoint_seq.fetch_add(1, Ordering::SeqCst));
            sqlx::query(sp.statement(PgSavepointAction::Create))
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("savepoint: {}", e))?;
            match body(tx).await {
                Ok(value) => {
                    sqlx::query(sp.statement(PgSavepointAction::Release))
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| format!("release savepoint: {}", e))?;
                    Ok(value)
                }
                Err(e) => {
                    // Undo only this unit; keep the block tx usable.
                    let _ = sqlx::query(sp.statement(PgSavepointAction::Rollback))
                        .execute(&mut **tx)
                        .await;
                    let _ = sqlx::query(sp.statement(PgSavepointAction::Release))
                        .execute(&mut **tx)
                        .await;
                    Err(e)
                }
            }
        } else {
            let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
            match body(&mut tx).await {
                Ok(value) => {
                    tx.commit().await.map_err(|e| e.to_string())?;
                    // Raw-SQL unit may have moved balances.
                    self.invalidate_account_cache();
                    Ok(value)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    /// Batch 36+37: apply an admission-time mutation to the
    /// live memory/KV state AND every snapshot a rollback
    /// could restore (ambient block snapshot + every open
    /// op-savepoint snapshot), as one atomic unit. Pending-op
    /// admission/deletion and consensus WAL use this so they
    /// survive ambient AND non-ambient op rollbacks exactly
    /// like their Postgres pool writes survive both.
    ///
    /// Batch 37 closes the batch-36 hole: the ambient mirror
    /// used to `try_lock` the tokio ambient mutex and skip
    /// when contended, and live-then-mirror was two separate
    /// steps a rollback restore could land between. Now the
    /// ambient snapshot lives in a std mutex and this holds
    /// ambient -> op-snapshots -> live (the lock order every
    /// begin-clone / rollback-restore also takes), so an
    /// admission is never half-visible to a rollback.
    /// Returns the live mutation's result, or `None` on the
    /// Postgres backend (callers use the pool path there).
    fn admission_mutate<T>(&self, mut f: impl FnMut(&mut MemoryDb) -> T) -> Option<T> {
        let db = self.mem()?;
        let mut slot = self
            .tx_ctx
            .ambient_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut stack = self
            .tx_ctx
            .op_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let result = f(&mut db.lock().unwrap());
        if let Some(snapshot) = slot.as_mut() {
            f(snapshot);
        }
        for (_, snapshot) in stack.iter_mut() {
            f(snapshot);
        }
        Some(result)
    }

    /// Batch 37: take one op-savepoint snapshot AND restore
    /// it over the live state while holding the op-snapshot
    /// lock, so a concurrent admission cannot land on live
    /// state that this restore then wipes (its mirror target
    /// already taken). `false` = snapshot already taken.
    fn restore_op_snapshot(&self, id: u64) -> bool {
        let mut stack = self
            .tx_ctx
            .op_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pos) = stack.iter().position(|(sid, _)| *sid == id) else {
            return false;
        };
        let snapshot = stack.remove(pos).1;
        if let Some(db) = self.mem() {
            *db.lock().unwrap_or_else(|e| e.into_inner()) = *snapshot;
        }
        true
    }

    /// Remove one op-savepoint snapshot from the shared stack.
    /// `None` means it was already taken (double release /
    /// rollback, or a Drop-restore raced the explicit path) —
    /// callers fail closed rather than guessing.
    fn take_op_snapshot(&self, id: u64) -> Option<Box<MemoryDb>> {
        let mut stack = self
            .tx_ctx
            .op_snapshots
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        stack
            .iter()
            .position(|(sid, _)| *sid == id)
            .map(|pos| stack.remove(pos).1)
    }

    /// Batch 23: per-module-op savepoint. Opened by
    /// `module_log::execute_module_ops` AFTER the op nonce is
    /// claimed and BEFORE the handler runs, so a handler that
    /// moves funds / writes registry or nullifier state and then
    /// returns an error is rolled back in full (balances,
    /// account nonces/sequences, module_state snapshots incl.
    /// shielded nullifiers and the wasm registry row, stakes,
    /// governance rows written through WorldState) while the
    /// claimed auth nonce stays consumed — a same-op retry is a
    /// replay rejection, never a double-pay, and a fresh-nonce
    /// retry re-executes from the rolled-back state.
    ///
    /// Postgres inside the ambient block transaction: a real
    /// `SAVEPOINT`. Postgres with no ambient transaction (direct
    /// execution outside a block): the savepoint owns an ambient
    /// transaction, committed on release / rolled back on
    /// failure. Memory/KV: a `MemoryDb` clone on the shared
    /// op-snapshot stack (batch 36 — admission mirrors record
    /// into it, and dropping the handle without release or
    /// rollback restores it, so a panicking/cancelled handler
    /// cannot leave partial op effects live).
    pub async fn begin_op_savepoint(&self) -> Result<OpSavepoint, String> {
        match &self.backend {
            Backend::Memory(db) => {
                let id = self.tx_ctx.savepoint_seq.fetch_add(1, Ordering::SeqCst);
                // Clone + push under the stack lock (batch 37):
                // admission either precedes the clone or mirrors
                // into the pushed snapshot, never between.
                let mut stack = self
                    .tx_ctx
                    .op_snapshots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let snapshot = Box::new(db.lock().unwrap().clone());
                stack.push((id, snapshot));
                drop(stack);
                Ok(OpSavepoint {
                    state: self.clone(),
                    kind: OpSavepointKind::Memory(id),
                    armed: true,
                })
            }
            Backend::Kv(kv) => {
                // Inside an ambient block transaction the ambient
                // gate is already held and commit persists
                // everything atomically; outside one, take the
                // gate so the flusher cannot persist a partial op,
                // and release = persist (atomic batch).
                let gate = if self.ambient_tx_active() {
                    None
                } else {
                    Some(kv.gate.clone().lock_owned().await)
                };
                let id = self.tx_ctx.savepoint_seq.fetch_add(1, Ordering::SeqCst);
                let mut stack = self
                    .tx_ctx
                    .op_snapshots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let snapshot = Box::new(kv.db.lock().unwrap().clone());
                stack.push((id, snapshot));
                drop(stack);
                Ok(OpSavepoint {
                    state: self.clone(),
                    kind: OpSavepointKind::Kv { id, gate },
                    armed: true,
                })
            }
            Backend::Pg(_) => {
                if self.ambient_tx_active() {
                    let sp = PgSavepoint::Operation(
                        self.tx_ctx.savepoint_seq.fetch_add(1, Ordering::SeqCst),
                    );
                    let mut guard = self.tx_ctx.inner.lock().await;
                    let tx = match guard.as_mut() {
                        Some(AmbientTx::Pg(tx)) => tx,
                        _ => return Err("ambient transaction vanished".to_string()),
                    };
                    sqlx::query(sp.statement(PgSavepointAction::Create))
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| format!("op savepoint: {}", e))?;
                    Ok(OpSavepoint {
                        state: self.clone(),
                        kind: OpSavepointKind::PgSavepoint(sp),
                        armed: true,
                    })
                } else {
                    self.begin_ambient_tx().await?;
                    Ok(OpSavepoint {
                        state: self.clone(),
                        kind: OpSavepointKind::PgOwnedTx,
                        armed: true,
                    })
                }
            }
        }
    }

    /// Handler succeeded: keep its effects (release the
    /// savepoint / commit the owned transaction / drop the
    /// memory snapshot). A failed memory/KV release leaves the
    /// handle armed, so its Drop restores the pre-op snapshot
    /// instead of leaving unpersisted effects live.
    pub async fn release_op_savepoint(&self, mut sp: OpSavepoint) -> Result<(), String> {
        match &sp.kind {
            OpSavepointKind::Memory(id) => {
                let id = *id;
                match self.take_op_snapshot(id) {
                    Some(_) => {
                        sp.armed = false;
                        Ok(())
                    }
                    None => Err("op savepoint snapshot already taken".to_string()),
                }
            }
            OpSavepointKind::Kv { id, gate } => {
                if gate.is_some() {
                    // Non-ambient op: persist its effects as one
                    // atomic batch before releasing the gate.
                    if let Backend::Kv(kv) = &self.backend {
                        kv.persist_locked()
                            .map_err(|e| format!("release op savepoint (kv): {}", e))?;
                    }
                }
                let id = *id;
                match self.take_op_snapshot(id) {
                    Some(_) => {
                        sp.armed = false;
                        Ok(())
                    }
                    None => Err("op savepoint snapshot already taken".to_string()),
                }
            }
            OpSavepointKind::PgOwnedTx => {
                sp.armed = false;
                self.commit_ambient_tx().await
            }
            OpSavepointKind::PgSavepoint(name) => {
                sp.armed = false;
                let mut guard = self.tx_ctx.inner.lock().await;
                let tx = match guard.as_mut() {
                    Some(AmbientTx::Pg(tx)) => tx,
                    _ => return Err("ambient transaction vanished".to_string()),
                };
                sqlx::query(name.statement(PgSavepointAction::Release))
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| format!("release op savepoint: {}", e))?;
                Ok(())
            }
        }
    }

    /// Handler failed: undo every WorldState effect since
    /// [`Self::begin_op_savepoint`] — except admission mirrors
    /// (pending ops admitted/deleted, consensus WAL), which
    /// were recorded into the snapshot and survive, matching
    /// Postgres pool semantics. In-memory module-handler
    /// state is NOT touched here — the caller reloads it via the
    /// restore hook from the post-rollback snapshots.
    pub async fn rollback_op_savepoint(&self, mut sp: OpSavepoint) -> Result<(), String> {
        let result = match &sp.kind {
            OpSavepointKind::Memory(id) | OpSavepointKind::Kv { id, .. } => {
                if self.restore_op_snapshot(*id) {
                    sp.armed = false;
                    Ok(())
                } else {
                    Err("op savepoint snapshot already taken".to_string())
                }
            }
            OpSavepointKind::PgOwnedTx => {
                sp.armed = false;
                self.rollback_ambient_tx().await
            }
            OpSavepointKind::PgSavepoint(name) => {
                sp.armed = false;
                let mut guard = self.tx_ctx.inner.lock().await;
                let tx = match guard.as_mut() {
                    Some(AmbientTx::Pg(tx)) => tx,
                    _ => return Err("ambient transaction vanished".to_string()),
                };
                sqlx::query(name.statement(PgSavepointAction::Rollback))
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| format!("rollback to op savepoint: {}", e))?;
                sqlx::query(name.statement(PgSavepointAction::Release))
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| format!("release op savepoint: {}", e))?;
                Ok(())
            }
        };
        self.invalidate_account_cache();
        result
    }
}

/// Handle from [`WorldState::begin_op_savepoint`]; release or
/// roll back exactly once. Dropping it armed (panic, future
/// cancellation, failed release) restores the memory/KV
/// pre-op snapshot synchronously — partial op effects never
/// stay live. Postgres handles disarm on the explicit paths;
/// an armed PG drop leaves recovery to the ambient guard /
/// transaction drop, as before.
pub struct OpSavepoint {
    state: WorldState,
    kind: OpSavepointKind,
    armed: bool,
}

#[derive(Clone, Copy)]
enum PgSavepoint {
    Unit(u64),
    Operation(u64),
}

enum PgSavepointAction {
    Create,
    Release,
    Rollback,
}

impl PgSavepoint {
    fn statement(self, action: PgSavepointAction) -> sqlx::AssertSqlSafe<String> {
        let verb = match action {
            PgSavepointAction::Create => "SAVEPOINT",
            PgSavepointAction::Release => "RELEASE SAVEPOINT",
            PgSavepointAction::Rollback => "ROLLBACK TO SAVEPOINT",
        };
        let (prefix, id) = match self {
            Self::Unit(id) => ("nusa_sp_", id),
            Self::Operation(id) => ("nusa_op_sp_", id),
        };
        // SQL identifiers cannot be bound parameters. Both syntax and
        // prefix are fixed enum choices, with only a u64 counter inserted.
        // No request data, arbitrary string or SQL fragment can enter here.
        sqlx::AssertSqlSafe(format!("{verb} {prefix}{id}"))
    }
}

enum OpSavepointKind {
    Memory(u64),
    Kv {
        id: u64,
        // Held until after a Drop-restore so the flusher can
        // never persist the partial op being undone.
        gate: Option<tokio::sync::OwnedMutexGuard<()>>,
    },
    PgSavepoint(PgSavepoint),
    PgOwnedTx,
}

impl Drop for OpSavepoint {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let id = match &self.kind {
            OpSavepointKind::Memory(id) => *id,
            OpSavepointKind::Kv { id, .. } => *id,
            OpSavepointKind::PgSavepoint(_) | OpSavepointKind::PgOwnedTx => return,
        };
        if self.state.restore_op_snapshot(id) {
            self.state.invalidate_account_cache();
        }
    }
}

// Ambient-aware query execution: a query built anywhere in this
// file runs on the ambient block transaction when one is open
// (lock held only for that one query), otherwise on the pool as
// before. This is what makes loopback-dispatched module handlers
// join the block transaction without any context threading: their
// WorldState clones share `tx_ctx`.
trait ExecOn<'q> {
    async fn exec_on(self, state: &WorldState) -> Result<PgQueryResult, sqlx::Error>;
}
impl<'q> ExecOn<'q> for sqlx::query::Query<'q, Postgres, PgArguments> {
    async fn exec_on(self, state: &WorldState) -> Result<PgQueryResult, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.execute(&mut **tx).await;
            }
        }
        self.execute(state.pg().expect("exec_on on memory backend"))
            .await
    }
}

trait FetchOptionalOn<'q, T> {
    async fn fetch_optional_on(self, state: &WorldState) -> Result<Option<T>, sqlx::Error>;
}
impl<'q, T> FetchOptionalOn<'q, T> for sqlx::query::QueryAs<'q, Postgres, T, PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, PgRow> + Send + Unpin,
{
    async fn fetch_optional_on(self, state: &WorldState) -> Result<Option<T>, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.fetch_optional(&mut **tx).await;
            }
        }
        self.fetch_optional(state.pg().expect("fetch_optional_on on memory backend"))
            .await
    }
}

trait FetchAllOn<'q, T> {
    async fn fetch_all_on(self, state: &WorldState) -> Result<Vec<T>, sqlx::Error>;
}
impl<'q, T> FetchAllOn<'q, T> for sqlx::query::QueryAs<'q, Postgres, T, PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, PgRow> + Send + Unpin,
{
    async fn fetch_all_on(self, state: &WorldState) -> Result<Vec<T>, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.fetch_all(&mut **tx).await;
            }
        }
        self.fetch_all(state.pg().expect("fetch_all_on on memory backend"))
            .await
    }
}
impl<'q, T> FetchAllOn<'q, T> for sqlx::query::QueryScalar<'q, Postgres, T, PgArguments>
where
    T: for<'r> sqlx::Decode<'r, Postgres> + sqlx::Type<Postgres> + Send + Unpin,
{
    async fn fetch_all_on(self, state: &WorldState) -> Result<Vec<T>, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.fetch_all(&mut **tx).await;
            }
        }
        self.fetch_all(state.pg().expect("fetch_all_on on memory backend"))
            .await
    }
}
impl<'q> FetchAllOn<'q, PgRow> for sqlx::query::Query<'q, Postgres, PgArguments> {
    async fn fetch_all_on(self, state: &WorldState) -> Result<Vec<PgRow>, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.fetch_all(&mut **tx).await;
            }
        }
        self.fetch_all(state.pg().expect("fetch_all_on on memory backend"))
            .await
    }
}

// Phase 6: multi-query units, run via WorldState::with_db_unit
// (savepoint inside the ambient block transaction, own transaction
// outside it). Bodies take the connection explicitly and must not
// call other WorldState methods.
/// Batch 39 fail-closed PG numeric parsing. A corrupt /
/// negative / fractional / overflowing numeric column is
/// corrupt state, NOT zero: silently zeroing it on an
/// execution path diverges from memory/KV nodes (which
/// cannot represent such a value) and in the worst case
/// destroys funds (slash treated a parse-failed unbonding
/// amount as 0 and DELETED the row). Every execution-path
/// parse below propagates an explicit error; the ambient
/// transaction / op savepoint rolls back and the block
/// retries instead of committing a divergent state.
fn pg_u128_str(field: &str, v: &str) -> Result<u128, String> {
    v.trim()
        .parse::<u128>()
        .map_err(|_| format!("corrupt postgres numeric {}: {:?}", field, v))
}
fn pg_u128_dec(field: &str, v: &BigDecimal) -> Result<u128, String> {
    if !v.is_integer() {
        return Err(format!(
            "corrupt postgres numeric {}: {} is not an integer",
            field, v
        ));
    }
    v.to_u128().ok_or_else(|| {
        format!(
            "corrupt postgres numeric {}: {} out of u128 range",
            field, v
        )
    })
}
fn pg_u64_nonneg(field: &str, v: i64) -> Result<u64, String> {
    u64::try_from(v).map_err(|_| format!("corrupt postgres height/counter {}: {}", field, v))
}
fn pg_opt_u64_nonneg(field: &str, v: Option<i64>) -> Result<Option<u64>, String> {
    v.map(|h| pg_u64_nonneg(field, h)).transpose()
}

/// Batch 40: height bind must not wrap. `height as i64` on a
/// u128 above i64::MAX silently becomes a NEGATIVE height —
/// a peer/RPC-supplied huge height would query/insert the
/// wrong row instead of erroring.
fn pg_height_i64(field: &str, height: u128) -> Result<i64, String> {
    i64::try_from(height).map_err(|_| format!("{} height {} out of i64 range", field, height))
}

/// Batch 44: same checked conversion for u64 counters/heights
/// bound into Postgres i64 columns (sequence, nonce, receipt
/// height/index, WAL height/round, epoch). `as i64` wrapped
/// values above i64::MAX to negative rows; `sender_seq + 1`
/// additionally panicked/wrapped at u64::MAX.
pub(crate) fn pg_i64(field: &str, v: u64) -> Result<i64, String> {
    i64::try_from(v).map_err(|_| format!("{} {} out of i64 range", field, v))
}

pub(crate) fn pg_next_sequence_i64(sender_seq: u64) -> Result<i64, String> {
    let next = sender_seq
        .checked_add(1)
        .ok_or_else(|| "account sequence exhausted (u64::MAX)".to_string())?;
    pg_i64("accounts.sequence", next)
}

/// Batch 40: legacy `Option` read wrappers stay for API
/// compatibility (hundreds of callers), but a corrupt row /
/// DB error is no longer clamped into a fake value (height
/// 0 = genesis, sequence 0, balance 0): the wrapper logs
/// loudly and returns `None`, so existing callers that treat
/// `None` as "cannot proceed" (producer, p2p proposal /
/// consensus tick, insert_block's genesis guard via
/// `try_latest_block`) fail closed. Callers that must
/// distinguish "absent" from "corrupt" use the `try_*`
/// variants, which are the primary implementation.
/// Batch 42: checked u128 height -> u64. Heights are u128
/// internally but u64 on the wire/snapshot; a corrupt or
/// crafted tip above u64::MAX must fail closed, never wrap
/// to a small height peers/importers would trust.
pub(crate) fn height_u64(height: u128) -> Option<u64> {
    u64::try_from(height).ok()
}

fn read_fail_closed<T>(what: &str, r: Result<Option<T>, String>) -> Option<T> {
    match r {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "⛔ {} read failed closed (corrupt state or DB error): {}",
                what, e
            );
            None
        }
    }
}

/// Internal balance-movement reference, not a native transaction ID. Use
/// the sender's committed pre-transfer nonce (read under the same lock as
/// the debit), so speculative apply and every replica get the same value.
fn internal_transfer_reference(from: &str, to: &str, amount: u128, nonce: u128) -> String {
    let mut hash = Sha256::new();
    hash.update(b"nusa/internal-transfer-reference/v1");
    for address in [from, to] {
        hash.update((address.len() as u64).to_be_bytes());
        hash.update(address.as_bytes());
    }
    hash.update(amount.to_be_bytes());
    hash.update(nonce.to_be_bytes());
    format!("0x{}", hex::encode(hash.finalize()))
}

async fn transfer_balance_pg(
    conn: &mut PgConnection,
    from: String,
    to: String,
    amount: u128,
) -> Result<String, String> {
    let from_row: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address=$1 FOR UPDATE"#,
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let (from_balance, from_nonce) = match from_row {
        Some(r) => (
            pg_u128_dec("accounts.balance", &r.balance)?,
            pg_u128_dec("accounts.nonce", &r.nonce)?,
        ),
        None => (0, 0),
    };

    if from_balance < amount {
        return Err(format!(
            "Insufficient balance: has {}, needs {}",
            from_balance, amount
        ));
    }

    let new_from = BigDecimal::from(from_balance - amount);
    if from != to {
        sqlx::query(
            r#"WITH debit AS (
                   UPDATE accounts SET balance=$1, nonce = nonce + 1
                   WHERE address=$2 RETURNING address
               )
               INSERT INTO accounts (address, balance)
               VALUES ($3, $4)
               ON CONFLICT (address) DO UPDATE
               SET balance = accounts.balance + EXCLUDED.balance"#,
        )
        .bind(new_from)
        .bind(&from)
        .bind(&to)
        .bind(BigDecimal::from(amount))
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        return Ok(internal_transfer_reference(&from, &to, amount, from_nonce));
    }
    sqlx::query(r#"UPDATE accounts SET balance=$1, nonce = nonce + 1 WHERE address=$2"#)
        .bind(BigDecimal::from(from_balance))
        .bind(&from)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(internal_transfer_reference(&from, &to, amount, from_nonce))
}

async fn apply_transaction_with_fee_pg(
    conn: &mut PgConnection,
    from: String,
    to: String,
    nonce: u128,
    value: u128,
    fee: u128,
) -> Result<(), String> {
    let sender: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1 FOR UPDATE"#,
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let sender = sender.ok_or_else(|| "Sender not found".to_string())?;
    let sender_balance = pg_u128_dec("accounts.balance", &sender.balance)?;
    let sender_nonce = pg_u128_dec("accounts.nonce", &sender.nonce)?;

    if sender_nonce != nonce {
        return Err(format!(
            "Invalid nonce: expected {}, got {}",
            sender_nonce, nonce
        ));
    }

    let total_cost = value
        .checked_add(fee)
        .ok_or_else(|| "Overflow when adding fee".to_string())?;

    if sender_balance < total_cost {
        return Err(format!(
            "Insufficient balance: has {}, needs {} (value {} + fee {})",
            sender_balance, total_cost, value, fee
        ));
    }

    let remaining = sender_balance - total_cost;
    if from != to {
        sqlx::query(
            r#"WITH debit AS (
                   UPDATE accounts SET balance = $1, nonce = $2
                   WHERE address = $3 RETURNING address
               )
               INSERT INTO accounts (address, balance, nonce, sequence)
               VALUES ($4, $5, 0, 0)
               ON CONFLICT (address) DO UPDATE
               SET balance = accounts.balance + EXCLUDED.balance"#,
        )
        .bind(BigDecimal::from(remaining))
        .bind(BigDecimal::from(sender_nonce + 1))
        .bind(&from)
        .bind(&to)
        .bind(BigDecimal::from(value))
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        return Ok(());
    }
    sqlx::query(r#"UPDATE accounts SET balance = $1, nonce = $2 WHERE address = $3"#)
        .bind(BigDecimal::from(sender_balance - fee))
        .bind(BigDecimal::from(sender_nonce + 1))
        .bind(&from)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn apply_nusa_tx_pg(
    conn: &mut PgConnection,
    from: String,
    to: String,
    sequence: u64,
    amount: u128,
    fee: u128,
) -> Result<(), String> {
    // Common successful native transfer: one SQL statement rather than a
    // locked SELECT followed by a debit/credit statement. The UPDATE locks the
    // sender and re-checks its predicates under that lock. The credit is
    // conditional on a debit and is never run for a self-transfer.
    //
    // The surrounding db unit still has its savepoint/transaction, including
    // on SQL errors. Only try this fast path when both numeric conversions
    // succeed. The WHERE conditions enforce the same Rust u128 balance checks
    // (Postgres NUMERIC is wider) and the signed i64 sequence domain. Exclude
    // special nonce values that the old AccountRow decoder cannot represent.
    // Ordinary finite nonces are untouched; native transfers use sequence.
    if let (Some(total), Ok(stored_seq), Ok(next_seq)) = (
        amount.checked_add(fee),
        pg_i64("accounts.sequence", sequence),
        pg_next_sequence_i64(sequence),
    ) {
        let applied: bool = sqlx::query_scalar(
            r#"
            WITH debit AS (
                UPDATE accounts
                SET balance = balance - CASE WHEN $1 = $2 THEN $5 ELSE $4 END,
                    sequence = $8
                WHERE address = $1
                  AND sequence = $3
                  AND balance = trunc(balance)
                  AND balance <= $6
                  AND balance >= $4
                  AND nonce NOT IN ('NaN'::numeric, 'Infinity'::numeric, '-Infinity'::numeric)
                RETURNING address
            ),
            credit AS (
                INSERT INTO accounts (address, balance, nonce, sequence)
                SELECT $2, $7, 0, 0 FROM debit WHERE $1 <> $2
                ON CONFLICT (address) DO UPDATE
                SET balance = accounts.balance + EXCLUDED.balance
                RETURNING address
            )
            SELECT EXISTS (SELECT 1 FROM debit)
            "#,
        )
        .bind(&from)
        .bind(&to)
        .bind(stored_seq)
        .bind(BigDecimal::from(total))
        .bind(BigDecimal::from(fee))
        .bind(BigDecimal::from(u128::MAX))
        .bind(BigDecimal::from(amount))
        .bind(next_seq)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        if applied {
            return Ok(());
        }
    }
    // No debit means no writes. Run the original locked path for exact failure
    // precedence/messages, or to handle a concurrent external writer that
    // changed the sender between the failed UPDATE and SELECT.
    apply_nusa_tx_pg_checked(conn, from, to, sequence, amount, fee).await
}

async fn apply_nusa_tx_pg_checked(
    conn: &mut PgConnection,
    from: String,
    to: String,
    sequence: u64,
    amount: u128,
    fee: u128,
) -> Result<(), String> {
    let sender: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1 FOR UPDATE"#,
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let sender = sender.ok_or_else(|| "Sender not found".to_string())?;
    let sender_balance = pg_u128_dec("accounts.balance", &sender.balance)?;
    let sender_seq = pg_u64_nonneg("accounts.sequence", sender.sequence)?;

    if sender_seq != sequence {
        return Err(format!(
            "Invalid sequence: expected {}, got {}",
            sender_seq, sequence
        ));
    }

    let total_cost = amount
        .checked_add(fee)
        .ok_or_else(|| "Overflow when adding fee".to_string())?;
    if sender_balance < total_cost {
        return Err(format!(
            "Insufficient balance: has {}, needs {} (amount {} + fee {})",
            sender_balance, total_cost, amount, fee
        ));
    }

    let remaining = sender_balance - total_cost;
    if from == to {
        // Self-transfer: sequential form (CTE must not touch same row twice).
        sqlx::query(r#"UPDATE accounts SET balance = $1, sequence = $2 WHERE address = $3"#)
            .bind(BigDecimal::from(sender_balance - fee))
            .bind(pg_next_sequence_i64(sender_seq)?)
            .bind(&from)
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    // Perf (20 Dec): debit + credit in one CTE query (distinct rows).
    sqlx::query(
        r#"
        WITH debit AS (
            UPDATE accounts SET balance = $1, sequence = $2 WHERE address = $3
            RETURNING address
        )
        INSERT INTO accounts (address, balance, nonce, sequence)
        SELECT $4, $5, 0, 0 FROM debit
        ON CONFLICT (address) DO UPDATE
        SET balance = accounts.balance + EXCLUDED.balance
        "#,
    )
    .bind(BigDecimal::from(remaining))
    .bind(pg_next_sequence_i64(sender_seq)?)
    .bind(&from)
    .bind(&to)
    .bind(BigDecimal::from(amount))
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(())
}

async fn persist_receipts_pg(
    conn: &mut PgConnection,
    ops: Vec<crate::core::module_log::ModuleOp>,
    receipts: Vec<crate::core::module_log::ModuleReceipt>,
    retention: i64,
) -> Result<(), String> {
    if !receipts.is_empty() {
        let mut op_meta: HashMap<String, (&str, &str)> = HashMap::with_capacity(ops.len());
        for op in &ops {
            op_meta.insert(op.id(), (op.signer.as_str(), op.path.as_str()));
        }
        let mut op_ids = Vec::with_capacity(receipts.len());
        let mut heights = Vec::with_capacity(receipts.len());
        let mut idxs = Vec::with_capacity(receipts.len());
        let mut successes = Vec::with_capacity(receipts.len());
        let mut http_statuses = Vec::with_capacity(receipts.len());
        let mut responses = Vec::with_capacity(receipts.len());
        let mut signers = Vec::with_capacity(receipts.len());
        let mut paths = Vec::with_capacity(receipts.len());
        for receipt in &receipts {
            let (signer, path) = op_meta.get(&receipt.op_id).copied().unwrap_or(("", ""));
            op_ids.push(receipt.op_id.clone());
            heights.push(pg_i64("module_receipts.height", receipt.height)?);
            idxs.push(
                i64::try_from(receipt.index).map_err(|_| {
                    format!("module_receipts.idx {} out of i64 range", receipt.index)
                })?,
            );
            successes.push(receipt.success);
            http_statuses.push(i32::from(receipt.http_status));
            responses.push(receipt.response.to_string());
            signers.push(signer.to_string());
            paths.push(path.to_string());
        }
        sqlx::query(
            "INSERT INTO module_receipts (op_id, height, idx, success, http_status, response, signer, path) \
             SELECT u.op_id, u.height, u.idx, u.success, u.http_status, u.response::jsonb, u.signer, u.path \
             FROM UNNEST($1::text[], $2::bigint[], $3::bigint[], $4::boolean[], $5::int[], $6::text[], $7::text[], $8::text[]) \
             AS u(op_id, height, idx, success, http_status, response, signer, path) \
             ON CONFLICT (op_id) DO UPDATE SET height = EXCLUDED.height, \
             idx = EXCLUDED.idx, success = EXCLUDED.success, \
             http_status = EXCLUDED.http_status, response = EXCLUDED.response, \
             signer = EXCLUDED.signer, path = EXCLUDED.path",
        )
        .bind(&op_ids)
        .bind(&heights)
        .bind(&idxs)
        .bind(&successes)
        .bind(&http_statuses)
        .bind(&responses)
        .bind(&signers)
        .bind(&paths)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("persist_receipts: {}", e))?;
    }
    let mut ids: Vec<String> = receipts.iter().map(|r| r.op_id.clone()).collect();
    ids.extend(ops.iter().map(|o| o.id()));
    if !ids.is_empty() {
        sqlx::query("DELETE FROM module_ops_pending WHERE op_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *conn)
            .await
            .map_err(|e| format!("persist_receipts delete pending: {}", e))?;
    }
    if retention > 0 {
        sqlx::query(
            "DELETE FROM module_receipts WHERE height < \
             (SELECT COALESCE(MAX(height), 0) FROM module_receipts) - $1",
        )
        .bind(retention)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("persist_receipts prune: {}", e))?;
    }
    Ok(())
}

async fn validator_stake_pg(
    conn: &mut PgConnection,
    validator: String,
    amount: u128,
    height: u64,
) -> Result<u128, String> {
    let balance: Option<String> =
        sqlx::query_scalar("SELECT balance::text FROM accounts WHERE address = $1 FOR UPDATE")
            .bind(&validator)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
    let balance: u128 = match balance {
        Some(b) => pg_u128_str("accounts.balance", &b)?,
        None => 0,
    };
    if balance < amount {
        return Err(format!(
            "insufficient balance to stake: has {}, needs {}",
            balance, amount
        ));
    }
    sqlx::query("UPDATE accounts SET balance = balance - $2::numeric WHERE address = $1")
        .bind(&validator)
        .bind(amount.to_string())
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    let total: String = sqlx::query_scalar(
        "INSERT INTO validator_stakes (validator, stake, status, updated_height) \
         VALUES ($1, $2::numeric, 'active', $3) \
         ON CONFLICT (validator) DO UPDATE SET \
         stake = validator_stakes.stake + EXCLUDED.stake, \
         updated_height = EXCLUDED.updated_height \
         RETURNING stake::text",
    )
    .bind(&validator)
    .bind(amount.to_string())
    .bind(pg_i64("height", height)?)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    pg_u128_str("validator_stakes.stake", &total)
}

async fn validator_unstake_pg(
    conn: &mut PgConnection,
    validator: String,
    amount: u128,
    height: u64,
    release_height: u64,
) -> Result<(u128, u64), String> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT stake::text, status FROM validator_stakes WHERE validator = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let (stake, status) = match row {
        Some((s, status)) => (pg_u128_str("validator_stakes.stake", &s)?, status),
        None => return Err(format!("no stake for validator {}", validator)),
    };
    // Phase 6: suspended stake stays locked (it is the slash
    // collateral and the unsuspend minimum-stake check); unstaking
    // while suspended would let a slashed validator exit before
    // the cooldown/operator review.
    if status == "suspended" {
        return Err(format!(
            "validator {} is suspended; stake is locked until unsuspended",
            validator
        ));
    }
    if stake < amount {
        return Err(format!(
            "insufficient stake to unstake: has {}, needs {}",
            stake, amount
        ));
    }
    sqlx::query(
        "UPDATE validator_stakes SET stake = stake - $2::numeric, \
         updated_height = $3 WHERE validator = $1",
    )
    .bind(&validator)
    .bind(amount.to_string())
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO validator_unbonding (validator, amount, release_height) \
         VALUES ($1, $2::numeric, $3)",
    )
    .bind(&validator)
    .bind(amount.to_string())
    .bind(pg_i64("release_height", release_height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok((stake - amount, release_height))
}

async fn validator_slash_pg(
    conn: &mut PgConnection,
    validator: String,
    percent: u64,
    height: u64,
    evidence_hash: String,
) -> Result<(u128, u128), String> {
    let inserted = sqlx::query(
        "INSERT INTO slashed_evidence (evidence_hash, validator, height) \
         VALUES ($1,$2,$3) ON CONFLICT (evidence_hash) DO NOTHING",
    )
    .bind(&evidence_hash)
    .bind(&validator)
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    if inserted.rows_affected() == 0 {
        return Err("evidence already slashed".to_string());
    }
    sqlx::query(
        "INSERT INTO validator_stakes (validator, stake, status, updated_height) \
         VALUES ($1, 0, 'active', $2) ON CONFLICT (validator) DO NOTHING",
    )
    .bind(&validator)
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let stake: String = sqlx::query_scalar(
        "SELECT stake::text FROM validator_stakes WHERE validator = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let stake: u128 = pg_u128_str("validator_stakes.stake", &stake)?;
    let pct = percent.min(100) as u128;
    let stake_slashed = (stake / 100)
        .saturating_mul(pct)
        .saturating_add((stake % 100) * pct / 100);
    sqlx::query(
        "UPDATE validator_stakes SET stake = stake - $2::numeric, \
         status = 'suspended', updated_height = $3, \
         suspended_at_height = $3 WHERE validator = $1",
    )
    .bind(&validator)
    .bind(stake_slashed.to_string())
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    // C1-8: also slash any active unbonding entries belonging to this
    // validator so unstaking before equivocation is detected cannot
    // shield funds from penalty.
    let unbonding_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, amount::text FROM validator_unbonding \
         WHERE validator = $1 ORDER BY id ASC FOR UPDATE",
    )
    .bind(&validator)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let mut unbonding_slashed: u128 = 0;
    for (uid, amt_str) in unbonding_rows {
        // Batch 39: parse-failed amount used to become 0,
        // cut 0, remainder 0 -> row DELETED, funds destroyed.
        let amt: u128 = pg_u128_str("validator_unbonding.amount", &amt_str)?;
        let cut = (amt / 100)
            .saturating_mul(pct)
            .saturating_add((amt % 100) * pct / 100);
        let rem = amt.saturating_sub(cut);
        unbonding_slashed = unbonding_slashed.saturating_add(cut);
        if rem == 0 {
            sqlx::query("DELETE FROM validator_unbonding WHERE id = $1")
                .bind(uid)
                .execute(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            sqlx::query(
                "UPDATE validator_unbonding SET amount = $2::numeric, slashed = TRUE WHERE id = $1",
            )
            .bind(uid)
            .bind(rem.to_string())
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        }
    }

    let total_slashed = stake_slashed.saturating_add(unbonding_slashed);
    if total_slashed > 0 {
        sqlx::query(
            "INSERT INTO accounts (address, balance, nonce, sequence) \
             VALUES ('system:treasury', $1::numeric, 0, 0) \
             ON CONFLICT (address) DO UPDATE \
             SET balance = accounts.balance + EXCLUDED.balance",
        )
        .bind(total_slashed.to_string())
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok((total_slashed, stake - stake_slashed))
}

/// Shared unsuspend rule check (memory + Postgres paths): the
/// validator must be suspended, the cooldown since suspension must
/// have passed at `height`, and remaining stake must meet
/// `min_stake`. Returns the effective suspension height used.
/// `suspended_at_height` is `None` only for pre-phase-6
/// suspensions; `updated_height` is the deterministic fallback.
fn check_unsuspend(
    validator: &str,
    status: &str,
    stake: u128,
    suspended_at_height: Option<u64>,
    updated_height: u64,
    height: u64,
    cooldown_blocks: u64,
    min_stake: u128,
) -> Result<u64, String> {
    if status != "suspended" {
        return Err(format!(
            "validator {} is not suspended (status: {})",
            validator, status
        ));
    }
    let suspended_at = suspended_at_height.unwrap_or(updated_height);
    let eligible_at = suspended_at.saturating_add(cooldown_blocks);
    if height < eligible_at {
        return Err(format!(
            "validator {} suspended at height {}; unsuspend cooldown \
             {} blocks not passed at height {} (eligible at height {})",
            validator, suspended_at, cooldown_blocks, height, eligible_at
        ));
    }
    if stake < min_stake {
        return Err(format!(
            "validator {} stake {} below minimum {} required to unsuspend; \
             top up stake first",
            validator, stake, min_stake
        ));
    }
    Ok(suspended_at)
}

async fn validator_unsuspend_pg(
    conn: &mut PgConnection,
    validator: String,
    height: u64,
    cooldown_blocks: u64,
    min_stake: u128,
) -> Result<(u128, u64), String> {
    let row: Option<(String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT stake::text, status, updated_height, suspended_at_height \
         FROM validator_stakes WHERE validator = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let (stake, status, updated_height, suspended_at) = match row {
        Some((s, status, updated, suspended)) => (
            pg_u128_str("validator_stakes.stake", &s)?,
            status,
            pg_u64_nonneg("validator_stakes.updated_height", updated)?,
            pg_opt_u64_nonneg("validator_stakes.suspended_at_height", suspended)?,
        ),
        None => return Err(format!("no stake record for validator {}", validator)),
    };
    let suspended_at = check_unsuspend(
        &validator,
        &status,
        stake,
        suspended_at,
        updated_height,
        height,
        cooldown_blocks,
        min_stake,
    )?;
    sqlx::query(
        "UPDATE validator_stakes SET status = 'active', \
         suspended_at_height = NULL, updated_height = $2 \
         WHERE validator = $1",
    )
    .bind(&validator)
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok((stake, suspended_at))
}

fn check_unjail(
    validator: &str,
    status: &str,
    jailed: bool,
    stake: u128,
    jailed_at_height: Option<u64>,
    updated_height: u64,
    height: u64,
    cooldown_blocks: u64,
    min_stake: u128,
) -> Result<u64, String> {
    if status == "suspended" {
        return Err(format!(
            "validator {} is slashed/suspended; operator /validator/unsuspend required",
            validator
        ));
    }
    if !jailed {
        return Err(format!("validator {} is not jailed", validator));
    }
    let jailed_at = jailed_at_height.unwrap_or(updated_height);
    let eligible_at = jailed_at.saturating_add(cooldown_blocks);
    if height < eligible_at {
        return Err(format!(
            "validator {} jailed at height {}; unjail cooldown {} blocks not passed at height {} (eligible at height {})",
            validator, jailed_at, cooldown_blocks, height, eligible_at
        ));
    }
    if stake < min_stake {
        return Err(format!(
            "validator {} stake {} below minimum {} required to unjail; top up stake first",
            validator, stake, min_stake
        ));
    }
    Ok(jailed_at)
}

async fn validator_unjail_pg(
    conn: &mut PgConnection,
    validator: String,
    height: u64,
    cooldown_blocks: u64,
    min_stake: u128,
) -> Result<(u128, u64), String> {
    let row: Option<(String, String, bool, i64, Option<i64>)> = sqlx::query_as(
        "SELECT stake::text, status, jailed, updated_height, jailed_at_height \
         FROM validator_stakes WHERE validator = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let (stake, status, jailed, updated_height, jailed_at) = match row {
        Some((s, status, jailed, updated, jailed_at)) => (
            pg_u128_str("validator_stakes.stake", &s)?,
            status,
            jailed,
            pg_u64_nonneg("validator_stakes.updated_height", updated)?,
            pg_opt_u64_nonneg("validator_stakes.jailed_at_height", jailed_at)?,
        ),
        None => return Err(format!("no stake record for validator {}", validator)),
    };
    let jailed_at = check_unjail(
        &validator,
        &status,
        jailed,
        stake,
        jailed_at,
        updated_height,
        height,
        cooldown_blocks,
        min_stake,
    )?;
    sqlx::query(
        "UPDATE validator_stakes SET jailed = FALSE, jailed_at_height = NULL, \
         signed_blocks_window = 0, missed_blocks_window = 0, updated_height = $2 \
         WHERE validator = $1",
    )
    .bind(&validator)
    .bind(pg_i64("height", height)?)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok((stake, jailed_at))
}

async fn record_block_liveness_pg(
    conn: &mut PgConnection,
    active_validators: Vec<String>,
    signers: HashSet<String>,
    height: u64,
    window_blocks: u64,
    max_missed_pct: u64,
) -> Result<Vec<String>, String> {
    let window = window_blocks.max(1);
    let max_missed_pct = max_missed_pct.clamp(1, 99);
    let mut newly_jailed = Vec::new();
    for validator in active_validators {
        let row: Option<(String, bool, i64, i64)> = sqlx::query_as(
            "SELECT status, jailed, signed_blocks_window, missed_blocks_window \
             FROM validator_stakes WHERE validator = $1 FOR UPDATE",
        )
        .bind(&validator)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        let Some((status, jailed, signed_raw, missed_raw)) = row else {
            continue;
        };
        if status != "active" || jailed {
            continue;
        }
        let mut signed = pg_u64_nonneg("validator_stakes.signed_blocks_window", signed_raw)?;
        let mut missed = pg_u64_nonneg("validator_stakes.missed_blocks_window", missed_raw)?;
        if signers.contains(&validator) {
            signed = signed.saturating_add(1);
        } else {
            missed = missed.saturating_add(1);
        }
        let total = signed.saturating_add(missed);
        if total >= window {
            let should_jail = (missed as u128) * 100 > (total as u128) * (max_missed_pct as u128);
            if should_jail {
                newly_jailed.push(validator.clone());
                sqlx::query(
                    "UPDATE validator_stakes SET jailed = TRUE, jailed_at_height = $2, \
                     signed_blocks_window = 0, missed_blocks_window = 0, updated_height = $2 \
                     WHERE validator = $1",
                )
                .bind(&validator)
                .bind(pg_i64("height", height)?)
                .execute(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
            } else {
                sqlx::query(
                    "UPDATE validator_stakes SET signed_blocks_window = 0, \
                     missed_blocks_window = 0 WHERE validator = $1",
                )
                .bind(&validator)
                .execute(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
            }
        } else {
            sqlx::query(
                "UPDATE validator_stakes SET signed_blocks_window = $2, \
                 missed_blocks_window = $3 WHERE validator = $1",
            )
            .bind(&validator)
            .bind(signed as i64)
            .bind(missed as i64)
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(newly_jailed)
}

async fn process_unbonding_pg(
    conn: &mut PgConnection,
    height: u64,
) -> Result<Vec<(String, u128)>, String> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, validator, amount::text FROM validator_unbonding \
         WHERE release_height <= $1 ORDER BY id ASC FOR UPDATE",
    )
    .bind(pg_i64("height", height)?)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    // Validate every amount BEFORE crediting/deleting any
    // row: a corrupt amount must not release as 0 in the
    // receipt while SQL credits the raw numeric.
    let mut parsed: Vec<(i64, String, String, u128)> = Vec::with_capacity(rows.len());
    for (id, validator, amount) in rows {
        let amt = pg_u128_str("validator_unbonding.amount", &amount)?;
        parsed.push((id, validator, amount, amt));
    }
    let mut released = Vec::new();
    for (id, validator, amount, amt) in &parsed {
        sqlx::query(
            "INSERT INTO accounts (address, balance, nonce, sequence) \
             VALUES ($1, $2::numeric, 0, 0) \
             ON CONFLICT (address) DO UPDATE \
             SET balance = accounts.balance + EXCLUDED.balance",
        )
        .bind(validator)
        .bind(amount)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        sqlx::query("DELETE FROM validator_unbonding WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        released.push((validator.clone(), *amt));
    }
    Ok(released)
}

#[derive(Debug, FromRow)]
struct AccountRow {
    balance: BigDecimal,
    nonce: BigDecimal,
    sequence: i64,
}

#[derive(Debug, FromRow)]
struct NonceRow {
    nonce: BigDecimal,
}

#[derive(Debug, FromRow)]
struct BlockRow {
    height: i64,
    hash: String,
    prev_hash: String,
    ts: i64,
    tx_count: i32,
}

/// Batch 40: validated PG row -> domain conversions for the
/// read paths. Negative height/tx_count/sequence or a
/// negative/fractional amount is corrupt state, not 0.
fn pg_block_info(row: BlockRow) -> Result<BlockInfo, String> {
    Ok(BlockInfo {
        height: pg_u64_nonneg("blocks.height", row.height)? as u128,
        hash: row.hash,
        prev_hash: row.prev_hash,
        ts: row.ts,
        tx_count: i32::try_from(pg_u64_nonneg("blocks.tx_count", row.tx_count as i64)?)
            .map_err(|_| format!("corrupt blocks.tx_count: {}", row.tx_count))?,
    })
}

fn pg_tx_info(row: TxRow) -> Result<TxInfo, String> {
    Ok(TxInfo {
        hash: row.hash,
        height: pg_u64_nonneg("transactions.height", row.height)? as u128,
        from_addr: row.from_addr,
        to_addr: row.to_addr,
        amount: pg_u128_dec("transactions.amount", &row.amount)?.to_string(),
        fee: pg_u128_dec("transactions.fee", &row.fee)?.to_string(),
        sequence: pg_u64_nonneg("transactions.sequence", row.sequence)? as i64,
        status: row.status,
        ts: row.ts,
    })
}

#[derive(Debug, FromRow)]
struct TxRow {
    hash: String,
    height: i64,
    from_addr: String,
    to_addr: String,
    amount: BigDecimal,
    fee: BigDecimal,
    sequence: i64,
    status: String,
    ts: i64,
}

#[derive(Debug, FromRow)]
struct WasmContractRow {
    contract_id: String,
    bytecode: Vec<u8>,
    commitment: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BlockInfo {
    pub height: u128,
    pub hash: String,
    pub prev_hash: String,
    pub ts: i64,
    pub tx_count: i32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TxInfo {
    pub hash: String,
    pub height: u128,
    pub from_addr: String,
    pub to_addr: String,
    pub amount: String,
    pub fee: String,
    pub sequence: i64,
    pub status: String,
    pub ts: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WasmContractInfo {
    pub contract_id: String,
    pub bytecode: Vec<u8>,
    pub commitment: Vec<u8>,
}

/// Batch 27: which storage backend `WorldState::new` opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageSelection {
    Postgres,
    EmbeddedKv,
}

/// Batch 27 storage selection (architecture change authorized
/// by Zahran, 21 Dec 2026: Postgres -> embedded KV).
///
/// - `NUSA_STORAGE=postgres` -> Postgres (legacy, rollback path).
/// - `NUSA_STORAGE=rocksdb|kv|redb|embedded` -> embedded KV
///   (redb today; `rocksdb` accepted as the authorized name).
/// - Unset: a node with `DATABASE_URL` configured is an existing
///   Postgres node and stays on Postgres (never silently reset
///   its chain by opening an empty KV file); a fresh node with
///   no `DATABASE_URL` defaults to embedded KV.
/// - Anything else fails closed.
pub fn resolve_storage_selection(
    nusa_storage: Option<&str>,
    database_url: Option<&str>,
) -> Result<StorageSelection, String> {
    match nusa_storage.map(|v| v.trim().to_ascii_lowercase()) {
        Some(v) if v == "postgres" || v == "pg" => Ok(StorageSelection::Postgres),
        Some(v) if ["rocksdb", "kv", "redb", "embedded"].contains(&v.as_str()) => {
            Ok(StorageSelection::EmbeddedKv)
        }
        Some(v) if v.is_empty() => resolve_storage_selection(None, database_url),
        Some(v) => Err(format!(
            "NUSA_STORAGE={:?} tidak dikenal (pakai postgres|rocksdb|kv|redb)",
            v
        )),
        None => match database_url {
            Some(url) if !url.trim().is_empty() => Ok(StorageSelection::Postgres),
            _ => Ok(StorageSelection::EmbeddedKv),
        },
    }
}

/// Default embedded-KV file path (`NUSA_KV_PATH` overrides).
pub fn default_kv_path() -> std::path::PathBuf {
    std::env::var("NUSA_KV_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("data/nusa-kv.redb"))
}

impl WorldState {
    /// Open the configured storage backend (batch 27):
    /// `NUSA_STORAGE=postgres|rocksdb|kv|redb`, defaulting to
    /// Postgres for existing nodes (DATABASE_URL set) and to
    /// embedded KV for fresh nodes. See
    /// [`resolve_storage_selection`].
    pub async fn new() -> Self {
        let selection = resolve_storage_selection(
            std::env::var("NUSA_STORAGE").ok().as_deref(),
            std::env::var("DATABASE_URL").ok().as_deref(),
        )
        .unwrap_or_else(|e| panic!("{}", e));
        match selection {
            StorageSelection::Postgres => Self::new_postgres().await,
            StorageSelection::EmbeddedKv => {
                let path = default_kv_path();
                println!("🗄️  Storage: embedded KV (redb) at {}", path.display());
                Self::new_kv(&path)
                    .await
                    .unwrap_or_else(|e| panic!("gagal membuka embedded KV: {}", e))
            }
        }
    }

    /// Batch 27: open (creating if absent) the embedded-KV
    /// backend at `path`. Loads the persisted collections
    /// (checksum-verified, fail-closed on corruption), ensures
    /// the genesis block, runs the partial-block check, and
    /// spawns the background flusher that persists direct
    /// (non-transactional) mutations within ~250 ms.
    pub async fn new_kv(path: &std::path::Path) -> Result<Self, String> {
        let store = crate::core::kv_store::open_kv_store(path)?;
        let (db, last_persisted, legacy_col_keys) = kv_load_memory_db(store.as_ref())?;
        let kv = Arc::new(KvBackend {
            db: Arc::new(Mutex::new(db)),
            store,
            last_persisted: Mutex::new(last_persisted),
            legacy_col_keys: Mutex::new(legacy_col_keys),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            last_encode_count: std::sync::atomic::AtomicUsize::new(0),
        });
        let state = Self {
            backend: Backend::Kv(kv.clone()),
            tx_ctx: Arc::new(TxContext::default()),
            account_cache: Arc::new(super::state_cache::AccountReadCache::from_env()),
            merkle_cache: Arc::new(std::sync::Mutex::new(MerkleProofCache::default())),
            pg_merkle_lock: Arc::new(tokio::sync::Mutex::new(())),
            pg_merkle_owner: None,
        };
        state.ensure_genesis_block().await?;
        state.check_no_partial_block().await;
        state.persist_kv().await?;
        // Background flusher: persists direct mutations made
        // outside a block transaction / op savepoint (auth-nonce
        // claims, pending-op admission, consensus WAL, local
        // module-state saves). It only runs when it can take the
        // persist gate without waiting, so it can never write
        // uncommitted block/op state. Weak ref: the task ends
        // when the last WorldState clone is dropped.
        let weak = Arc::downgrade(&kv);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let Some(kv) = weak.upgrade() else { break };
                if let Ok(_gate) = kv.gate.clone().try_lock_owned() {
                    if let Err(e) = kv.persist_locked() {
                        eprintln!("⚠️ kv background flush gagal (akan dicoba lagi): {}", e);
                    }
                }
            }
        });
        Ok(state)
    }

    /// Legacy Postgres backend (`NUSA_STORAGE=postgres`):
    /// unchanged pre-batch-27 behavior, kept as the rollback
    /// path and for existing nodes until they migrate with the
    /// `migrate-storage` tool.
    pub async fn new_postgres() -> Self {
        let database_url =
            std::env::var("DATABASE_URL").expect("DATABASE_URL tidak ketemu. Pastikan .env ada");

        let db = PgPoolOptions::new()
            .max_connections(10)
            .connect(&database_url)
            .await
            .expect("Gagal connect ke Postgres");

        // pastiin tabel ada
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS accounts (
              address TEXT PRIMARY KEY,
              balance NUMERIC(78,0) NOT NULL,
              nonce NUMERIC(78,0) NOT NULL DEFAULT 0,
              sequence BIGINT NOT NULL DEFAULT 0
            );
            "#,
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema accounts");
        // Backfill if column added later
        sqlx::query(r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS nonce NUMERIC(78,0) NOT NULL DEFAULT 0"#)
            .execute(&db)
            .await
            .expect("Gagal menambah kolom nonce");
        sqlx::query(
            r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS sequence BIGINT NOT NULL DEFAULT 0"#,
        )
        .execute(&db)
        .await
        .expect("Gagal menambah kolom sequence");

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS blocks (
              height BIGINT PRIMARY KEY,
              hash TEXT NOT NULL,
              prev_hash TEXT NOT NULL,
              ts BIGINT NOT NULL,
              tx_count INT NOT NULL
            );
            "#,
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema blocks");

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS transactions (
              hash TEXT PRIMARY KEY,
              height BIGINT NOT NULL,
              from_addr TEXT NOT NULL,
              to_addr TEXT NOT NULL,
              amount NUMERIC(78,0) NOT NULL,
              fee NUMERIC(78,0) NOT NULL,
              sequence BIGINT NOT NULL,
              status TEXT NOT NULL,
              ts BIGINT NOT NULL
            );
            "#,
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema transactions");

        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS wasm_contracts (
              contract_id TEXT PRIMARY KEY,
              bytecode BYTEA NOT NULL,
              commitment BYTEA NOT NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            "#,
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema wasm_contracts");

        // Phase 2: persistent module state (token/DEX/lending/stablecoin/
        // marketplace/bridge/rollups/gamefi snapshots) + governance tables.
        for ddl in [
            r#"CREATE TABLE IF NOT EXISTS module_state (
              module TEXT PRIMARY KEY,
              state JSONB NOT NULL,
              updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )"#,
            r#"CREATE TABLE IF NOT EXISTS governance_proposals (
              id BIGSERIAL PRIMARY KEY,
              title TEXT NOT NULL,
              description TEXT NOT NULL,
              proposer TEXT NOT NULL,
              amount NUMERIC(78,0) NOT NULL DEFAULT 0,
              recipient TEXT,
              votes_for BIGINT NOT NULL DEFAULT 0,
              votes_against BIGINT NOT NULL DEFAULT 0,
              status TEXT NOT NULL DEFAULT 'active',
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              voting_ends_at TIMESTAMPTZ NOT NULL,
              executed_at TIMESTAMPTZ
            )"#,
            r#"CREATE TABLE IF NOT EXISTS governance_votes (
              id BIGSERIAL PRIMARY KEY,
              proposal_id BIGINT NOT NULL REFERENCES governance_proposals(id),
              voter TEXT NOT NULL,
              vote_for BOOLEAN NOT NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              UNIQUE(proposal_id, voter)
            )"#,
            // Phase 3: signed-request nonce replay protection + full
            // block payloads (for block sync / re-execution).
            r#"CREATE TABLE IF NOT EXISTS auth_nonces (
              address TEXT NOT NULL,
              nonce BIGINT NOT NULL,
              used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
              PRIMARY KEY (address, nonce)
            )"#,
            r#"CREATE TABLE IF NOT EXISTS block_data (
              height BIGINT PRIMARY KEY,
              payload JSONB NOT NULL
            )"#,
            // Phase 5: persisted pending module ops + receipts,
            // validator staking/unbonding/slashing, epoch validator
            // sets. Pending rows are deleted in the same transaction
            // that inserts the finalized receipt (status stays
            // 'pending' while present). Receipts are retained
            // indefinitely unless MODULE_RECEIPT_RETENTION_BLOCKS > 0.
            r#"CREATE TABLE IF NOT EXISTS module_ops_pending (
              op_id TEXT PRIMARY KEY,
              payload JSONB NOT NULL,
              status TEXT NOT NULL DEFAULT 'pending',
              received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )"#,
            r#"CREATE TABLE IF NOT EXISTS module_receipts (
              op_id TEXT PRIMARY KEY,
              height BIGINT NOT NULL,
              idx BIGINT NOT NULL,
              success BOOLEAN NOT NULL,
              http_status INT NOT NULL,
              response JSONB NOT NULL,
              signer TEXT NOT NULL DEFAULT '',
              path TEXT NOT NULL DEFAULT ''
            )"#,
            r#"CREATE TABLE IF NOT EXISTS validator_stakes (
              validator TEXT PRIMARY KEY,
              stake NUMERIC(78,0) NOT NULL DEFAULT 0,
              status TEXT NOT NULL DEFAULT 'active',
              updated_height BIGINT NOT NULL DEFAULT 0
            )"#,
            r#"CREATE TABLE IF NOT EXISTS validator_unbonding (
              id BIGSERIAL PRIMARY KEY,
              validator TEXT NOT NULL,
              amount NUMERIC(78,0) NOT NULL,
              release_height BIGINT NOT NULL,
              slashed BOOLEAN NOT NULL DEFAULT FALSE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS slashed_evidence (
              evidence_hash TEXT PRIMARY KEY,
              validator TEXT NOT NULL,
              height BIGINT NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS validator_epochs (
              epoch BIGINT PRIMARY KEY,
              validators JSONB NOT NULL,
              effective_height BIGINT NOT NULL,
              weights JSONB NOT NULL DEFAULT '{}'::jsonb
            )"#,
            r#"CREATE TABLE IF NOT EXISTS consensus_wal (
              node_id TEXT PRIMARY KEY,
              height BIGINT NOT NULL DEFAULT 0,
              round BIGINT NOT NULL DEFAULT 0,
              wal_json JSONB NOT NULL DEFAULT '{}'::jsonb,
              updated_at BIGINT NOT NULL DEFAULT 0
            )"#,
        ] {
            sqlx::query(ddl)
                .execute(&db)
                .await
                .expect("Gagal memastikan schema phase2");
        }
        // Phase 6 columns on pre-existing tables. No backfill of
        // suspended_at_height: a boot-time backfill from
        // updated_height could differ between nodes upgrading at
        // different heights; unsuspend falls back to updated_height
        // deterministically at execution time instead (see
        // ValidatorStake docs).
        for ddl in [
            "ALTER TABLE validator_stakes \
             ADD COLUMN IF NOT EXISTS suspended_at_height BIGINT",
            "ALTER TABLE validator_stakes \
             ADD COLUMN IF NOT EXISTS jailed BOOLEAN NOT NULL DEFAULT FALSE",
            "ALTER TABLE validator_stakes \
             ADD COLUMN IF NOT EXISTS jailed_at_height BIGINT",
            "ALTER TABLE validator_stakes \
             ADD COLUMN IF NOT EXISTS signed_blocks_window BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE validator_stakes \
             ADD COLUMN IF NOT EXISTS missed_blocks_window BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE validator_epochs \
             ADD COLUMN IF NOT EXISTS weights JSONB NOT NULL DEFAULT '{}'::jsonb",
            "ALTER TABLE validator_unbonding \
             ADD COLUMN IF NOT EXISTS slashed BOOLEAN NOT NULL DEFAULT FALSE",
        ] {
            sqlx::query(ddl)
                .execute(&db)
                .await
                .expect("Gagal memastikan schema phase6");
        }

        // Batch 60: additive dirty-tracking schema +
        // triggers (idempotent; safe on a pre-60 database)
        // and this process's owner claim. A failure here
        // must not brick boot: the root path detects the
        // missing schema, full-scans, and retries repair —
        // fail-closed on correctness, never on liveness.
        // The first root after boot full-scans regardless
        // (no in-memory base tree), so writes that predate
        // the triggers are never trusted incrementally.
        let pg_merkle_owner = format!(
            "pid{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        );
        for &ddl in PG_MERKLE_DIRTY_DDL {
            if let Err(e) = sqlx::query(ddl).execute(&db).await {
                eprintln!(
                    "⚠️ merkle dirty-tracking DDL gagal (root akan \
                     full-scan + repair): {}",
                    e
                );
                break;
            }
        }
        if let Err(e) = sqlx::query(
            "INSERT INTO merkle_dirty_meta (id, owner) VALUES (1, $1) \
             ON CONFLICT (id) DO UPDATE SET owner = EXCLUDED.owner",
        )
        .bind(&pg_merkle_owner)
        .execute(&db)
        .await
        {
            eprintln!(
                "⚠️ merkle dirty owner claim gagal (root akan \
                 full-scan + repair): {}",
                e
            );
        }

        let state = Self {
            backend: Backend::Pg(db),
            tx_ctx: Arc::new(TxContext::default()),
            account_cache: Arc::new(super::state_cache::AccountReadCache::from_env()),
            merkle_cache: Arc::new(std::sync::Mutex::new(MerkleProofCache::default())),
            pg_merkle_lock: Arc::new(tokio::sync::Mutex::new(())),
            pg_merkle_owner: Some(pg_merkle_owner),
        };
        state
            .ensure_genesis_block()
            .await
            .unwrap_or_else(|e| panic!("genesis block initialization refused: {}", e));
        state.check_no_partial_block().await;
        state
    }

    /// Postgres pool for modules that run their own parameterized queries
    /// (governance). None on the in-memory backend.
    ///
    /// Phase 6 warning: queries run on this pool do NOT join the
    /// ambient block transaction — they autocommit on separate
    /// connections and would survive a block rollback / crash.
    /// Handlers executing inside block apply must use
    /// [`Self::with_db_unit`] instead (governance migration pending
    /// in the handler owner; logged once per process below).
    /// Whether this state is backed by Postgres (vs the in-memory
    /// test backend). Handlers that migrated to
    /// [`Self::with_db_unit`] use this for their "requires
    /// Postgres" pre-check instead of `pool()`, which would log a
    /// bypass warning during block apply.
    pub fn is_postgres(&self) -> bool {
        matches!(self.backend, Backend::Pg(_))
    }

    pub fn pool(&self) -> Option<PgPool> {
        if self.ambient_tx_active() {
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::SeqCst) {
                eprintln!(
                    "⛔ WorldState::pool() used during block apply/speculation: \
                     raw pool queries bypass the ambient block transaction and \
                     are NOT atomic with the block. Migrate the caller to \
                     WorldState::with_db_unit."
                );
            }
        }
        self.pg().cloned()
    }

    /// Persist a module's full state snapshot (JSON) — phase 2 modules
    /// (token, marketplace, dex, lending, stablecoin, bridge, rollups,
    /// gamefi) snapshot after mutations and restore on startup, so their
    /// state survives restarts instead of living only in HashMaps.
    pub async fn save_module_state(
        &self,
        module: &str,
        state: &serde_json::Value,
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.module_state.insert(module.to_string(), state.clone());
            return Ok(());
        }
        sqlx::query(
            r#"INSERT INTO module_state (module, state, updated_at)
               VALUES ($1, $2, NOW())
               ON CONFLICT (module) DO UPDATE
               SET state = EXCLUDED.state, updated_at = NOW()"#,
        )
        .bind(module)
        .bind(state)
        .exec_on(self)
        .await
        .map_err(|e| format!("save_module_state({}): {}", module, e))?;
        Ok(())
    }

    pub async fn save_module_states(
        &self,
        states: &[(String, serde_json::Value)],
    ) -> Result<(), String> {
        if states.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for (m, v) in states {
                db.module_state.insert(m.clone(), v.clone());
            }
            return Ok(());
        }
        let modules: Vec<String> = states.iter().map(|(m, _)| m.clone()).collect();
        let values: Vec<serde_json::Value> = states.iter().map(|(_, v)| v.clone()).collect();
        sqlx::query(
            r#"INSERT INTO module_state (module, state, updated_at)
               SELECT m, s, NOW() FROM UNNEST($1::text[], $2::jsonb[]) AS t(m, s)
               ON CONFLICT (module) DO UPDATE
               SET state = EXCLUDED.state, updated_at = NOW()"#,
        )
        .bind(&modules)
        .bind(&values)
        .exec_on(self)
        .await
        .map_err(|e| format!("save_module_states: {}", e))?;
        Ok(())
    }

    /// Apply the complete row delta as one storage mutation. A deletion
    /// wins if a key appears in both lists (the former write-then-delete
    /// behavior). Keep the PostgreSQL statement's target sets disjoint:
    /// modifying the same row twice in a data-modifying CTE is undefined.
    /// The caller still serializes reading the old state and computing
    /// the delta; this guarantees write/delete atomicity, not isolation
    /// of a multi-call read/modify/write sequence.
    pub(crate) async fn apply_module_state_delta(
        &self,
        writes: &[(String, serde_json::Value)],
        deletes: &[String],
    ) -> Result<(), String> {
        if writes.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        let deleted: HashSet<&str> = deletes.iter().map(String::as_str).collect();
        let mut keys = HashSet::new();
        let mut modules = Vec::new();
        let mut values = Vec::new();
        for (key, value) in writes {
            if deleted.contains(key.as_str()) {
                continue;
            }
            if !keys.insert(key.as_str()) {
                return Err(format!("duplicate module state delta key: {key}"));
            }
            modules.push(key.clone());
            values.push(value.clone());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for (key, value) in modules.into_iter().zip(values) {
                db.module_state.insert(key, value);
            }
            for key in deletes {
                db.module_state.remove(key);
            }
            return Ok(());
        }
        // Both actions are part of the same SQL statement, whether
        // autocommitted or inside an ambient transaction/savepoint.
        sqlx::query(
            r#"WITH written AS (
                   INSERT INTO module_state (module, state, updated_at)
                   SELECT m, s, NOW() FROM UNNEST($1::text[], $2::jsonb[]) AS t(m, s)
                   ON CONFLICT (module) DO UPDATE
                   SET state = EXCLUDED.state, updated_at = NOW()
                   RETURNING module
               )
               DELETE FROM module_state WHERE module = ANY($3::text[])"#,
        )
        .bind(&modules)
        .bind(&values)
        .bind(deletes)
        .exec_on(self)
        .await
        .map_err(|e| format!("apply_module_state_delta: {}", e))?;
        Ok(())
    }

    pub async fn load_module_state(
        &self,
        module: &str,
    ) -> Result<Option<serde_json::Value>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.module_state.get(module).cloned());
        }
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as(r#"SELECT state FROM module_state WHERE module = $1"#)
                .bind(module)
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("load_module_state({}): {}", module, e))?;
        Ok(row.map(|r| r.0))
    }

    /// Read a bounded caller-selected set of module rows in one storage
    /// query, without loading all retained receipts or unrelated state.
    pub(crate) async fn load_module_states_exact(
        &self,
        keys: &[String],
    ) -> Result<Vec<(String, serde_json::Value)>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(keys
                .iter()
                .filter_map(|key| db.module_state.get(key).map(|v| (key.clone(), v.clone())))
                .collect());
        }
        sqlx::query_as("SELECT module, state FROM module_state WHERE module = ANY($1)")
            .bind(keys)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("load_module_states_exact: {}", e))
    }

    /// Delete one module-state row (batch 78: pruned EVM
    /// account rows and the migrated legacy EVM blob). The
    /// Merkle dirty tracking (TrackedMap remove / PG trigger)
    /// records the leaf removal on both backends.
    pub async fn delete_module_state(&self, module: &str) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.module_state.remove(module);
            return Ok(());
        }
        sqlx::query("DELETE FROM module_state WHERE module = $1")
            .bind(module)
            .exec_on(self)
            .await
            .map_err(|e| format!("delete_module_state({}): {}", module, e))?;
        Ok(())
    }

    /// Batch 81: all module-state rows whose key starts with
    /// `prefix`, sorted by key. Backs the per-entity row
    /// layer (`core::module_rows`); joins the ambient block
    /// transaction on Postgres like every other module-state
    /// read, so speculative execution sees its own row writes.
    pub async fn load_module_states_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, serde_json::Value)>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<(String, serde_json::Value)> = db
                .module_state
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            return Ok(out);
        }
        sqlx::query_as(
            "SELECT module, state FROM module_state \
             WHERE starts_with(module, $1) ORDER BY module COLLATE \"C\" ASC",
        )
        .bind(prefix)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("load_module_states_with_prefix({}): {}", prefix, e))
    }

    /// Batch 81: delete many module-state rows in one statement
    /// (pruned entity rows + migrated legacy blob).
    pub async fn delete_module_states(&self, modules: &[String]) -> Result<(), String> {
        if modules.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for m in modules {
                db.module_state.remove(m);
            }
            return Ok(());
        }
        sqlx::query("DELETE FROM module_state WHERE module = ANY($1)")
            .bind(modules)
            .exec_on(self)
            .await
            .map_err(|e| format!("delete_module_states: {}", e))?;
        Ok(())
    }

    pub async fn load_tokenomics_state(&self) -> Result<TokenomicsState, String> {
        // Batch 81: per-entity rows (legacy blob still loads).
        match super::module_rows::load_module_snapshot(self, TOKENOMICS_STATE_KEY).await? {
            Some(v) => TokenomicsState::from_json(&v),
            None => Ok(TokenomicsState::default()),
        }
    }

    pub async fn save_tokenomics_state(&self, s: &TokenomicsState) -> Result<(), String> {
        super::module_rows::save_module_snapshot(self, TOKENOMICS_STATE_KEY, &s.to_json())
            .await
            .map(|_| ())
    }

    /// Create account with `balance` only if absent; returns whether
    /// it was created. Genesis helper (see `apply_genesis_allocation`).
    async fn create_account_if_absent(&self, address: &str, balance: u128) -> Result<bool, String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            if db.accounts.contains_key(address) {
                return Ok(false);
            }
            db.accounts.insert(
                address.to_string(),
                MemAccount {
                    balance,
                    nonce: 0,
                    sequence: 0,
                },
            );
            drop(db);
            self.invalidate_account_cache();
            return Ok(true);
        }
        let result = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO NOTHING
            "#,
        )
        .bind(address)
        .bind(BigDecimal::from(balance))
        .exec_on(self)
        .await
        .map_err(|e| format!("create_account_if_absent({}): {}", address, e))?;
        self.invalidate_account_cache();
        Ok(result.rows_affected() == 1)
    }

    /// Accounted mint (gate 4): credit `amount` of NEW native units
    /// to `address`, counted in `total_minted`, strict fail-closed
    /// at the cap — if `total_minted + amount > MAX_SUPPLY` nothing
    /// is credited or counted. Reserve-first (tokenomics saved
    /// before the credit, rolled back best-effort if the credit
    /// fails) so a crash can over-count but never credit uncounted
    /// units. Caller MUST serialize against other mint/economics
    /// paths (execution/local-mutation guard or ambient block tx,
    /// as the faucet and miner already do): the load-check-save is
    /// not atomic across concurrent callers.
    pub async fn mint_with_cap(
        &self,
        address: &str,
        amount: u128,
        source: &str,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let mut tok = self.load_tokenomics_state().await?;
        let new_minted = tok
            .total_minted
            .checked_add(amount)
            .filter(|v| *v <= MAX_SUPPLY)
            .ok_or_else(|| {
                format!(
                "supply cap exceeded: {} mint of {} would bring total_minted {} over MAX_SUPPLY {}",
                source, amount, tok.total_minted, MAX_SUPPLY
            )
            })?;
        let prev = tok.clone();
        tok.total_minted = new_minted;
        self.save_tokenomics_state(&tok).await?;
        if let Err(e) = self.add_balance(address, amount).await {
            let _ = self.save_tokenomics_state(&prev).await;
            return Err(format!(
                "{} mint credit failed (reservation rolled back): {}",
                source, e
            ));
        }
        Ok(())
    }

    /// Apply one `GENESIS_ALLOCATIONS` entry under the supply
    /// invariant. Returns "credited" (new account funded),
    /// "backfilled" (account already existed without a marker —
    /// legacy unaccounted credit or crash between credit and
    /// accounting: counted now, NOT re-credited), or
    /// "already-counted" (restart no-op). Over-cap allocations and
    /// spec changes for an already-counted address fail closed with
    /// nothing credited or counted. Startup-only; caller serializes.
    pub async fn apply_genesis_allocation(
        &self,
        address: &str,
        amount: u128,
    ) -> Result<&'static str, String> {
        if address.starts_with("system:") {
            return Err(format!(
                "genesis allocation to system account {} rejected (system accounts are funded by tokenomics, not genesis spec)",
                address
            ));
        }
        if amount == 0 {
            return Ok("already-counted");
        }
        let mut tok = self.load_tokenomics_state().await?;
        if let Some(counted) = tok.genesis_allocations.get(address) {
            if *counted != amount {
                return Err(format!(
                    "genesis allocation for {} changed: {} already counted, spec now says {} (genesis spec is chain identity; refusing)",
                    address, counted, amount
                ));
            }
            return Ok("already-counted");
        }
        let new_minted = tok.total_minted.checked_add(amount).filter(|v| *v <= MAX_SUPPLY)
            .ok_or_else(|| format!(
                "genesis allocation over supply cap: {} for {} would bring total_minted {} over MAX_SUPPLY {}",
                amount, address, tok.total_minted, MAX_SUPPLY
            ))?;
        // Credit-if-absent BEFORE saving accounting: a crash in
        // between is healed on restart by the backfill branch
        // (account exists, no marker -> counted, not re-credited),
        // so the allocation is credited and counted exactly once.
        let created = self.create_account_if_absent(address, amount).await?;
        tok.total_minted = new_minted;
        tok.genesis_allocations.insert(address.to_string(), amount);
        self.save_tokenomics_state(&tok).await?;
        Ok(if created { "credited" } else { "backfilled" })
    }

    /// Sum of all account balances (native base units). Audit/test
    /// helper for the supply invariant; excludes validator stake /
    /// unbonding (debited from balances while staked), so on a chain
    /// with active stake `sum + stake + unbonding + burned == minted`
    /// is the full equality, not `sum + burned == minted`.
    pub async fn total_account_balances(&self) -> Result<u128, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db
                .accounts
                .values()
                .try_fold(0u128, |acc, a| acc.checked_add(a.balance))
                .ok_or_else(|| "account balances overflow u128".to_string());
        }
        let row: Option<(String,)> =
            sqlx::query_as("SELECT COALESCE(SUM(balance), 0)::text FROM accounts")
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("total_account_balances: {}", e))?;
        row.and_then(|r| r.0.parse::<u128>().ok())
            .ok_or_else(|| "total_account_balances: unparseable sum".to_string())
    }

    /// Deterministically mint capped halving block rewards (98% proposer, 2% UBI pool)
    /// and distribute transaction gas fees (30% UBI pool, 70% proposer; or after 50%
    /// supply minted: 50% burn, 30% UBI pool, 20% proposer).
    pub async fn apply_block_economics(
        &self,
        height: u64,
        block_ts: i64,
        proposer: &str,
        total_tx_fees: u128,
    ) -> Result<BlockEconomicsReceipt, String> {
        self.invalidate_cache_if_not_ambient();
        if height == 0 {
            return Ok(BlockEconomicsReceipt::default());
        }
        let mut tok = self.load_tokenomics_state().await?;
        if height <= tok.last_reward_height {
            return Ok(BlockEconomicsReceipt {
                height,
                ..BlockEconomicsReceipt::default()
            });
        }
        if tok.genesis_timestamp == 0 {
            tok.genesis_timestamp = block_ts;
        }
        let block_reward = capped_block_reward(height, tok.total_minted);
        let (validator_reward, ubi_reward) = split_block_reward(block_reward);
        tok.total_minted = tok.total_minted.saturating_add(block_reward);
        tok.total_block_rewards = tok.total_block_rewards.saturating_add(block_reward);

        let (validator_fees, ubi_fees, burned_fees) = split_tx_fee(total_tx_fees, tok.total_minted);
        tok.total_burned = tok.total_burned.saturating_add(burned_fees);
        tok.total_ubi_funded = tok
            .total_ubi_funded
            .saturating_add(ubi_reward)
            .saturating_add(ubi_fees);
        tok.total_validator_fees = tok.total_validator_fees.saturating_add(validator_fees);
        tok.last_reward_height = height;

        let validator_credit = validator_reward.saturating_add(validator_fees);
        if validator_credit > 0 && !proposer.trim().is_empty() {
            // Batch 76: delegators earn a pro-rata share of
            // the proposer's credit by active delegated stake
            // over total locked stake; the proposer keeps the
            // remainder (own-stake share + rounding dust), so
            // the split sums exactly to validator_credit and
            // supply accounting is unchanged. No commission.
            let delegations = self.load_delegations().await?;
            let active: Vec<&DelegationEntry> = delegations
                .iter()
                .filter(|d| d.validator == proposer && d.status == "active")
                .collect();
            let total_stake = self
                .validator_stake_record(proposer)
                .await?
                .map(|(stake, _)| stake)
                .unwrap_or(0);
            let mut paid: u128 = 0;
            if total_stake > 0 {
                for entry in &active {
                    let amount = entry.amount_u128()?;
                    let share = validator_credit
                        .checked_mul(amount)
                        .map(|v| v / total_stake)
                        .unwrap_or(0);
                    if share > 0 {
                        self.add_balance(&entry.delegator, share).await?;
                        paid = paid.saturating_add(share);
                    }
                }
            }
            let proposer_share = validator_credit.saturating_sub(paid.min(validator_credit));
            if proposer_share > 0 {
                self.add_balance(proposer, proposer_share).await?;
            }
        }
        let ubi_credit = ubi_reward.saturating_add(ubi_fees);
        if ubi_credit > 0 {
            self.add_balance(UBI_POOL_ACCOUNT, ubi_credit).await?;
        }
        self.save_tokenomics_state(&tok).await?;

        Ok(BlockEconomicsReceipt {
            height,
            block_reward,
            validator_reward,
            ubi_reward,
            validator_fees,
            ubi_fees,
            burned_fees,
        })
    }

    /// Route 1% of a smart contract deployment fee into `system:ubi-pool` (and 99% to `system:treasury`).
    pub async fn apply_contract_deploy_fee(
        &self,
        deployer: &str,
        deploy_fee: u128,
    ) -> Result<(u128, u128), String> {
        if deploy_fee == 0 {
            return Ok((0, 0));
        }
        let ubi_cut = contract_deploy_ubi_fee(deploy_fee);
        let treasury_cut = deploy_fee.saturating_sub(ubi_cut);
        if ubi_cut > 0 {
            self.transfer_balance(deployer, UBI_POOL_ACCOUNT, ubi_cut)
                .await?;
        }
        if treasury_cut > 0 {
            if let Err(e) = self
                .transfer_balance(deployer, TREASURY_ACCOUNT, treasury_cut)
                .await
            {
                if ubi_cut > 0 {
                    let _ = self
                        .transfer_balance(UBI_POOL_ACCOUNT, deployer, ubi_cut)
                        .await;
                }
                return Err(e);
            }
        }
        if ubi_cut > 0 {
            let booked = async {
                let mut tok = self.load_tokenomics_state().await?;
                tok.total_ubi_funded = tok.total_ubi_funded.saturating_add(ubi_cut);
                self.save_tokenomics_state(&tok).await
            }
            .await;
            if let Err(e) = booked {
                // Batch 23: never keep a fee whose bookkeeping
                // failed — refund both cuts before reporting.
                let _ = self
                    .refund_contract_deploy_fee(deployer, ubi_cut, treasury_cut)
                    .await;
                return Err(e);
            }
        }
        Ok((ubi_cut, treasury_cut))
    }

    /// Batch 23: reverse a deploy fee charged by
    /// [`Self::apply_contract_deploy_fee`] when the deploy then
    /// fails (persist/collision): treasury cut and UBI cut return
    /// to the deployer and `total_ubi_funded` is un-booked, so a
    /// failed deploy costs the deployer nothing. Best-effort per
    /// leg with the first error reported; legs that succeeded are
    /// not re-charged.
    pub async fn refund_contract_deploy_fee(
        &self,
        deployer: &str,
        ubi_cut: u128,
        treasury_cut: u128,
    ) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        if treasury_cut > 0 {
            if let Err(e) = self
                .transfer_balance(TREASURY_ACCOUNT, deployer, treasury_cut)
                .await
            {
                first_err.get_or_insert(e);
            }
        }
        if ubi_cut > 0 {
            match self
                .transfer_balance(UBI_POOL_ACCOUNT, deployer, ubi_cut)
                .await
            {
                Ok(_) => {
                    if let Ok(mut tok) = self.load_tokenomics_state().await {
                        tok.total_ubi_funded = tok.total_ubi_funded.saturating_sub(ubi_cut);
                        if let Err(e) = self.save_tokenomics_state(&tok).await {
                            first_err.get_or_insert(e);
                        }
                    }
                }
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Batch 66: release vested genesis units from a bucket
    /// (`"dev"` | `"founder"`) to `recipient`. This is a
    /// TRANSFER of already-counted genesis units — it never
    /// touches `total_minted`. Caller (core module-op execution)
    /// MUST have verified the multisig co-signatures for this
    /// exact (bucket, release_id, recipient, amount) and
    /// serializes execution (block execution / savepoint), so
    /// the load-check-transfer-save sequence is atomic with
    /// the block. Fails closed: unknown bucket, zero amount,
    /// system recipient, genesis not started, amount above
    /// vested-minus-released, or a spent `release_id`.
    pub async fn release_vested_allocation(
        &self,
        bucket: &str,
        release_id: &str,
        recipient: &str,
        amount: u128,
        now_ts: i64,
    ) -> Result<serde_json::Value, String> {
        let (account, allocation) = match bucket {
            "dev" => (DEV_FUND_ACCOUNT, DEV_FUND_GENESIS_ALLOCATION),
            "founder" => (FOUNDER_VESTING_ACCOUNT, FOUNDER_GENESIS_ALLOCATION),
            "community" => (COMMUNITY_AIRDROP_ACCOUNT, COMMUNITY_AIRDROP_ALLOCATION),
            other => return Err(format!("unknown vesting bucket {}", other)),
        };
        if amount == 0 {
            return Err("vesting release amount must be > 0".to_string());
        }
        if release_id.is_empty() || release_id.len() > 128 {
            return Err("vesting release_id must be 1..=128 chars".to_string());
        }
        if recipient.starts_with("system:") || recipient.trim().is_empty() {
            return Err("vesting release recipient must not be a system account".to_string());
        }
        let mut tok = self.load_tokenomics_state().await?;
        if tok.vesting_release_ids.contains(release_id) {
            return Err(format!("vesting release_id {} already spent", release_id));
        }
        if tok.genesis_timestamp <= 0 {
            return Err("vesting genesis timestamp not set yet".to_string());
        }
        let released = match bucket {
            "dev" => tok.dev_fund_released,
            "founder" => tok.founder_released,
            _ => tok.community_released,
        };
        let balance = self.try_get_balance(account).await?.unwrap_or(0);
        let (releasable, _locked, vested) =
            allocation_vesting(allocation, tok.genesis_timestamp, now_ts, balance, released);
        if amount > releasable {
            return Err(format!(
                "vesting release {} exceeds releasable {} for bucket {} (vested {}, already released {}, cliff {}mo + {} monthly)",
                amount, releasable, bucket, vested, released,
                VESTING_CLIFF_MONTHS, VESTING_RELEASE_MONTHS
            ));
        }
        // Bookkeeping first (reserve), then transfer; a failed
        // transfer rolls the reservation back best-effort. In
        // block execution both sit in the ambient transaction /
        // op savepoint, so failure there is atomic regardless.
        let prev = tok.clone();
        match bucket {
            "dev" => tok.dev_fund_released = tok.dev_fund_released.saturating_add(amount),
            "founder" => tok.founder_released = tok.founder_released.saturating_add(amount),
            _ => tok.community_released = tok.community_released.saturating_add(amount),
        }
        tok.vesting_release_ids.insert(release_id.to_string());
        self.save_tokenomics_state(&tok).await?;
        if let Err(e) = self.transfer_balance(account, recipient, amount).await {
            let _ = self.save_tokenomics_state(&prev).await;
            return Err(format!(
                "vesting release transfer failed (reservation rolled back): {}",
                e
            ));
        }
        Ok(serde_json::json!({
            "bucket": bucket,
            "release_id": release_id,
            "recipient": recipient,
            "amount": amount.to_string(),
            "vested_total": vested.to_string(),
            "released_total": (released + amount).to_string(),
            "releasable_remaining": (releasable - amount).to_string(),
        }))
    }

    /// Public supply & emission metrics computed deterministically from `WorldState`.
    pub async fn supply_summary(&self, now_ts: i64) -> Result<serde_json::Value, String> {
        let tok = self.load_tokenomics_state().await?;
        let tip = self.try_latest_block().await?;
        let tip_height = match tip.as_ref() {
            Some(b) => height_u64(b.height)
                .ok_or_else(|| format!("tip height {} exceeds u64", b.height))?,
            None => 0,
        };
        // Batch 66: vesting clock is the recorded genesis
        // timestamp only — no tip/now fallback that could show
        // units unlocked before genesis economics started.
        let genesis_ts = tok.genesis_timestamp;
        let dev_fund_bal = self.try_get_balance(DEV_FUND_ACCOUNT).await?.unwrap_or(0);
        let founder_bal = self
            .try_get_balance(FOUNDER_VESTING_ACCOUNT)
            .await?
            .unwrap_or(0);
        let community_bal = self
            .try_get_balance(COMMUNITY_AIRDROP_ACCOUNT)
            .await?
            .unwrap_or(0);
        let ubi_pool_bal = self.try_get_balance(UBI_POOL_ACCOUNT).await?.unwrap_or(0);
        let (dev_unlocked, dev_locked, dev_vested) = allocation_vesting(
            DEV_FUND_GENESIS_ALLOCATION,
            genesis_ts,
            now_ts,
            dev_fund_bal,
            tok.dev_fund_released,
        );
        let (founder_unlocked, founder_locked, founder_vested) = allocation_vesting(
            FOUNDER_GENESIS_ALLOCATION,
            genesis_ts,
            now_ts,
            founder_bal,
            tok.founder_released,
        );
        let (community_unlocked, community_locked, community_vested) = allocation_vesting(
            COMMUNITY_AIRDROP_ALLOCATION,
            genesis_ts,
            now_ts,
            community_bal,
            tok.community_released,
        );
        let total_supply = tok.total_minted.saturating_sub(tok.total_burned);
        let circulating_supply = total_supply
            .saturating_sub(dev_locked)
            .saturating_sub(founder_locked)
            .saturating_sub(community_locked)
            .saturating_sub(ubi_pool_bal);
        let next_height = tip_height.saturating_add(1);
        let current_block_reward = capped_block_reward(next_height, tok.total_minted);
        let halving_epoch = next_height.saturating_sub(1) / HALVING_INTERVAL_BLOCKS;
        let deflation_active = tok.total_minted >= DEFLATION_THRESHOLD_SUPPLY;

        Ok(serde_json::json!({
            "decimals": NUSA_DECIMALS,
            "unit": NUSA_UNIT.to_string(),
            "max_supply": MAX_SUPPLY.to_string(),
            "max_supply_nusa": (MAX_SUPPLY as f64) / (NUSA_UNIT as f64),
            "total_minted": tok.total_minted.to_string(),
            "total_burned": tok.total_burned.to_string(),
            "total_supply": total_supply.to_string(),
            "total_supply_nusa": (total_supply as f64) / (NUSA_UNIT as f64),
            "circulating_supply": circulating_supply.to_string(),
            "circulating_supply_nusa": (circulating_supply as f64) / (NUSA_UNIT as f64),
            "dev_fund_allocation": DEV_FUND_GENESIS_ALLOCATION.to_string(),
            "dev_fund_balance": dev_fund_bal.to_string(),
            "dev_fund_vested": dev_vested.to_string(),
            "dev_fund_released": tok.dev_fund_released.to_string(),
            "dev_fund_unlocked": dev_unlocked.to_string(),
            "dev_fund_locked": dev_locked.to_string(),
            "founder_allocation": FOUNDER_GENESIS_ALLOCATION.to_string(),
            "founder_balance": founder_bal.to_string(),
            "founder_vested": founder_vested.to_string(),
            "founder_released": tok.founder_released.to_string(),
            "founder_unlocked": founder_unlocked.to_string(),
            "founder_locked": founder_locked.to_string(),
            "community_airdrop_allocation": COMMUNITY_AIRDROP_ALLOCATION.to_string(),
            "community_airdrop_balance": community_bal.to_string(),
            "community_airdrop_vested": community_vested.to_string(),
            "community_airdrop_released": tok.community_released.to_string(),
            "community_airdrop_unlocked": community_unlocked.to_string(),
            "community_airdrop_locked": community_locked.to_string(),
            "genesis_allocation_total": GENESIS_ALLOCATION_TOTAL.to_string(),
            "public_emission_allocation": PUBLIC_EMISSION_ALLOCATION.to_string(),
            "vesting_cliff_months": VESTING_CLIFF_MONTHS,
            "vesting_release_months": VESTING_RELEASE_MONTHS,
            "genesis_timestamp": genesis_ts,
            "ubi_pool_balance": ubi_pool_bal.to_string(),
            "ubi_pool_balance_nusa": (ubi_pool_bal as f64) / (NUSA_UNIT as f64),
            "total_block_rewards": tok.total_block_rewards.to_string(),
            "total_ubi_funded": tok.total_ubi_funded.to_string(),
            "total_validator_fees": tok.total_validator_fees.to_string(),
            "tip_height": tip_height,
            "halving_interval_blocks": HALVING_INTERVAL_BLOCKS,
            "initial_block_reward": INITIAL_BLOCK_REWARD.to_string(),
            "block_time_secs": BLOCK_TIME_SECS,
            "emission_scheme": EMISSION_SCHEME,
            "pow_mining_enabled": POW_MINING_ENABLED,
            "last_emission_height": LAST_EMISSION_HEIGHT,
            "scheduled_public_emission_total": scheduled_public_emission_total().to_string(),
            "halving_epoch": halving_epoch,
            "current_block_reward": current_block_reward.to_string(),
            "current_block_reward_nusa": (current_block_reward as f64) / (NUSA_UNIT as f64),
            "deflation_threshold": DEFLATION_THRESHOLD_SUPPLY.to_string(),
            "deflation_active": deflation_active,
            "genesis_allocations_total": tok.genesis_allocations.values().sum::<u128>().to_string(),
            "supply_invariant_ok": tok.total_minted <= MAX_SUPPLY && tok.total_burned <= tok.total_minted,
        }))
    }

    pub async fn load_ubi_state(&self) -> Result<UbiState, String> {
        // Batch 81: per-identity rows (legacy blob still loads).
        match super::module_rows::load_module_snapshot(self, UBI_STATE_KEY).await? {
            Some(v) => UbiState::from_json(&v),
            None => Ok(UbiState::default()),
        }
    }

    pub async fn save_ubi_state(&self, s: &UbiState) -> Result<(), String> {
        super::module_rows::save_module_snapshot(self, UBI_STATE_KEY, &s.to_json())
            .await
            .map(|_| ())
    }

    fn normalize_ubi_provider(raw: &str) -> Result<String, String> {
        let p = raw.trim().to_ascii_lowercase();
        match p.as_str() {
            "worldid" | "world_id" | "world-id" => Ok("worldid".to_string()),
            "gitcoin" | "gitcoin_passport" | "gitcoin-passport" => {
                Ok("gitcoin_passport".to_string())
            }
            "registry" => Ok("registry".to_string()),
            _ => Err(format!(
                "Unsupported UBI verification provider '{}' (expected worldid, gitcoin_passport, or registry)",
                raw
            )),
        }
    }

    /// Register or update a sybil-resistant UBI identity proof (`WorldID`, `Gitcoin Passport`, or `registry`).
    pub async fn ubi_verify_identity(
        &self,
        address: &str,
        provider: &str,
        proof_id: &str,
        now_ts: i64,
    ) -> Result<serde_json::Value, String> {
        let addr = address.trim();
        if addr.is_empty() {
            return Err("address is required".to_string());
        }
        let norm_provider = Self::normalize_ubi_provider(provider)?;
        let clean_proof = proof_id.trim();
        if clean_proof.is_empty() || clean_proof.len() > 128 {
            return Err("proof_id must be 1..=128 characters".to_string());
        }
        let proof_key = format!("{}:{}", norm_provider, clean_proof);

        let mut ubi = self.load_ubi_state().await?;
        if let Some(existing_addr) = ubi.used_proof_ids.get(&proof_key) {
            if existing_addr != addr {
                return Err(format!(
                    "Sybil check failed: proof '{}' is already bound to another address",
                    proof_key
                ));
            }
        }
        ubi.used_proof_ids
            .insert(proof_key.clone(), addr.to_string());
        let entry = ubi
            .verified_identities
            .entry(addr.to_string())
            .or_insert_with(|| UbiIdentityRecord {
                provider: norm_provider.clone(),
                proof_id: clean_proof.to_string(),
                verified_at: now_ts,
                last_claim_ts: None,
                last_claim_height: None,
                total_claimed: 0,
                claim_count: 0,
            });
        entry.provider = norm_provider.clone();
        entry.proof_id = clean_proof.to_string();
        if entry.verified_at == 0 {
            entry.verified_at = now_ts;
        }
        self.save_ubi_state(&ubi).await?;
        Ok(serde_json::json!({
            "success": true,
            "address": addr,
            "provider": norm_provider,
            "proof_id": clean_proof,
            "verified_at": now_ts,
        }))
    }

    /// Claim 5 ZRAX from `system:ubi-pool` (1 claim per 24h per verified account, never overdrawing pool).
    pub async fn ubi_claim(
        &self,
        address: &str,
        provider: Option<&str>,
        proof_id: Option<&str>,
        now_ts: i64,
        height: u64,
    ) -> Result<serde_json::Value, String> {
        self.invalidate_cache_if_not_ambient();
        let addr = address.trim();
        if addr.is_empty() {
            return Err("address is required".to_string());
        }
        let mut ubi = self.load_ubi_state().await?;
        if !ubi.verified_identities.contains_key(addr) {
            // Batch 23: default operator-verify required; a
            // self-supplied proof_id is never accepted unless an
            // operator explicitly opted out outside production
            // (see resolve_ubi_require_operator_verify).
            if ubi_require_operator_verify() {
                return Err(
                    "Account is not verified in UBI registry (operator verification required; \
                     self-supplied proof_id is not accepted)"
                        .to_string(),
                );
            }
            let raw_provider = provider.unwrap_or("").trim();
            let raw_proof = proof_id.unwrap_or("").trim();
            if raw_provider.is_empty() || raw_proof.len() < 6 || raw_proof.len() > 128 {
                return Err(
                    "Account not verified for UBI; provide WorldID/Gitcoin Passport proof_id (>= 6 chars) or register via /ubi/verify"
                        .to_string(),
                );
            }
            let norm_provider = Self::normalize_ubi_provider(raw_provider)?;
            if norm_provider == "registry" {
                return Err("registry provider requires /ubi/verify by operator".to_string());
            }
            let proof_key = format!("{}:{}", norm_provider, raw_proof);
            if let Some(existing_addr) = ubi.used_proof_ids.get(&proof_key) {
                if existing_addr != addr {
                    return Err(format!(
                        "Sybil check failed: proof '{}' is already bound to another address",
                        proof_key
                    ));
                }
            }
            ubi.used_proof_ids.insert(proof_key, addr.to_string());
            ubi.verified_identities.insert(
                addr.to_string(),
                UbiIdentityRecord {
                    provider: norm_provider,
                    proof_id: raw_proof.to_string(),
                    verified_at: now_ts,
                    last_claim_ts: None,
                    last_claim_height: None,
                    total_claimed: 0,
                    claim_count: 0,
                },
            );
        }

        if let Some(rec) = ubi.verified_identities.get(addr) {
            if let Some(last_ts) = rec.last_claim_ts {
                let elapsed = now_ts.saturating_sub(last_ts);
                if elapsed < UBI_COOLDOWN_SECS {
                    let remaining = UBI_COOLDOWN_SECS - elapsed;
                    return Err(format!(
                        "UBI cooldown active: next claim available in {}s (at {})",
                        remaining,
                        last_ts + UBI_COOLDOWN_SECS
                    ));
                }
            }
        }

        // Batch 72 dynamic daily equal split: the day's amount
        // is fixed at the first successful claim of the UTC
        // day from replicated state only (pool balance and
        // verified count), so all claimants that day are paid
        // identically and validators agree. More verified
        // claimants => smaller share; the 5 ZRAX cap and the
        // 0.01 floor bound it. A refused (below-floor) day
        // stores nothing, so a later pool top-up can still
        // open the day.
        let pool_bal = self.try_get_balance(UBI_POOL_ACCOUNT).await?.unwrap_or(0);
        let day = now_ts.div_euclid(UBI_COOLDOWN_SECS);
        let verified_count = ubi.verified_identities.len();
        let amount = if ubi.daily_epoch == Some(day) {
            ubi.daily_amount
        } else {
            ubi_daily_amount(pool_bal, verified_count)
        };
        if amount < UBI_MIN_CLAIM_AMOUNT || pool_bal < amount {
            return Err(format!(
                "Insufficient UBI pool balance: has {}, daily amount {} for {} verified claimants (min {})",
                pool_bal, amount, verified_count, UBI_MIN_CLAIM_AMOUNT
            ));
        }
        if ubi.daily_epoch != Some(day) {
            ubi.daily_epoch = Some(day);
            ubi.daily_amount = amount;
            ubi.daily_claims = 0;
        }

        let tx_hash = self
            .transfer_balance(UBI_POOL_ACCOUNT, addr, amount)
            .await?;

        let (claim_count, total_user_claimed) = {
            let rec = ubi
                .verified_identities
                .get_mut(addr)
                .ok_or_else(|| "verified identity missing".to_string())?;
            rec.last_claim_ts = Some(now_ts);
            rec.last_claim_height = Some(height);
            rec.total_claimed = rec.total_claimed.saturating_add(amount);
            rec.claim_count = rec.claim_count.saturating_add(1);
            (rec.claim_count, rec.total_claimed)
        };
        ubi.total_distributed = ubi.total_distributed.saturating_add(amount);
        ubi.total_claims = ubi.total_claims.saturating_add(1);
        ubi.daily_claims = ubi.daily_claims.saturating_add(1);
        self.save_ubi_state(&ubi).await?;

        let remaining_pool = pool_bal.saturating_sub(amount);
        Ok(serde_json::json!({
            "success": true,
            "address": addr,
            "amount": amount.to_string(),
            "amount_nusa": (amount as f64) / (NUSA_UNIT as f64),
            "daily_amount": amount.to_string(),
            "daily_epoch": day,
            "verified_accounts": verified_count,
            "ubi_scheme": UBI_SCHEME,
            "claim_count": claim_count,
            "claim_streak": claim_count,
            "user_total_claimed": total_user_claimed.to_string(),
            "next_claim_ts": now_ts + UBI_COOLDOWN_SECS,
            "cooldown_secs": UBI_COOLDOWN_SECS,
            "pool_remaining": remaining_pool.to_string(),
            "pool_remaining_nusa": (remaining_pool as f64) / (NUSA_UNIT as f64),
            "transaction_hash": tx_hash,
        }))
    }

    pub async fn ubi_pool_info(&self) -> Result<serde_json::Value, String> {
        self.ubi_pool_info_at(chrono::Utc::now().timestamp()).await
    }

    async fn ubi_pool_info_at(&self, now_ts: i64) -> Result<serde_json::Value, String> {
        let ubi = self.load_ubi_state().await?;
        let tok = self.load_tokenomics_state().await?;
        let pool_bal = self.try_get_balance(UBI_POOL_ACCOUNT).await?.unwrap_or(0);
        let est_daily = ubi_daily_amount(pool_bal, ubi.verified_identities.len());
        // The payout is locked on the first claim of a UTC day. Do not
        // confuse tomorrow's estimate with the amount payable today, or
        // report fundable claims below the minimum payout.
        let epoch = now_ts.div_euclid(UBI_COOLDOWN_SECS);
        let locked_today = ubi.daily_epoch == Some(epoch);
        let preview = if locked_today {
            ubi.daily_amount
        } else {
            est_daily
        };
        let can_fund_claims = if preview >= UBI_MIN_CLAIM_AMOUNT {
            pool_bal / preview
        } else {
            0
        };
        Ok(serde_json::json!({
            "pool_account": UBI_POOL_ACCOUNT,
            "pool_balance": pool_bal.to_string(),
            "pool_balance_nusa": (pool_bal as f64) / (NUSA_UNIT as f64),
            "pool_remaining": pool_bal.to_string(),
            "pool_remaining_nusa": (pool_bal as f64) / (NUSA_UNIT as f64),
            "daily_claim_amount": ubi.daily_amount.to_string(),
            "daily_claim_amount_nusa": (ubi.daily_amount as f64) / (NUSA_UNIT as f64),
            "daily_epoch": ubi.daily_epoch,
            "daily_claims": ubi.daily_claims,
            "estimated_next_daily_amount": est_daily.to_string(),
            "claim_amount_preview": preview.to_string(),
            "claim_amount_locked_today": locked_today,
            "claim_cap": UBI_CLAIM_AMOUNT.to_string(),
            "claim_cap_nusa": (UBI_CLAIM_AMOUNT as f64) / (NUSA_UNIT as f64),
            "min_claim_amount": UBI_MIN_CLAIM_AMOUNT.to_string(),
            "ubi_scheme": UBI_SCHEME,
            "cooldown_secs": UBI_COOLDOWN_SECS,
            "verified_accounts": ubi.verified_identities.len(),
            "total_claims": ubi.total_claims,
            "total_distributed": ubi.total_distributed.to_string(),
            "total_distributed_nusa": (ubi.total_distributed as f64) / (NUSA_UNIT as f64),
            "total_ubi_funded": tok.total_ubi_funded.to_string(),
            "can_fund_claims": can_fund_claims,
        }))
    }

    pub async fn ubi_account_status(
        &self,
        address: &str,
        now_ts: i64,
    ) -> Result<serde_json::Value, String> {
        let ubi = self.load_ubi_state().await?;
        let pool_bal = self.try_get_balance(UBI_POOL_ACCOUNT).await?.unwrap_or(0);
        if let Some(rec) = ubi.verified_identities.get(address) {
            let next_ts = rec
                .last_claim_ts
                .map(|t| t + UBI_COOLDOWN_SECS)
                .unwrap_or(0);
            let cooldown_remaining = if next_ts > now_ts {
                next_ts - now_ts
            } else {
                0
            };
            Ok(serde_json::json!({
                "address": address,
                "verified": true,
                "provider": rec.provider,
                "verified_at": rec.verified_at,
                "claim_count": rec.claim_count,
                "total_claimed": rec.total_claimed.to_string(),
                "last_claim_ts": rec.last_claim_ts,
                "last_claim_height": rec.last_claim_height,
                "next_claim_ts": next_ts,
                "cooldown_remaining_secs": cooldown_remaining,
                "eligible_now": cooldown_remaining == 0 && {
                    let day = now_ts.div_euclid(UBI_COOLDOWN_SECS);
                    let amt = if ubi.daily_epoch == Some(day) {
                        ubi.daily_amount
                    } else {
                        ubi_daily_amount(pool_bal, ubi.verified_identities.len())
                    };
                    amt >= UBI_MIN_CLAIM_AMOUNT && pool_bal >= amt
                },
            }))
        } else {
            Ok(serde_json::json!({
                "address": address,
                "verified": false,
                "eligible_now": false,
            }))
        }
    }

    /// Claim a signed-request nonce for `address` (phase 3 replay
    /// protection). Returns `true` if the nonce was newly claimed (the
    /// request may proceed) and `false` if it was already used (replay —
    /// reject the request). Callers must claim only after the signature
    /// has verified, so attackers cannot burn someone else's nonces.
    pub async fn claim_auth_nonce(&self, address: &str, nonce: u64) -> Result<bool, String> {
        if address.is_empty() {
            return Err("empty consensus nonce signer".into());
        }
        self.claim_nonce_key(&consensus_nonce_address(address), nonce)
            .await
    }

    /// Boot gate for the pre-public-testnet state-schema cutover. Never
    /// reinterpret ambiguous replay rows on an existing chain or erase it.
    pub async fn verify_or_initialize_nonce_schema(&self) -> Result<(), String> {
        let marker = self.load_module_state(AUTH_NONCE_SCHEMA_KEY).await?;
        let expected = serde_json::json!({"scheme": STATE_HASH_SCHEME});
        match marker {
            Some(value) if value == expected => Ok(()),
            Some(_) => Err("unsupported auth nonce schema; preserve the old database".into()),
            None => {
                let tip = self.try_latest_block().await?;
                if tip.is_some_and(|b| b.height > 0) {
                    return Err("legacy state has no consensus nonce schema; preserve the old database and use a fresh pre-testnet database".into());
                }
                self.save_module_state(AUTH_NONCE_SCHEMA_KEY, &expected)
                    .await?;
                self.persist_kv().await
            }
        }
    }

    /// Node-local endpoints cannot reserve a consensus nonce. The caller
    /// must hold the execution guard, even for a short local auth claim.
    pub async fn claim_local_auth_nonce(&self, address: &str, nonce: u64) -> Result<bool, String> {
        if self.ambient_tx_active() {
            return Err("local auth nonce claim refused during ambient block execution".into());
        }
        // Retain protection from unprefixed historical rows locally.
        if self.nonce_key_claimed(address, nonce).await? {
            return Ok(false);
        }
        let claimed = self
            .claim_nonce_key(&local_nonce_address(address), nonce)
            .await?;
        if claimed {
            // KV local requests are not inside a block transaction;
            // persist before acknowledging to prevent crash/restart replay.
            self.persist_kv().await?;
        }
        Ok(claimed)
    }

    async fn claim_nonce_key(&self, address: &str, nonce: u64) -> Result<bool, String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            return Ok(db.auth_nonces.insert((address.to_string(), nonce)));
        }
        // BIGINT is signed; the cast preserves the bit pattern, so
        // uniqueness (the only property replay protection needs) holds
        // for the full u64 range.
        let result = sqlx::query(
            r#"INSERT INTO auth_nonces (address, nonce)
               VALUES ($1, $2)
               ON CONFLICT (address, nonce) DO NOTHING"#,
        )
        .bind(address)
        .bind(nonce as i64)
        .exec_on(self)
        .await
        .map_err(|e| format!("claim_auth_nonce({}): {}", address, e))?;
        Ok(result.rows_affected() == 1)
    }

    /// Phase 4: whether `(address, nonce)` was already claimed — i.e.
    /// the signed module op already executed (on this node, hence in
    /// the finalized log). Admission uses this to reject replays
    /// without claiming: the claim itself happens deterministically
    /// at execution time on every node.
    pub async fn auth_nonce_claimed(&self, address: &str, nonce: u64) -> Result<bool, String> {
        self.nonce_key_claimed(&consensus_nonce_address(address), nonce)
            .await
    }

    async fn nonce_key_claimed(&self, address: &str, nonce: u64) -> Result<bool, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.auth_nonces.contains(&(address.to_string(), nonce)));
        }
        let row: Option<(i32,)> =
            sqlx::query_as("SELECT 1 FROM auth_nonces WHERE address = $1 AND nonce = $2")
                .bind(address)
                .bind(nonce as i64)
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("auth_nonce_claimed: {}", e))?;
        Ok(row.is_some())
    }

    /// Batch 34: committed state-hash scheme. The Merkle root
    /// (batch 28 tree) IS the consensus-committed
    /// `module_state_hash` from this batch on — proposals,
    /// votes, block payloads and snapshots commit to it, and
    /// inclusion proofs verify against the committed hash.
    /// The scheme string is bound into the tree as a leaf
    /// (with chain_id + genesis hash) AND into the consensus
    /// `config_hash`, so a pre-batch-34 node (old full-scan
    /// hash) mismatches at the hello handshake and is rejected
    /// fail-closed before it can vote on a diverged hash.
    /// Coordinated upgrade: all validators upgrade together;
    /// pre-34 block payloads/snapshots carry the old hash and
    /// are not replayable/importable under this scheme
    /// (snapshot version 3 binds the consensus nonce domain; old snapshots
    /// are rejected explicitly instead of a confusing hash mismatch).
    pub async fn module_state_hash(&self) -> Result<String, String> {
        self.state_merkle_root().await
    }

    /// Merkle root over canonical state entries (accounts,
    /// module snapshots excluding local-only keys, validator
    /// set, governance proposals/votes, scheme/genesis
    /// binding leaf) — the same replicated inputs the old
    /// full-scan hash covered, tree-structured so inclusion
    /// proofs are O(log n). Identical entry construction on
    /// the memory/KV and Postgres backends (canonical JSON
    /// for structured values), so both backends commit to
    /// the identical root. Consensus auth nonces are committed. Local
    /// auth nonces and local-only WASM rows are excluded: local claims must not look like
    /// replicated-state divergence.
    pub async fn state_merkle_root(&self) -> Result<String, String> {
        // Batch 38: memory/KV root is incremental — only
        // dirty leaves are re-canonicalized/re-hashed, only
        // their parent chains recomputed (key-set changes
        // suffix-rebuild levels from cached leaf hashes).
        // The root is byte-identical to the full build: same
        // scheme, same entry constructors, proven by tests.
        if let Some((root, _tree)) = self.merkle_tree_current() {
            return Ok(root);
        }
        // Postgres (batch 60): SQL-trigger dirty tracking —
        // only entries changed since the last root are
        // re-derived and folded into the previous tree;
        // any doubt about the tracking state forces an
        // explicit full-scan root (see
        // `pg_merkle_tree_current`). Root byte-identical
        // to the old full scan either way.
        let (root, tree) = self.pg_merkle_tree_current().await?;
        self.cache_proof_tree(&root, tree);
        Ok(root)
    }

    /// Batch 41: Postgres tree from a full entry scan,
    /// reusing the previous PG tree as a diff base when
    /// one with retained values exists. The diff is
    /// against the COMPLETE current entry set, so the
    /// result equals a full build regardless of how stale
    /// (or rolled-back) the base tree is — a wrong root
    /// would need `diff_updates`/`apply_updates` to be
    /// wrong, both equivalence-tested against full build.
    /// Oversized state (values dropped): full build, and
    /// no base is stored for next time. Counters record
    /// which path ran, same as the memory/KV path.
    fn pg_merkle_tree_from_entries(
        &self,
        entries: &[(String, Vec<u8>)],
    ) -> (String, Arc<super::merkle::IncrementalTree>) {
        let base = {
            let cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.pg_tree.clone()
        };
        let (tree, delta) =
            match base.and_then(|base| base.diff_updates(entries).map(|u| (base, u))) {
                Some((base, updates)) => {
                    // Copy-on-write: the proof cache may share
                    // this Arc under its old root; make_mut
                    // clones only then, so the cached tree keeps
                    // serving its own root.
                    let mut arc = base;
                    let stats = Arc::make_mut(&mut arc).apply_updates(updates);
                    (arc, MerkleRootDelta::Incremental(stats))
                }
                None => (
                    Arc::new(super::merkle::IncrementalTree::build(entries)),
                    MerkleRootDelta::FullBuild,
                ),
            };
        let root = format!("0x{}", tree.root_hex());
        // Batch 80: inside an ambient transaction this tree
        // may describe uncommitted (speculative / partial /
        // about-to-roll-back) state. The cached `pg_tree` is
        // process memory — a rollback does NOT undo storing
        // it here, while the dirty rows that would let the
        // next root re-derive the committed leaves ARE
        // rolled back with the transaction. Storing it
        // therefore stranded the speculative tree as the
        // committed base: the next root returned the
        // speculative post-state hash as the current hash
        // (module-state divergence at 400/600 tx/block,
        // where a round timeout interposes a fresh proposal
        // between speculation and apply). Inside a
        // transaction, compute and return the tree only;
        // the pre-transaction (base, dirty) pair stays
        // untouched and consistent under commit, rollback
        // and ambiguous commit error alike.
        if !self.ambient_tx_active() {
            let mut cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
            match delta {
                MerkleRootDelta::FullBuild => cache.full_builds += 1,
                MerkleRootDelta::Incremental(stats) => {
                    cache.incremental_updates += 1;
                    cache.leaves_changed += stats.leaves_changed as u64;
                    cache.nodes_recomputed += stats.nodes_recomputed as u64;
                }
            }
            // Only a values-retaining tree can be the next
            // diff base; storing an oversized one would
            // just force the full-build fallback anyway.
            cache.pg_tree = tree.has_values().then(|| tree.clone());
        }
        (root, tree)
    }

    /// Batch 60: the `validators` leaf JSON from Postgres,
    /// shared verbatim by the full scan and the dirty
    /// re-derivation so both build identical leaf bytes.
    async fn pg_validators_hash_json(&self) -> Result<serde_json::Value, String> {
        let mut stakes = self.list_validator_stakes().await?;
        stakes.sort_by(|a, b| a.validator.as_bytes().cmp(b.validator.as_bytes()));
        let mut unbonding = self.list_unbonding().await?;
        unbonding.sort_by(|a, b| {
            a.validator
                .as_bytes()
                .cmp(b.validator.as_bytes())
                .then_with(|| a.release_height.cmp(&b.release_height))
                .then_with(|| a.amount.cmp(&b.amount))
        });
        let mut evidence: Vec<String> = sqlx::query_scalar(
            "SELECT evidence_hash FROM slashed_evidence ORDER BY evidence_hash COLLATE \"C\" ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("pg_validators_hash_json evidence: {}", e))?;
        evidence.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Ok(validators_hash_json(
            &stakes,
            unbonding.iter().collect(),
            &evidence,
        ))
    }

    /// Batch 60: read `(owner, dirty rows)` from the
    /// dirty-tracking tables. Joins the ambient block
    /// transaction when one is open, so a speculative root
    /// sees the block's own uncommitted dirty rows (and
    /// its conditional deletes roll back with the block).
    async fn pg_merkle_dirty_snapshot(
        &self,
    ) -> Result<(Option<String>, Vec<(String, i64)>), String> {
        let owner: Option<(String,)> =
            sqlx::query_as("SELECT owner FROM merkle_dirty_meta WHERE id = 1")
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("merkle dirty owner: {}", e))?;
        let dirty: Vec<(String, i64)> =
            sqlx::query_as("SELECT dirty_key, revision FROM merkle_dirty")
                .fetch_all_on(self)
                .await
                .map_err(|e| format!("merkle dirty read: {}", e))?;
        Ok((owner.map(|o| o.0), dirty))
    }

    /// Batch 60: delete exactly the captured dirty rows
    /// whose revision is unchanged. A row bumped by a
    /// writer that committed after the capture survives
    /// and is re-derived by the next root — the mechanism
    /// that makes dirty consumption race-safe without
    /// locking writers out.
    async fn pg_merkle_dirty_consume(&self, captured: &[(String, i64)]) -> Result<(), String> {
        if captured.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = captured.iter().map(|(k, _)| k.clone()).collect();
        let revisions: Vec<i64> = captured.iter().map(|(_, r)| *r).collect();
        sqlx::query(
            "DELETE FROM merkle_dirty WHERE (dirty_key, revision) IN \
             (SELECT * FROM unnest($1::text[], $2::bigint[]))",
        )
        .bind(&keys)
        .bind(&revisions)
        .exec_on(self)
        .await
        .map_err(|e| format!("merkle dirty consume: {}", e))?;
        Ok(())
    }

    /// Batch 60: re-derive Merkle leaf updates for parsed
    /// dirty keys with point/ANY queries through the same
    /// canonical constructors as the full scan. A key
    /// whose row no longer exists becomes a leaf delete;
    /// a local-only module key produces no update (it
    /// never enters the tree). Any query failure is an
    /// `Err` — fail-closed, never a guessed leaf.
    async fn pg_merkle_dirty_updates(
        &self,
        keys: &[PgDirtyKey],
    ) -> Result<Vec<(String, Option<Vec<u8>>)>, String> {
        let mut updates: std::collections::BTreeMap<String, Option<Vec<u8>>> =
            std::collections::BTreeMap::new();
        let mut accounts: Vec<String> = Vec::new();
        let mut auth_nonces: Vec<(String, i64)> = Vec::new();
        let mut modules: Vec<String> = Vec::new();
        let mut proposals: Vec<i64> = Vec::new();
        let mut votes: Vec<(i64, String)> = Vec::new();
        let mut validators = false;
        for key in keys {
            match key {
                PgDirtyKey::Account(addr) => accounts.push(addr.clone()),
                PgDirtyKey::AuthNonce(address, nonce) => {
                    auth_nonces.push((address.clone(), *nonce))
                }
                PgDirtyKey::Module(module) => {
                    if !LOCAL_ONLY_MODULE_STATE_KEYS.contains(&module.as_str()) {
                        modules.push(module.clone());
                    }
                }
                PgDirtyKey::Proposal(id) => proposals.push(*id),
                PgDirtyKey::Vote(id, voter) => votes.push((*id, voter.clone())),
                PgDirtyKey::Validators => validators = true,
                // Caller routes the sentinel to a full scan;
                // reaching here would be a logic bug, and a
                // wrong incremental root is worse than an
                // error.
                PgDirtyKey::FullRebuild => {
                    return Err("merkle dirty: full-rebuild sentinel in \
                         incremental path"
                        .to_string())
                }
            }
        }
        if !auth_nonces.is_empty() {
            let addresses: Vec<String> = auth_nonces.iter().map(|(a, _)| a.clone()).collect();
            let nonces: Vec<i64> = auth_nonces.iter().map(|(_, n)| *n).collect();
            let rows: Vec<(String, i64)> = sqlx::query_as(
                "SELECT address, nonce FROM auth_nonces WHERE (address, nonce) IN (SELECT * FROM unnest($1::text[], $2::bigint[]))"
            ).bind(&addresses).bind(&nonces).fetch_all_on(self).await
                .map_err(|e| format!("merkle dirty auth nonces: {e}"))?;
            let found: HashSet<(String, i64)> = rows.into_iter().collect();
            for (address, nonce) in auth_nonces {
                let signer =
                    consensus_nonce_signer(&address).ok_or("invalid consensus nonce dirty key")?;
                let (key, value) = merkle_auth_nonce_entry(signer, nonce as u64);
                updates.insert(key, found.contains(&(address, nonce)).then_some(value));
            }
        }
        if !accounts.is_empty() {
            let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
                "SELECT address, balance::text, nonce::text, sequence \
                     FROM accounts WHERE address = ANY($1)",
            )
            .bind(&accounts)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("merkle dirty accounts: {}", e))?;
            let found: std::collections::HashMap<&str, &(String, String, String, i64)> =
                rows.iter().map(|r| (r.0.as_str(), r)).collect();
            for addr in &accounts {
                match found.get(addr.as_str()) {
                    Some((_, balance, nonce, sequence)) => {
                        let (k, v) = merkle_account_entry(addr, balance, nonce, *sequence);
                        updates.insert(k, Some(v));
                    }
                    None => {
                        updates.insert(format!("account/{}", addr), None);
                    }
                }
            }
        }
        if !modules.is_empty() {
            let rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
                "SELECT module, state FROM module_state \
                     WHERE module = ANY($1)",
            )
            .bind(&modules)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("merkle dirty modules: {}", e))?;
            let found: std::collections::HashMap<&str, &serde_json::Value> =
                rows.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for module in &modules {
                match found.get(module.as_str()) {
                    Some(value) => {
                        let (k, v) = merkle_module_entry(module, value);
                        updates.insert(k, Some(v));
                    }
                    None => {
                        updates.insert(format!("module/{}", module), None);
                    }
                }
            }
        }
        if !proposals.is_empty() {
            #[derive(FromRow)]
            struct ProposalHashRow {
                id: i64,
                title: String,
                description: String,
                proposer: String,
                amount: String,
                recipient: Option<String>,
                votes_for: i64,
                votes_against: i64,
                status: String,
                created_epoch: i64,
                ends_epoch: i64,
                executed_epoch: Option<i64>,
            }
            // Same column list / epoch canonicalization as
            // the full scan in `state_merkle_entries`.
            let rows: Vec<ProposalHashRow> = sqlx::query_as(
                "SELECT id, title, description, proposer, amount::text AS amount, \
                 recipient, votes_for, votes_against, status, \
                 EXTRACT(EPOCH FROM created_at)::bigint AS created_epoch, \
                 EXTRACT(EPOCH FROM voting_ends_at)::bigint AS ends_epoch, \
                 EXTRACT(EPOCH FROM executed_at)::bigint AS executed_epoch \
                 FROM governance_proposals WHERE id = ANY($1)",
            )
            .bind(&proposals)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("merkle dirty proposals: {}", e))?;
            let found: std::collections::HashMap<i64, &ProposalHashRow> =
                rows.iter().map(|r| (r.id, r)).collect();
            for id in &proposals {
                match found.get(id) {
                    Some(p) => {
                        let json = serde_json::json!({
                            "id": p.id, "title": p.title,
                            "description": p.description,
                            "proposer": p.proposer, "amount": p.amount,
                            "recipient": p.recipient,
                            "votes_for": p.votes_for,
                            "votes_against": p.votes_against,
                            "status": p.status,
                            "created_at": p.created_epoch,
                            "voting_ends_at": p.ends_epoch,
                            "executed_at": p.executed_epoch,
                        });
                        let (k, v) = merkle_proposal_entry(&json);
                        updates.insert(k, Some(v));
                    }
                    None => {
                        updates.insert(format!("governance/proposal/{}", id), None);
                    }
                }
            }
        }
        if !votes.is_empty() {
            let ids: Vec<i64> = votes.iter().map(|(id, _)| *id).collect();
            let rows: Vec<(i64, String, bool)> = sqlx::query_as(
                "SELECT proposal_id, voter, vote_for FROM governance_votes \
                 WHERE proposal_id = ANY($1)",
            )
            .bind(&ids)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("merkle dirty votes: {}", e))?;
            let found: std::collections::HashMap<(i64, &str), bool> = rows
                .iter()
                .map(|(id, voter, vote_for)| ((*id, voter.as_str()), *vote_for))
                .collect();
            for (id, voter) in &votes {
                // Leaf key via the shared constructor (it
                // owns the voter escaping); value replaced
                // by a delete when the row is gone.
                let (k, v) = merkle_vote_entry(
                    *id,
                    voter,
                    found.get(&(*id, voter.as_str())).copied().unwrap_or(false),
                );
                let value = found.contains_key(&(*id, voter.as_str())).then_some(v);
                updates.insert(k, value);
            }
        }
        if validators {
            let json = self.pg_validators_hash_json().await?;
            let (k, v) = merkle_validators_entry(&json);
            updates.insert(k, Some(v));
        }
        Ok(updates.into_iter().collect())
    }

    /// Batch 60: bring the Postgres Merkle tree up to
    /// date and return `(root, tree)`.
    ///
    /// Fast path (base tree + trusted tracking + owner
    /// match + all dirty keys parseable + no sentinel):
    /// re-derive only dirty entries, `apply_updates`,
    /// conditionally consume the captured dirty rows.
    /// Cost O(dirty) queries + O(dirty·log n) hashing
    /// instead of the old O(state) scan.
    ///
    /// Slow path (any doubt): explicit full scan. The
    /// dirty capture is taken BEFORE the scan and
    /// conditionally deleted after, so a write racing
    /// the scan either lands in the scan or survives as
    /// dirty for the next root — never neither. If the
    /// dirty schema itself is unreadable, one repair
    /// attempt (additive DDL + owner re-claim, outside an
    /// ambient tx only) precedes the scan; if repair
    /// fails, the scan still returns the correct root
    /// but tracking stays untrusted, so every root
    /// full-scans until repair succeeds. Doubt costs a
    /// scan, never a wrong root.
    async fn pg_merkle_tree_current(
        &self,
    ) -> Result<(String, Arc<super::merkle::IncrementalTree>), String> {
        let _guard = self.pg_merkle_lock.lock().await;
        // Batch 80: a root computed inside an ambient
        // transaction (speculative execution, block apply,
        // or a concurrent status/proof read joining the
        // process-global transaction) must not mutate the
        // committed tracking pair: neither consume dirty
        // rows (their deletes would roll back while the
        // in-memory tree advance would not — or, on commit,
        // leave the cache describing state whose dirty
        // evidence is gone) nor store the resulting tree /
        // trust flag in the cache. It computes the exact
        // root of the in-transaction state and returns it;
        // the first root after commit/rollback re-derives
        // the same dirty keys against the then-committed
        // state. Checked under `pg_merkle_lock`, which
        // begin/commit/rollback also hold while flipping
        // the ambient flag, so this cannot straddle a
        // transaction boundary.
        let in_ambient = self.ambient_tx_active();
        let mut snapshot = self.pg_merkle_dirty_snapshot().await;
        if snapshot.is_err() && !in_ambient {
            // Repair: schema dropped/never installed (e.g.
            // boot DDL failed). Additive DDL on the pool,
            // then re-claim ownership and re-read.
            if let Some(pool) = self.pg() {
                let mut repaired = true;
                for &ddl in PG_MERKLE_DIRTY_DDL {
                    if sqlx::query(ddl).execute(pool).await.is_err() {
                        repaired = false;
                        break;
                    }
                }
                if repaired {
                    if let Some(owner) = &self.pg_merkle_owner {
                        let _ = sqlx::query(
                            "INSERT INTO merkle_dirty_meta (id, owner) \
                             VALUES (1, $1) ON CONFLICT (id) DO UPDATE \
                             SET owner = EXCLUDED.owner",
                        )
                        .bind(owner)
                        .execute(pool)
                        .await;
                    }
                    snapshot = self.pg_merkle_dirty_snapshot().await;
                }
            }
        }
        let (owner, dirty) = match snapshot {
            Ok(pair) => pair,
            Err(_) => {
                // Tracking unreadable even after repair:
                // correct root via full scan, trust stays
                // off, nothing consumed.
                let entries = self.state_merkle_entries().await?;
                let (root, tree) = self.pg_merkle_tree_from_entries(&entries);
                if !in_ambient {
                    self.merkle_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pg_tracking_trusted = false;
                }
                return Ok((root, tree));
            }
        };
        let owner_ok = owner.is_some() && owner.as_deref() == self.pg_merkle_owner.as_deref();
        let parsed: Option<Vec<PgDirtyKey>> = dirty
            .iter()
            .map(|(key, revision)| {
                // Revisions come from a sequence starting
                // at 1; anything else is foreign/corrupt.
                if *revision <= 0 {
                    return None;
                }
                parse_pg_dirty_key(key)
            })
            .collect();
        let (base, trusted) = {
            let cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
            (cache.pg_tree.clone(), cache.pg_tracking_trusted)
        };
        let incremental_ok = owner_ok
            && trusted
            && base.is_some()
            && parsed
                .as_ref()
                .is_some_and(|keys| !keys.contains(&PgDirtyKey::FullRebuild));
        if incremental_ok {
            let base = base.unwrap();
            let mut updates = self.pg_merkle_dirty_updates(&parsed.unwrap()).await?;
            // Scheme leaf is env-bound; checked every root
            // exactly like the memory/KV path.
            let (scheme_key, scheme_value) = merkle_scheme_entry();
            if base.value(&scheme_key) != Some(scheme_value.as_slice()) {
                updates.push((scheme_key, Some(scheme_value)));
            }
            // Copy-on-write: the proof cache may share this
            // Arc under its old root.
            let mut arc = base;
            let stats = Arc::make_mut(&mut arc).apply_updates(updates);
            let root = format!("0x{}", arc.root_hex());
            if !in_ambient {
                // Consume only after the tree reflects the
                // capture; a consume failure leaves the rows
                // for an idempotent re-derive next root, but
                // the in-memory tree already advanced — that
                // is safe precisely because re-deriving the
                // same keys against current state converges
                // to the same tree. (Batch 80: that argument
                // fails inside an ambient transaction, where
                // a rollback deletes the speculative dirty
                // rows themselves, so nothing remains to
                // re-derive from; hence the in-transaction
                // path above mutates neither side.)
                self.pg_merkle_dirty_consume(&dirty).await?;
                let mut cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.incremental_updates += 1;
                cache.leaves_changed += stats.leaves_changed as u64;
                cache.nodes_recomputed += stats.nodes_recomputed as u64;
                cache.pg_tree = arc.has_values().then(|| arc.clone());
            }
            return Ok((root, arc));
        }
        // Full-scan path. Claim ownership first when it is
        // not ours, so the next root can go incremental.
        // Batch 80: never inside an ambient transaction —
        // the claim would roll back while the in-memory
        // trust flag below would not, and consuming the
        // dirty capture has the same asymmetry. The scan
        // still returns the exact in-transaction root; the
        // first post-transaction root claims + consumes.
        if !owner_ok && !in_ambient {
            if let Some(owner) = &self.pg_merkle_owner {
                sqlx::query(
                    "INSERT INTO merkle_dirty_meta (id, owner) \
                     VALUES (1, $1) ON CONFLICT (id) DO UPDATE \
                     SET owner = EXCLUDED.owner",
                )
                .bind(owner)
                .exec_on(self)
                .await
                .map_err(|e| format!("merkle dirty owner claim: {}", e))?;
            }
        }
        // `dirty` was captured before this scan; consume
        // exactly that capture (revision-conditional).
        let entries = self.state_merkle_entries().await?;
        let (root, tree) = self.pg_merkle_tree_from_entries(&entries);
        if !in_ambient {
            self.pg_merkle_dirty_consume(&dirty).await?;
            self.merkle_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pg_tracking_trusted = true;
        }
        Ok((root, tree))
    }

    /// Batch 38: bring the in-`MemoryDb` incremental tree
    /// up to date and return `(root, tree)`. `None` on
    /// Postgres. Synchronous: the whole update runs under
    /// the live db lock, so it is atomic against mutations
    /// (every mutation takes that lock) and the tree always
    /// corresponds to a consistent state — the same
    /// guarantee the old entry snapshot under the lock gave,
    /// with lock hold time now O(dirty) instead of
    /// O(state) cloning. Lock order: db lock is released
    /// before the proof-cache lock is taken (stats/cache in
    /// the caller), so no inversion with admission mirrors
    /// (ambient -> op-snapshots -> live; this takes live
    /// only).
    fn merkle_tree_current(&self) -> Option<(String, Arc<super::merkle::IncrementalTree>)> {
        let db_arc = self.mem()?;
        let (root, tree, delta) = {
            let mut db = db_arc.lock().unwrap_or_else(|e| e.into_inner());
            let tracking_was_complete = db.merkle_tracking_complete();
            db.enable_merkle_tracking();
            if db.merkle_tree.is_none() || !tracking_was_complete {
                // First root after boot/load/deserialize, or
                // fail-closed rebuild if the tracking
                // invariant was ever violated.
                let entries = merkle_entries_from_db(&db);
                let tree = Arc::new(super::merkle::IncrementalTree::build(&entries));
                let root = format!("0x{}", tree.root_hex());
                db.merkle_tree = Some(tree.clone());
                db.clear_merkle_dirty();
                (root, tree, MerkleRootDelta::FullBuild)
            } else {
                let tree_arc = db.merkle_tree.clone().unwrap();
                let mut updates: std::collections::BTreeMap<String, Option<Vec<u8>>> =
                    std::collections::BTreeMap::new();
                // Accounts: dirty key present = upsert,
                // absent = tombstone delete.
                for addr in db.accounts.merkle_dirty_keys() {
                    let (key, value) = match db.accounts.get(addr) {
                        Some(a) => {
                            let (k, v) = merkle_account_entry(
                                addr,
                                &a.balance.to_string(),
                                &a.nonce.to_string(),
                                a.sequence as i64,
                            );
                            (k, Some(v))
                        }
                        None => (format!("account/{}", addr), None),
                    };
                    updates.insert(key, value);
                }
                for (address, nonce) in db.auth_nonces.merkle_dirty_keys() {
                    if let Some(signer) = consensus_nonce_signer(address) {
                        let (key, value) = merkle_auth_nonce_entry(signer, *nonce);
                        updates.insert(
                            key,
                            db.auth_nonces
                                .contains(&(address.clone(), *nonce))
                                .then_some(value),
                        );
                    }
                }
                // Module snapshots (local-only keys never
                // enter the tree).
                for key in db.module_state.merkle_dirty_keys() {
                    if LOCAL_ONLY_MODULE_STATE_KEYS.contains(&key.as_str()) {
                        continue;
                    }
                    let (k, value) = match db.module_state.get(key) {
                        Some(v) => {
                            let (k, v) = merkle_module_entry(key, v);
                            (k, Some(v))
                        }
                        None => (format!("module/{}", key), None),
                    };
                    updates.insert(k, value);
                }
                // Validator set is one leaf.
                if !db.validator_stakes.merkle_dirty_keys().is_empty()
                    || db.unbonding.merkle_dirty_from().is_some()
                    || !db.slashed_evidence.merkle_dirty_keys().is_empty()
                {
                    let (k, v) = merkle_validators_entry(&validators_hash_json(
                        &db.validator_stakes.values().cloned().collect::<Vec<_>>(),
                        db.unbonding.iter().collect(),
                        &db.slashed_evidence.iter().cloned().collect::<Vec<_>>(),
                    ));
                    updates.insert(k, Some(v));
                }
                // Governance proposals: append-only dirty
                // upserts the tail; shrink/replace (or an
                // iter_mut tally update marking from 0)
                // diffs the whole category so stale leaves
                // are deleted, never resurrected. Proposal
                // count is small; unchanged leaves are
                // skipped by value comparison in
                // apply_updates.
                if db.governance_proposals.merkle_shrunk()
                    || db.governance_proposals.merkle_dirty_from() == Some(0)
                {
                    let current: Vec<(String, Vec<u8>)> = db
                        .governance_proposals
                        .iter()
                        .map(|p| merkle_proposal_entry(&merkle_proposal_json(p)))
                        .collect();
                    let current_keys: HashSet<&str> =
                        current.iter().map(|(k, _)| k.as_str()).collect();
                    for key in tree_arc.keys_with_prefix("governance/proposal/") {
                        if !current_keys.contains(key.as_str()) {
                            updates.insert(key, None);
                        }
                    }
                    for (k, v) in current {
                        updates.insert(k, Some(v));
                    }
                } else if let Some(from) = db.governance_proposals.merkle_dirty_from() {
                    for p in db
                        .governance_proposals
                        .iter()
                        .skip(from.min(db.governance_proposals.len()))
                    {
                        let (k, v) = merkle_proposal_entry(&merkle_proposal_json(p));
                        updates.insert(k, Some(v));
                    }
                }
                // Governance votes: same category logic.
                if db.governance_votes.merkle_shrunk()
                    || db.governance_votes.merkle_dirty_from() == Some(0)
                {
                    let current: Vec<(String, Vec<u8>)> = db
                        .governance_votes
                        .iter()
                        .map(|v| merkle_vote_entry(v.proposal_id, &v.voter, v.vote_for))
                        .collect();
                    let current_keys: HashSet<&str> =
                        current.iter().map(|(k, _)| k.as_str()).collect();
                    for key in tree_arc.keys_with_prefix("governance/vote/") {
                        if !current_keys.contains(key.as_str()) {
                            updates.insert(key, None);
                        }
                    }
                    for (k, v) in current {
                        updates.insert(k, Some(v));
                    }
                } else if let Some(from) = db.governance_votes.merkle_dirty_from() {
                    for v in db
                        .governance_votes
                        .iter()
                        .skip(from.min(db.governance_votes.len()))
                    {
                        let (k, val) = merkle_vote_entry(v.proposal_id, &v.voter, v.vote_for);
                        updates.insert(k, Some(val));
                    }
                }
                // Scheme leaf: env-bound (chain/genesis);
                // checked every root, upserted only on change
                // (apply_updates hash-compares when values
                // were dropped for size).
                let (scheme_key, scheme_value) = merkle_scheme_entry();
                if tree_arc.value(&scheme_key) != Some(scheme_value.as_slice()) {
                    updates.insert(scheme_key, Some(scheme_value));
                }

                if updates.is_empty() {
                    let root = format!("0x{}", tree_arc.root_hex());
                    db.clear_merkle_dirty();
                    (
                        root,
                        tree_arc,
                        MerkleRootDelta::Incremental(super::merkle::IncrementalStats::default()),
                    )
                } else {
                    // Copy-on-write: if an ambient/op snapshot
                    // or the proof cache shares this tree,
                    // clone it (pointer bumps + hash memcpy)
                    // so the shared copy keeps serving its
                    // own root / rollback state.
                    let arc = db.merkle_tree.as_mut().unwrap();
                    let stats = Arc::make_mut(arc).apply_updates(updates.into_iter().collect());
                    let tree = arc.clone();
                    let root = format!("0x{}", tree.root_hex());
                    db.clear_merkle_dirty();
                    (root, tree, MerkleRootDelta::Incremental(stats))
                }
            }
        };
        // Stats + proof cache after releasing the db lock.
        {
            let mut cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
            match delta {
                MerkleRootDelta::FullBuild => cache.full_builds += 1,
                MerkleRootDelta::Incremental(stats) => {
                    cache.incremental_updates += 1;
                    cache.leaves_changed += stats.leaves_changed as u64;
                    cache.nodes_recomputed += stats.nodes_recomputed as u64;
                }
            }
        }
        // Batch 37 semantics kept: cache under its root so
        // the first proof for the committed tip is O(log n);
        // keyed by exact root, speculative trees are never
        // served for a different root.
        self.cache_proof_tree(&root, tree.clone());
        Some((root, tree))
    }

    /// Batch 38 measured root counters:
    /// `(full_builds, incremental_updates, leaves_changed,
    /// nodes_recomputed)`. A healthy block path shows one
    /// full build at boot then incremental updates with
    /// leaves/nodes proportional to the block's dirty set,
    /// not to state size.
    pub fn merkle_root_stats(&self) -> (u64, u64, u64, u64) {
        let cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
        (
            cache.full_builds,
            cache.incremental_updates,
            cache.leaves_changed,
            cache.nodes_recomputed,
        )
    }

    /// Batch 37: insert (or refresh) one proof tree in the
    /// per-root cache, enforcing entry/byte caps. Trees
    /// whose values were dropped for size are not cached;
    /// proofs for them rebuild (batch-37 oversized rule).
    fn cache_proof_tree(&self, root: &str, tree: Arc<super::merkle::IncrementalTree>) {
        if !tree.has_values() {
            return;
        }
        let bytes = tree.approx_bytes();
        if bytes > MERKLE_CACHE_MAX_ENTRY_BYTES {
            return;
        }
        let mut cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.entries.retain(|e| e.root != root);
        cache.entries.insert(
            0,
            CachedProofTree {
                root: root.to_string(),
                tree,
                bytes,
            },
        );
        while cache.entries.len() > MERKLE_CACHE_MAX_ENTRIES
            || cache.entries.iter().map(|e| e.bytes).sum::<usize>() > MERKLE_CACHE_MAX_TOTAL_BYTES
        {
            if cache.entries.pop().is_none() {
                break;
            }
        }
    }

    /// Batch 37: cached tree for exactly this root, if
    /// present (refreshes LRU order, counts the hit/miss).
    fn cached_proof_tree(&self, root: &str) -> Option<Arc<super::merkle::IncrementalTree>> {
        let mut cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
        match cache.entries.iter().position(|e| e.root == root) {
            Some(pos) => {
                cache.hits += 1;
                let entry = cache.entries.remove(pos);
                let out = entry.tree.clone();
                cache.entries.insert(0, entry);
                Some(out)
            }
            None => {
                cache.misses += 1;
                None
            }
        }
    }

    /// (cached_roots, hits, misses) of the batch-37 proof
    /// cache; honest counters for tests/status, no estimates.
    pub fn merkle_proof_cache_stats(&self) -> (usize, u64, u64) {
        let cache = self.merkle_cache.lock().unwrap_or_else(|e| e.into_inner());
        (cache.entries.len(), cache.hits, cache.misses)
    }

    /// Batch 37: inclusion proof + committed value for one
    /// EXACT root (the committed tip root at the RPC layer).
    ///
    /// Cache hit: O(log n) proof from the cached tree, no
    /// state scan — and still correct after local state has
    /// moved past that root, because the proof verifies
    /// against the root it was built for, which is the root
    /// the caller asked to anchor to. Cache miss: bring the
    /// current tree up to date (batch 38: incrementally on
    /// memory/KV); if the current root is not the asked-for
    /// root, `Err(Diverged)` (fail-closed, the batch-36 409
    /// semantics) and nothing is served or cached under the
    /// asked-for root. `Ok(None)` = key absent at that
    /// root. Self-verifies before returning, cache hit or
    /// not.
    pub async fn state_merkle_proof_for_root(
        &self,
        root: &str,
        key: &str,
    ) -> Result<Option<(Vec<u8>, super::merkle::InclusionProof)>, ProofForRootError> {
        if let Some(tree) = self.cached_proof_tree(root) {
            return Self::proof_from_tree(&tree, key).map_err(ProofForRootError::Internal);
        }
        if let Some((current, tree)) = self.merkle_tree_current() {
            if current != root {
                return Err(ProofForRootError::Diverged { current });
            }
            if tree.has_values() {
                return Self::proof_from_tree(&tree, key).map_err(ProofForRootError::Internal);
            }
            // Oversized state (values dropped): fall through
            // to the full-entry rebuild below.
        } else {
            // Batch 60: Postgres dirty-tracking tree — no
            // O(state) scan unless tracking is in doubt or
            // the state is oversized (values dropped).
            let (current, tree) = self
                .pg_merkle_tree_current()
                .await
                .map_err(ProofForRootError::Internal)?;
            if current != root {
                return Err(ProofForRootError::Diverged { current });
            }
            if tree.has_values() {
                let out = Self::proof_from_tree(&tree, key).map_err(ProofForRootError::Internal)?;
                self.cache_proof_tree(root, tree);
                return Ok(out);
            }
            // Oversized: full-entry rebuild below.
        }
        let entries = self
            .state_merkle_entries()
            .await
            .map_err(ProofForRootError::Internal)?;
        let (current, tree) = self.pg_merkle_tree_from_entries(&entries);
        if current != root {
            return Err(ProofForRootError::Diverged { current });
        }
        let out =
            Self::proof_from_entries(&entries, &tree, key).map_err(ProofForRootError::Internal)?;
        self.cache_proof_tree(root, tree);
        Ok(out)
    }

    fn proof_from_tree(
        tree: &super::merkle::IncrementalTree,
        key: &str,
    ) -> Result<Option<(Vec<u8>, super::merkle::InclusionProof)>, String> {
        let Some(proof) = tree.proof(key) else {
            return Ok(None);
        };
        let value = tree
            .value(key)
            .map(|v| v.to_vec())
            .ok_or_else(|| "merkle proof value not retained".to_string())?;
        if !super::merkle::verify_proof(&tree.root(), key, &value, &proof) {
            return Err("merkle proof self-verification failed".to_string());
        }
        Ok(Some((value, proof)))
    }

    /// Proof + value from a full entry scan (oversized
    /// states whose tree dropped values, Postgres path).
    fn proof_from_entries(
        entries: &[(String, Vec<u8>)],
        tree: &super::merkle::IncrementalTree,
        key: &str,
    ) -> Result<Option<(Vec<u8>, super::merkle::InclusionProof)>, String> {
        let Some(proof) = tree.proof(key) else {
            return Ok(None);
        };
        let value = entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| "merkle proof key vanished from entries".to_string())?;
        if !super::merkle::verify_proof(&tree.root(), key, &value, &proof) {
            return Err("merkle proof self-verification failed".to_string());
        }
        Ok(Some((value, proof)))
    }

    /// Inclusion proof for one canonical entry key
    /// (e.g. `account/<addr>`, `module/<name>`, `validators`,
    /// `governance/proposal/<id>`,
    /// `governance/vote/<id>/<escaped voter>`, `scheme`);
    /// `Ok(None)` if absent. Verifies against the committed
    /// `module_state_hash` (strip the `0x` prefix).
    pub async fn state_merkle_proof(
        &self,
        key: &str,
    ) -> Result<Option<super::merkle::InclusionProof>, String> {
        if let Some((_root, tree)) = self.merkle_tree_current() {
            return Ok(tree.proof(key));
        }
        // Batch 60: dirty-tracking tree (proof needs only
        // hashes, so even an oversized tree serves it).
        let (_root, tree) = self.pg_merkle_tree_current().await?;
        Ok(tree.proof(key))
    }

    /// Batch 36: inclusion proof WITH the committed value and
    /// root, all from one tree build — a light client needs
    /// the value to verify, and building root and proof in
    /// separate calls could straddle a state change and hand
    /// out a proof that does not verify against the root it
    /// was served with. Self-verifies before returning: a
    /// proof that fails against its own root is an internal
    /// error, never served. Returns `(root, Option<(value,
    /// proof)>)` — root always (`0x`-prefixed like
    /// `module_state_hash`) so callers can check the current
    /// root against the committed tip hash before deciding
    /// absent-key vs diverged-state; the pair is `None` iff
    /// the key is absent. Batch 38: on memory/KV the tree
    /// is the incremental one, updated atomically under the
    /// db lock, so root+value+proof are one snapshot.
    pub async fn state_merkle_proof_with_value(
        &self,
        key: &str,
    ) -> Result<(String, Option<(Vec<u8>, super::merkle::InclusionProof)>), String> {
        if let Some((root, tree)) = self.merkle_tree_current() {
            if tree.has_values() {
                let found = Self::proof_from_tree(&tree, key)?;
                return Ok((root, found));
            }
            // Oversized: full-entry fallback below.
        } else {
            // Batch 60: dirty-tracking tree.
            let (root, tree) = self.pg_merkle_tree_current().await?;
            if tree.has_values() {
                let found = Self::proof_from_tree(&tree, key)?;
                self.cache_proof_tree(&root, tree);
                return Ok((root, found));
            }
            // Oversized: full-entry fallback below.
        }
        let entries = self.state_merkle_entries().await?;
        let (root, tree) = self.pg_merkle_tree_from_entries(&entries);
        let found = Self::proof_from_entries(&entries, &tree, key)?;
        self.cache_proof_tree(&root, tree);
        Ok((root, found))
    }

    async fn state_merkle_entries(&self) -> Result<Vec<(String, Vec<u8>)>, String> {
        // Batch 38: memory/KV full scan shares the entry
        // constructors with the incremental path
        // (`merkle_entries_from_db`); Postgres keeps its SQL
        // scan below and the same constructors for assembly,
        // so both backends commit to the identical root.
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(merkle_entries_from_db(&db));
        }
        let snapshots: Vec<(String, serde_json::Value)>;
        let proposals: Vec<serde_json::Value>;
        let votes: Vec<(i64, String, bool)>;
        let accounts: Vec<(String, String, String, i64)>;
        let validators: serde_json::Value;
        {
            let mut snaps: Vec<(String, serde_json::Value)> = sqlx::query_as(
                "SELECT module, state FROM module_state ORDER BY module COLLATE \"C\" ASC",
            )
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("state_merkle_entries snapshots: {}", e))?;
            snaps.retain(|(k, _)| !LOCAL_ONLY_MODULE_STATE_KEYS.contains(&k.as_str()));
            snapshots = snaps;
            #[derive(FromRow)]
            struct ProposalHashRow {
                id: i64,
                title: String,
                description: String,
                proposer: String,
                amount: String,
                recipient: Option<String>,
                votes_for: i64,
                votes_against: i64,
                status: String,
                created_epoch: i64,
                ends_epoch: i64,
                executed_epoch: Option<i64>,
            }
            // Timestamps as epoch seconds: canonical regardless
            // of the DB session timezone.
            let rows: Vec<ProposalHashRow> = sqlx::query_as(
                "SELECT id, title, description, proposer, amount::text AS amount, \
                 recipient, votes_for, votes_against, status, \
                 EXTRACT(EPOCH FROM created_at)::bigint AS created_epoch, \
                 EXTRACT(EPOCH FROM voting_ends_at)::bigint AS ends_epoch, \
                 EXTRACT(EPOCH FROM executed_at)::bigint AS executed_epoch \
                 FROM governance_proposals ORDER BY id ASC",
            )
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("state_merkle_entries proposals: {}", e))?;
            proposals = rows
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "id": p.id, "title": p.title, "description": p.description,
                        "proposer": p.proposer, "amount": p.amount,
                        "recipient": p.recipient, "votes_for": p.votes_for,
                        "votes_against": p.votes_against, "status": p.status,
                        "created_at": p.created_epoch,
                        "voting_ends_at": p.ends_epoch,
                        "executed_at": p.executed_epoch,
                    })
                })
                .collect();
            votes = sqlx::query_as(
                "SELECT proposal_id, voter, vote_for FROM governance_votes \
                 ORDER BY proposal_id ASC, voter COLLATE \"C\" ASC",
            )
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("state_merkle_entries votes: {}", e))?;
            accounts = sqlx::query_as(
                "SELECT address, balance::text, nonce::text, sequence \
                 FROM accounts ORDER BY address COLLATE \"C\" ASC",
            )
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("state_merkle_entries accounts: {}", e))?;
            validators = self.pg_validators_hash_json().await?;
        }
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        entries.push(merkle_scheme_entry());
        let auth_nonces: Vec<(String, i64)> =
            sqlx::query_as("SELECT address, nonce FROM auth_nonces WHERE starts_with(address, $1)")
                .bind(CONSENSUS_AUTH_NONCE_PREFIX)
                .fetch_all_on(self)
                .await
                .map_err(|e| format!("state_merkle_entries auth nonces: {e}"))?;
        for (address, nonce) in auth_nonces {
            let signer =
                consensus_nonce_signer(&address).ok_or("invalid consensus nonce address")?;
            entries.push(merkle_auth_nonce_entry(signer, nonce as u64));
        }
        for (addr, balance, nonce, sequence) in &accounts {
            entries.push(merkle_account_entry(addr, balance, nonce, *sequence));
        }
        for (k, v) in &snapshots {
            entries.push(merkle_module_entry(k, v));
        }
        entries.push(merkle_validators_entry(&validators));
        for p in &proposals {
            entries.push(merkle_proposal_entry(p));
        }
        for (proposal_id, voter, vote_for) in &votes {
            entries.push(merkle_vote_entry(*proposal_id, voter, *vote_for));
        }
        Ok(entries)
    }

    /// Persist the full JSON payload of the block at `height`
    /// (upsert — re-saving the same height replaces the payload).
    pub async fn save_block_payload(
        &self,
        height: u128,
        payload: &serde_json::Value,
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.block_data.insert(height, payload.clone());
            return Ok(());
        }
        sqlx::query(
            r#"INSERT INTO block_data (height, payload)
               VALUES ($1, $2)
               ON CONFLICT (height) DO UPDATE
               SET payload = EXCLUDED.payload"#,
        )
        .bind(pg_height_i64("save_block_payload", height)?)
        .bind(payload)
        .exec_on(self)
        .await
        .map_err(|e| format!("save_block_payload({}): {}", height, e))?;
        Ok(())
    }

    /// Load the stored payload for one block height, if present.
    pub async fn load_block_payload(
        &self,
        height: u128,
    ) -> Result<Option<serde_json::Value>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.block_data.get(&height).cloned());
        }
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as(r#"SELECT payload FROM block_data WHERE height = $1"#)
                .bind(pg_height_i64("load_block_payload", height)?)
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("load_block_payload({}): {}", height, e))?;
        Ok(row.map(|r| r.0))
    }

    /// Load up to `limit` block payloads at heights >= `from_height`,
    /// ordered by height ascending (for block sync).
    pub async fn load_block_payloads(
        &self,
        from_height: u128,
        limit: u32,
    ) -> Result<Vec<(u128, serde_json::Value)>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<(u128, serde_json::Value)> = db
                .block_data
                .iter()
                .filter(|(height, _)| **height >= from_height)
                .map(|(height, payload)| (*height, payload.clone()))
                .collect();
            out.sort_by_key(|(height, _)| *height);
            out.truncate(limit as usize);
            return Ok(out);
        }
        let rows: Vec<(i64, serde_json::Value)> = sqlx::query_as(
            r#"SELECT height, payload FROM block_data
               WHERE height >= $1
               ORDER BY height ASC
               LIMIT $2"#,
        )
        .bind(pg_height_i64("load_block_payloads", from_height)?)
        .bind(limit as i64)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("load_block_payloads({}): {}", from_height, e))?;
        rows.into_iter()
            .map(|(height, payload)| {
                Ok((pg_u64_nonneg("block_data.height", height)? as u128, payload))
            })
            .collect()
    }

    /// In-memory world state for tests and local experiments. Same account /
    /// block / tx semantics as the Postgres backend, including the genesis
    /// block and sequential, hash-linked block insertion — no database
    /// required, nothing persists across restarts.
    pub fn new_in_memory() -> Self {
        let state = Self {
            backend: Backend::Memory(Arc::new(Mutex::new(MemoryDb::default()))),
            tx_ctx: Arc::new(TxContext::default()),
            account_cache: Arc::new(super::state_cache::AccountReadCache::from_env()),
            merkle_cache: Arc::new(std::sync::Mutex::new(MerkleProofCache::default())),
            pg_merkle_lock: Arc::new(tokio::sync::Mutex::new(())),
            pg_merkle_owner: None,
        };
        // Genesis block, height 0 (insert_block validation allows only this
        // height on an empty chain).
        if let Backend::Memory(db) = &state.backend {
            let mut db = db.lock().unwrap();
            db.blocks.push(BlockInfo {
                height: 0,
                hash: genesis_block_hash(),
                prev_hash: GENESIS_PREV_HASH.to_string(),
                ts: 0,
                tx_count: 0,
            });
        }
        state
    }

    fn pg(&self) -> Option<&PgPool> {
        match &self.backend {
            Backend::Pg(db) => Some(db),
            Backend::Memory(_) | Backend::Kv(_) => None,
        }
    }

    fn mem(&self) -> Option<&Arc<Mutex<MemoryDb>>> {
        match &self.backend {
            Backend::Memory(db) => Some(db),
            // Batch 27: the KV backend's working set IS a
            // MemoryDb, so every mem() branch serves it with
            // identical semantics; durability is layered under
            // it by KvBackend::persist_locked.
            Backend::Kv(kv) => Some(&kv.db),
            Backend::Pg(_) => None,
        }
    }

    /// Batch 27: storage backend name for logs/status
    /// ("postgres" | "memory" | "redb (embedded KV)").
    pub fn storage_backend_name(&self) -> &'static str {
        match &self.backend {
            Backend::Pg(_) => "postgres",
            Backend::Memory(_) => "memory",
            Backend::Kv(kv) => kv.store.backend_name(),
        }
    }

    /// Batch 27: explicitly persist the KV backend now (one
    /// atomic batch of changed collections). No-op on
    /// Postgres/memory. Refused inside an ambient block
    /// transaction, where commit is the only persist point.
    pub async fn persist_kv(&self) -> Result<(), String> {
        if let Backend::Kv(kv) = &self.backend {
            if self.ambient_tx_active() {
                return Err("persist_kv inside ambient block transaction".to_string());
            }
            let _gate = kv.gate.clone().lock_owned().await;
            kv.persist_locked().map(|_| ())
        } else {
            Ok(())
        }
    }

    /// Insert genesis only on empty state. On an existing database require
    /// its immutable height-zero record to match the configured identifier
    /// and current canonical record shape. Never rewrite an old genesis.
    /// This verifies the stored identifier, not a genesis state manifest.
    pub async fn ensure_genesis_block(&self) -> Result<(), String> {
        let expected = genesis_block_hash();
        if self.try_latest_block().await?.is_some() {
            return self
                .verify_stored_genesis_record(&expected)
                .await
                .map(|_| ());
        }
        self.insert_block(0, &expected, GENESIS_PREV_HASH, 0, 0)
            .await?;
        self.verify_stored_genesis_record(&expected)
            .await
            .map(|_| ())
    }

    async fn verify_stored_genesis_record(&self, expected: &str) -> Result<BlockInfo, String> {
        let genesis = self
            .try_get_block(0)
            .await?
            .ok_or("existing chain missing height-zero genesis record")?;
        if genesis.height != 0
            || genesis.hash != expected
            || genesis.prev_hash != GENESIS_PREV_HASH
            || genesis.ts != 0
            || genesis.tx_count != 0
        {
            return Err("stored genesis record does not match configured chain identity or canonical genesis shape; refusing startup".into());
        }
        Ok(genesis)
    }

    /// Startup-only: initialize the fixed, already-accounted genesis
    /// buckets and zero-funded UBI account in one storage transaction.
    /// Existing balances (including fully released zero balances) are never
    /// overwritten. After block 0, a missing system account is corruption,
    /// not permission to credit the original allocation again.
    pub async fn initialize_genesis_system_accounts(&self) -> Result<(), String> {
        let _execution = super::module_log::execution_guard().await;
        let tx = self.begin_ambient_tx_guard().await?;
        let result = self.initialize_genesis_system_accounts_in_tx().await;
        match result {
            Ok(()) => tx.commit().await,
            Err(error) => {
                tx.rollback().await.map_err(|rollback| {
                    format!("genesis system accounts: {error}; rollback: {rollback}")
                })?;
                Err(error)
            }
        }
    }

    async fn initialize_genesis_system_accounts_in_tx(&self) -> Result<(), String> {
        let tip = self
            .try_latest_block()
            .await?
            .ok_or("missing genesis block")?;
        for (address, balance) in [
            (DEV_FUND_ACCOUNT, DEV_FUND_GENESIS_ALLOCATION),
            (FOUNDER_VESTING_ACCOUNT, FOUNDER_GENESIS_ALLOCATION),
            (COMMUNITY_AIRDROP_ACCOUNT, COMMUNITY_AIRDROP_ALLOCATION),
            ("system:ubi-pool", 0),
        ] {
            if self.try_get_balance(address).await?.is_none() {
                if tip.height != 0 {
                    return Err(format!(
                        "missing genesis system account {address} at block {}; refusing re-credit",
                        tip.height
                    ));
                }
                self.create_account_if_absent(address, balance).await?;
            }
        }
        Ok(())
    }

    /// Phase 6 startup recovery check: with atomic block apply, a
    /// crash mid-apply leaves either the full block (committed) or
    /// none of it (transaction rolled back on disconnect), so
    /// receipts / block payloads above the tip can only come from a
    /// pre-phase-6 partial apply or manual DB edits. Log loudly;
    /// do not silently delete (their balance effects cannot be
    /// undone here) — the node reconverges by re-applying/syncing
    /// the missing height, and nonce-claim dedupe prevents
    /// double-execution of any op whose effects did persist.
    /// Pending ops are recovered separately
    /// (ModuleMempool::recover_pending, phase 5).
    pub async fn check_no_partial_block(&self) {
        let Some(pool) = self.pg() else { return };
        // Batch 40: unreadable/negative tip is reported,
        // not silently treated as genesis height 0 (which
        // would flag every receipt/payload as partial).
        let tip: i64 =
            match sqlx::query_scalar::<_, i64>("SELECT COALESCE(MAX(height), 0) FROM blocks")
                .fetch_one(pool)
                .await
            {
                Ok(t) if t >= 0 => t,
                Ok(t) => {
                    eprintln!("⛔ Startup check: corrupt negative tip height {}", t);
                    return;
                }
                Err(e) => {
                    eprintln!("⛔ Startup check: tip query failed: {}", e);
                    return;
                }
            };
        for (table, sql) in [
            (
                "module_receipts",
                "SELECT COUNT(*) FROM module_receipts WHERE height > $1",
            ),
            (
                "block_data",
                "SELECT COUNT(*) FROM block_data WHERE height > $1",
            ),
        ] {
            if let Ok(n) = sqlx::query_scalar::<_, i64>(sql)
                .bind(tip)
                .fetch_one(pool)
                .await
            {
                if n > 0 {
                    eprintln!(
                        "⛔ Startup check: {} row(s) in {} above tip height {} — \
                         possible pre-phase-6 partial block apply; investigate \
                         before trusting this DB",
                        n, table, tip
                    );
                }
            }
        }
    }

    /// The current chain tip (highest stored block), if any.
    /// Batch 40: fallible primary — `Err` = corrupt row or
    /// DB error, distinct from `Ok(None)` = empty chain.
    pub async fn try_latest_block(&self) -> Result<Option<BlockInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.blocks.iter().max_by_key(|b| b.height).cloned());
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks ORDER BY height DESC LIMIT 1"#
        )
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("try_latest_block: {}", e))?;
        row.map(pg_block_info).transpose()
    }

    pub async fn latest_block(&self) -> Option<BlockInfo> {
        read_fail_closed("latest_block", self.try_latest_block().await)
    }

    /// Create-if-absent with an initial balance (existing account is
    /// left untouched). UNACCOUNTED primitive (gate 4): the balance
    /// is not counted in `total_minted`. Production genesis funding
    /// must go through `apply_genesis_allocation` / `mint_with_cap`;
    /// this stays `pub` only because `src/bin/tps_bench` and
    /// `examples/` (separate crates) seed accounts with it.
    pub async fn create_account(&self, address: String, balance: u128) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address).or_insert(MemAccount {
                balance,
                nonce: 0,
                sequence: 0,
            });
            drop(db);
            self.invalidate_account_cache();
            return;
        }
        let b = BigDecimal::from(balance);
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO NOTHING
            "#,
        )
        .bind(address)
        .bind(b)
        .exec_on(self)
        .await;
        self.invalidate_account_cache();
    }

    /// Test/dev helper: set an account balance directly (creates the
    /// account if needed). Not exposed over RPC. UNACCOUNTED
    /// primitive (gate 4) — batch 12B: `pub(crate)`, every caller
    /// (tests, `state_batched::batch_commit`) is crate-internal, so
    /// no external crate can rewrite balances around supply
    /// accounting.
    pub(crate) async fn set_balance(&self, address: &str, balance: u128) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address.to_string()).or_default().balance = balance;
            drop(db);
            self.invalidate_account_cache();
            return;
        }
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO UPDATE SET balance = EXCLUDED.balance
            "#,
        )
        .bind(address)
        .bind(BigDecimal::from(balance))
        .exec_on(self)
        .await;
        self.invalidate_account_cache();
    }

    /// Test/dev helper: set an account sequence directly.
    /// `pub(crate)` for the same reason as `set_balance` (batch 12B).
    pub(crate) async fn set_sequence(&self, address: &str, sequence: u64) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address.to_string()).or_default().sequence = sequence;
            drop(db);
            self.invalidate_account_cache();
            return;
        }
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, 0, 0, $2)
            ON CONFLICT (address) DO UPDATE SET sequence = EXCLUDED.sequence
            "#,
        )
        .bind(address)
        .bind(sequence as i64)
        .exec_on(self)
        .await;
        self.invalidate_account_cache();
    }

    pub async fn try_get_balance(&self, address: &str) -> Result<Option<u128>, String> {
        Ok(self
            .try_get_balance_and_sequence(address)
            .await?
            .map(|(b, _)| b))
    }

    pub async fn get_balance(&self, address: &str) -> Option<u128> {
        read_fail_closed("get_balance", self.try_get_balance(address).await)
    }

    /// Batch 7 cached read path: served from the two-level account
    /// cache when no ambient block transaction is active; inside a
    /// block transaction it always reads through (uncommitted
    /// effects must be visible) and does not populate the cache.
    /// Batch 40 fallible primary: corrupt balance/sequence
    /// is `Err`, absent account is `Ok(None)` — a corrupt
    /// sequence no longer reads as 0 (which would admit a
    /// replayed sequence-0 tx at RPC admission).
    pub async fn try_get_balance_and_sequence(
        &self,
        address: &str,
    ) -> Result<Option<(u128, u64)>, String> {
        let cacheable = !self.ambient_tx_active();
        if cacheable {
            if let Some((balance, sequence)) = self.account_cache.get(address) {
                return Ok(Some((balance, sequence)));
            }
        }
        let result = if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            db.accounts.get(address).map(|a| (a.balance, a.sequence))
        } else {
            let row = sqlx::query_as::<_, AccountRow>(
                r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1"#,
            )
            .bind(address)
            .fetch_optional_on(self)
            .await
            .map_err(|e| format!("try_get_balance_and_sequence: {}", e))?;
            match row {
                Some(row) => Some((
                    pg_u128_dec("accounts.balance", &row.balance)?,
                    pg_u64_nonneg("accounts.sequence", row.sequence)?,
                )),
                None => None,
            }
        };
        if cacheable {
            if let Some((balance, sequence)) = result {
                self.account_cache.put(address, balance, sequence);
            }
        }
        Ok(result)
    }

    pub async fn get_balance_and_sequence(&self, address: &str) -> Option<(Option<u128>, u64)> {
        read_fail_closed(
            "get_balance_and_sequence",
            self.try_get_balance_and_sequence(address).await,
        )
        .map(|(b, seq)| (Some(b), seq))
    }

    pub async fn try_get_block_by_hash(&self, hash: &str) -> Result<Option<BlockInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.blocks.iter().find(|b| b.hash == hash).cloned());
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks WHERE hash = $1"#,
        )
        .bind(hash)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("try_get_block_by_hash: {}", e))?;
        row.map(pg_block_info).transpose()
    }

    pub async fn get_block_by_hash(&self, hash: &str) -> Option<BlockInfo> {
        read_fail_closed("get_block_by_hash", self.try_get_block_by_hash(hash).await)
    }

    /// Add balance to account. Creates the account if it does not
    /// exist yet. UNACCOUNTED primitive (gate 4): credits are NOT
    /// counted in `total_minted` — production mint paths must use
    /// `mint_with_cap` / `apply_block_economics` /
    /// `Miner::credit_reward_ops`, which count before/while calling
    /// this. Batch 12B: `pub(crate)` (all callers are
    /// crate-internal: miner rewards + the accounted helpers above),
    /// so the raw credit cannot be reached from bin/example crates.
    pub(crate) async fn add_balance(&self, address: &str, amount: u128) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let acc = db.accounts.entry(address.to_string()).or_default();
            acc.balance = acc
                .balance
                .checked_add(amount)
                .ok_or_else(|| "Balance overflow".to_string())?;
            drop(db);
            self.invalidate_account_cache();
            return Ok(());
        }
        let amount_dec = BigDecimal::from(amount);
        sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO UPDATE
            SET balance = accounts.balance + EXCLUDED.balance
            "#,
        )
        .bind(address)
        .bind(&amount_dec)
        .exec_on(self)
        .await
        .map_err(|e| format!("Failed to add balance: {}", e))?;

        self.invalidate_account_cache();
        Ok(())
    }

    pub async fn try_get_nonce(&self, address: &str) -> Result<Option<u128>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.accounts.get(address).map(|a| a.nonce));
        }
        let row = sqlx::query_as::<_, NonceRow>(r#"SELECT nonce FROM accounts WHERE address = $1"#)
            .bind(address)
            .fetch_optional_on(self)
            .await
            .map_err(|e| format!("try_get_nonce: {}", e))?;
        row.map(|r| pg_u128_dec("accounts.nonce", &r.nonce))
            .transpose()
    }

    pub async fn get_nonce(&self, address: &str) -> Option<u128> {
        read_fail_closed("get_nonce", self.try_get_nonce(address).await)
    }

    pub async fn try_get_sequence(&self, address: &str) -> Result<Option<u64>, String> {
        Ok(self
            .try_get_balance_and_sequence(address)
            .await?
            .map(|(_, seq)| seq))
    }

    pub async fn get_sequence(&self, address: &str) -> Option<u64> {
        read_fail_closed("get_sequence", self.try_get_sequence(address).await)
    }

    pub async fn transfer_balance(
        &self,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<String, String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let (from_balance, from_nonce) = db
                .accounts
                .get(from)
                .map(|a| (a.balance, a.nonce))
                .unwrap_or((0, 0));
            if from_balance < amount {
                return Err(format!(
                    "Insufficient balance: has {}, needs {}",
                    from_balance, amount
                ));
            }
            if let Some(acc) = db.accounts.get_mut(from) {
                acc.balance -= amount;
                acc.nonce += 1;
            }
            let to_acc = db.accounts.entry(to.to_string()).or_default();
            to_acc.balance += amount;
            drop(db);
            self.invalidate_cache_if_not_ambient();
            return Ok(internal_transfer_reference(from, to, amount, from_nonce));
        }
        let from = from.to_string();
        let to = to.to_string();
        let reference = self
            .with_db_unit(move |conn| Box::pin(transfer_balance_pg(conn, from, to, amount)))
            .await?;
        self.invalidate_cache_if_not_ambient();
        Ok(reference)
    }

    /// Apply transaction with fee and nonce check in a single DB transaction.
    pub async fn apply_transaction_with_fee(
        &self,
        from: &str,
        to: &str,
        nonce: u128,
        value: u128,
        fee: u128,
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let sender = db
                .accounts
                .get(from)
                .ok_or_else(|| "Sender not found".to_string())?;
            if sender.nonce != nonce {
                return Err(format!(
                    "Invalid nonce: expected {}, got {}",
                    sender.nonce, nonce
                ));
            }
            let total_cost = value
                .checked_add(fee)
                .ok_or_else(|| "Overflow when adding fee".to_string())?;
            if sender.balance < total_cost {
                return Err(format!(
                    "Insufficient balance: has {}, needs {} (value {} + fee {})",
                    sender.balance, total_cost, value, fee
                ));
            }
            let sender = db.accounts.get_mut(from).unwrap();
            sender.balance -= total_cost;
            sender.nonce += 1;
            db.accounts.entry(to.to_string()).or_default().balance += value;
            drop(db);
            self.invalidate_cache_if_not_ambient();
            return Ok(());
        }
        let from = from.to_string();
        let to = to.to_string();
        let result = self
            .with_db_unit(move |conn| {
                Box::pin(apply_transaction_with_fee_pg(
                    conn, from, to, nonce, value, fee,
                ))
            })
            .await;
        if result.is_ok() {
            self.invalidate_cache_if_not_ambient();
        }
        result
    }

    pub async fn apply_nusa_tx(
        &self,
        from: &str,
        to: &str,
        sequence: u64,
        amount: u128,
        fee: u128,
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let sender = db
                .accounts
                .get(from)
                .ok_or_else(|| "Sender not found".to_string())?;
            if sender.sequence != sequence {
                return Err(format!(
                    "Invalid sequence: expected {}, got {}",
                    sender.sequence, sequence
                ));
            }
            let total_cost = amount
                .checked_add(fee)
                .ok_or_else(|| "Overflow when adding fee".to_string())?;
            if sender.balance < total_cost {
                return Err(format!(
                    "Insufficient balance: has {}, needs {} (amount {} + fee {})",
                    sender.balance, total_cost, amount, fee
                ));
            }
            let sender = db.accounts.get_mut(from).unwrap();
            sender.balance -= total_cost;
            sender.sequence += 1;
            db.accounts.entry(to.to_string()).or_default().balance += amount;
            drop(db);
            self.invalidate_cache_if_not_ambient();
            return Ok(());
        }
        let from = from.to_string();
        let to = to.to_string();
        let result = self
            .with_db_unit(move |conn| {
                Box::pin(apply_nusa_tx_pg(conn, from, to, sequence, amount, fee))
            })
            .await;
        if result.is_ok() {
            self.invalidate_cache_if_not_ambient();
        }
        result
    }

    /// Batch 73: apply absolute balance (and optionally
    /// sequence) updates for a set of accounts, fallibly.
    /// Used by EVM execution commit: the interpreter computes
    /// final balances for every touched account, and they land
    /// here in one call — inside the ambient block transaction
    /// on Postgres, so block apply stays atomic. Unlike the
    /// pub(crate) set_balance test helper, errors propagate.
    pub async fn apply_account_updates(
        &self,
        updates: &[(String, u128, Option<u64>)],
    ) -> Result<(), String> {
        if updates.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for (address, balance, sequence) in updates {
                let account = db.accounts.entry(address.clone()).or_default();
                account.balance = *balance;
                if let Some(sequence) = sequence {
                    account.sequence = *sequence;
                }
            }
            drop(db);
            self.invalidate_cache_if_not_ambient();
            return Ok(());
        }
        for (address, balance, sequence) in updates {
            sqlx::query(
                r#"
                INSERT INTO accounts (address, balance, nonce, sequence)
                VALUES ($1, $2, 0, $3)
                ON CONFLICT (address) DO UPDATE
                SET balance = EXCLUDED.balance,
                    sequence = CASE WHEN $4 THEN EXCLUDED.sequence
                                    ELSE accounts.sequence END
                "#,
            )
            .bind(address)
            .bind(BigDecimal::from(*balance))
            .bind(sequence.unwrap_or(0) as i64)
            .bind(sequence.is_some())
            .exec_on(self)
            .await
            .map_err(|e| format!("apply_account_updates({}): {}", address, e))?;
        }
        self.invalidate_cache_if_not_ambient();
        Ok(())
    }

    /// Insert a block, enforcing chain continuity: on an empty chain only
    /// the genesis block (height 0) is accepted; afterwards the height must
    /// be exactly tip+1 and prev_hash must equal the tip's hash. This makes
    /// gaps, duplicate heights and broken links impossible at the storage
    /// layer, whoever the producer is.
    pub async fn insert_block(
        &self,
        height: u128,
        hash: &str,
        prev_hash: &str,
        ts: i64,
        tx_count: usize,
    ) -> Result<(), String> {
        // Batch 40: corrupt tip errors here instead of
        // looking like an empty chain that accepts genesis.
        match self.try_latest_block().await? {
            None => {
                if height != 0 {
                    return Err(format!(
                        "First block must be genesis height 0, got {}",
                        height
                    ));
                }
            }
            Some(tip) => {
                if height != tip.height + 1 {
                    return Err(format!(
                        "Block height {} is not sequential: tip is {}, expected {}",
                        height,
                        tip.height,
                        tip.height + 1
                    ));
                }
                if prev_hash != tip.hash {
                    return Err(format!(
                        "Block prev_hash {} does not match tip hash {} at height {}",
                        prev_hash, tip.hash, tip.height
                    ));
                }
            }
        }

        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            // Re-check under the lock so concurrent inserts cannot both pass.
            if let Some(tip) = db.blocks.iter().max_by_key(|b| b.height) {
                if height != tip.height + 1 || prev_hash != tip.hash {
                    return Err("Block no longer extends the tip".to_string());
                }
            }
            db.blocks.push(BlockInfo {
                height,
                hash: hash.to_string(),
                prev_hash: prev_hash.to_string(),
                ts,
                tx_count: tx_count as i32,
            });
            return Ok(());
        }
        sqlx::query(
            r#"INSERT INTO blocks (height, hash, prev_hash, ts, tx_count) VALUES ($1, $2, $3, $4, $5)"#
        )
        .bind(pg_height_i64("insert_block", height)?)
        .bind(hash)
        .bind(prev_hash)
        .bind(ts)
        .bind(tx_count as i32)
        .exec_on(self)
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn insert_transactions(
        &self,
        height: u128,
        txs: &[crate::core::NusaTxV1],
        receipts: &[crate::core::NusaTxReceipt],
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for (tx, receipt) in txs.iter().zip(receipts.iter()) {
                db.transactions.entry(tx.hash.clone()).or_insert(TxInfo {
                    hash: tx.hash.clone(),
                    height,
                    from_addr: tx.from.clone(),
                    to_addr: tx.to.clone(),
                    amount: tx.amount.to_string(),
                    fee: tx.fee.to_string(),
                    sequence: tx.sequence as i64,
                    status: if receipt.status { "success" } else { "failed" }.to_string(),
                    ts: receipt.ts,
                });
            }
            return Ok(());
        }
        if txs.is_empty() || receipts.is_empty() {
            return Ok(());
        }
        let n = txs.len().min(receipts.len());
        let mut hashes = Vec::with_capacity(n);
        let mut heights = Vec::with_capacity(n);
        let mut from_addrs = Vec::with_capacity(n);
        let mut to_addrs = Vec::with_capacity(n);
        let mut amounts = Vec::with_capacity(n);
        let mut fees = Vec::with_capacity(n);
        let mut sequences = Vec::with_capacity(n);
        let mut statuses = Vec::with_capacity(n);
        let mut timestamps = Vec::with_capacity(n);
        for (tx, receipt) in txs.iter().zip(receipts.iter()) {
            hashes.push(tx.hash.clone());
            heights.push(pg_height_i64("insert_transactions", height)?);
            from_addrs.push(tx.from.clone());
            to_addrs.push(tx.to.clone());
            amounts.push(tx.amount.to_string());
            fees.push(tx.fee.to_string());
            sequences.push(tx.sequence as i64);
            statuses.push(if receipt.status { "success" } else { "failed" }.to_string());
            timestamps.push(receipt.ts);
        }
        sqlx::query(
            r#"
            INSERT INTO transactions
              (hash, height, from_addr, to_addr, amount, fee, sequence, status, ts)
            SELECT u.hash, u.height, u.from_addr, u.to_addr,
                   u.amount::numeric, u.fee::numeric, u.sequence, u.status, u.ts
            FROM UNNEST(
              $1::text[], $2::bigint[], $3::text[], $4::text[],
              $5::text[], $6::text[], $7::bigint[], $8::text[], $9::bigint[]
            ) AS u(hash, height, from_addr, to_addr, amount, fee, sequence, status, ts)
            ON CONFLICT (hash) DO NOTHING
            "#,
        )
        .bind(&hashes)
        .bind(&heights)
        .bind(&from_addrs)
        .bind(&to_addrs)
        .bind(&amounts)
        .bind(&fees)
        .bind(&sequences)
        .bind(&statuses)
        .bind(&timestamps)
        .exec_on(self)
        .await
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub async fn try_get_block(&self, height: u128) -> Result<Option<BlockInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.blocks.iter().find(|b| b.height == height).cloned());
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks WHERE height = $1"#,
        )
        .bind(pg_height_i64("try_get_block", height)?)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("try_get_block: {}", e))?;
        row.map(pg_block_info).transpose()
    }

    pub async fn get_block(&self, height: u128) -> Option<BlockInfo> {
        read_fail_closed("get_block", self.try_get_block(height).await)
    }

    pub async fn try_get_tx(&self, hash: &str) -> Result<Option<TxInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.transactions.get(hash).cloned());
        }
        let row = sqlx::query_as::<_, TxRow>(
            r#"SELECT hash, height, from_addr, to_addr, amount, fee, sequence, status, ts FROM transactions WHERE hash = $1"#
        )
        .bind(hash)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("try_get_tx: {}", e))?;
        row.map(pg_tx_info).transpose()
    }

    pub async fn get_tx(&self, hash: &str) -> Option<TxInfo> {
        read_fail_closed("get_tx", self.try_get_tx(hash).await)
    }

    /// Batch 40 fallible primary: DB error / negative
    /// aggregate is `Err`, not a fake (0, 0) chain.
    pub async fn try_get_chain_metrics(&self) -> Result<(u128, u128), String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let height = db.blocks.iter().map(|b| b.height).max().unwrap_or(0);
            return Ok((height, db.transactions.len() as u128));
        }
        let (height,): (i64,) =
            sqlx::query_as(r#"SELECT COALESCE(MAX(height), 0) as height FROM blocks"#)
                .fetch_optional_on(self)
                .await
                .map_err(|e| format!("try_get_chain_metrics height: {}", e))?
                .ok_or_else(|| "try_get_chain_metrics: height aggregate missing".to_string())?;
        let (tx_count,): (i64,) = sqlx::query_as(r#"SELECT COUNT(*) as count FROM transactions"#)
            .fetch_optional_on(self)
            .await
            .map_err(|e| format!("try_get_chain_metrics tx_count: {}", e))?
            .ok_or_else(|| "try_get_chain_metrics: count aggregate missing".to_string())?;
        Ok((
            pg_u64_nonneg("blocks.height(max)", height)? as u128,
            pg_u64_nonneg("transactions.count", tx_count)? as u128,
        ))
    }

    pub async fn get_chain_metrics(&self) -> (u128, u128) {
        match self.try_get_chain_metrics().await {
            Ok(m) => m,
            Err(e) => {
                eprintln!("⛔ get_chain_metrics read failed closed: {}", e);
                (0, 0)
            }
        }
    }

    pub async fn save_wasm_contract(
        &self,
        contract_id: &str,
        bytecode: &[u8],
        commitment: &[u8],
    ) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.wasm_contracts.insert(
                contract_id.to_string(),
                WasmContractInfo {
                    contract_id: contract_id.to_string(),
                    bytecode: bytecode.to_vec(),
                    commitment: commitment.to_vec(),
                },
            );
            return Ok(());
        }
        sqlx::query(
            r#"
            INSERT INTO wasm_contracts (contract_id, bytecode, commitment)
            VALUES ($1, $2, $3)
            ON CONFLICT (contract_id) DO UPDATE
              SET bytecode = EXCLUDED.bytecode,
                  commitment = EXCLUDED.commitment
            "#,
        )
        .bind(contract_id)
        .bind(bytecode)
        .bind(commitment)
        .exec_on(self)
        .await
        .map_err(|e| e.to_string())?;

        Ok(())
    }

    pub async fn load_wasm_contracts(&self) -> Result<Vec<WasmContractInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<WasmContractInfo> = db.wasm_contracts.values().cloned().collect();
            out.sort_by(|a, b| a.contract_id.cmp(&b.contract_id));
            return Ok(out);
        }
        let rows = sqlx::query_as::<_, WasmContractRow>(
            r#"SELECT contract_id, bytecode, commitment FROM wasm_contracts ORDER BY contract_id"#,
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| e.to_string())?;

        Ok(rows
            .into_iter()
            .map(|row| WasmContractInfo {
                contract_id: row.contract_id,
                bytecode: row.bytecode,
                commitment: row.commitment,
            })
            .collect())
    }

    // Helper methods for governance system (Postgres only)
    pub async fn db_query(&self, query: &'static str) -> Result<Vec<Vec<String>>, String> {
        let _db = self
            .pg()
            .ok_or_else(|| "db_query is not supported by the in-memory backend".to_string())?;
        let rows = sqlx::query(query)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("Query failed: {}", e))?;

        let mut result = Vec::new();
        for row in rows {
            let mut row_data = Vec::new();
            for i in 0..row.len() {
                let value: Option<String> = row.try_get(i).ok();
                row_data.push(value.unwrap_or_default());
            }
            result.push(row_data);
        }
        Ok(result)
    }

    pub async fn db_execute(&self, query: &'static str) -> Result<(), String> {
        self.invalidate_cache_if_not_ambient();
        let _db = self
            .pg()
            .ok_or_else(|| "db_execute is not supported by the in-memory backend".to_string())?;
        sqlx::query(query)
            .exec_on(self)
            .await
            .map_err(|e| format!("Execute failed: {}", e))?;
        Ok(())
    }

    pub async fn transfer(&self, from: &str, to: &str, amount: u128) -> Result<(), String> {
        self.invalidate_cache_if_not_ambient();
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let from_balance = db
                .accounts
                .get(from)
                .map(|a| a.balance)
                .ok_or_else(|| format!("From account not found: {}", from))?;
            if from_balance < amount {
                return Err(format!(
                    "Insufficient balance: {} < {}",
                    from_balance, amount
                ));
            }
            db.accounts.get_mut(from).unwrap().balance -= amount;
            db.accounts.entry(to.to_string()).or_default().balance += amount;
            drop(db);
            self.invalidate_cache_if_not_ambient();
            return Ok(());
        }
        // Get balances
        let from_balance = self
            .get_balance(from)
            .await
            .ok_or_else(|| format!("From account not found: {}", from))?;

        if from_balance < amount {
            return Err(format!(
                "Insufficient balance: {} < {}",
                from_balance, amount
            ));
        }

        // Deduct from sender
        let new_from_balance = from_balance - amount;
        sqlx::query("UPDATE accounts SET balance = $1 WHERE address = $2")
            .bind(BigDecimal::from(new_from_balance))
            .bind(from)
            .exec_on(self)
            .await
            .map_err(|e| format!("Failed to update sender balance: {}", e))?;

        // Add to recipient (create account if needed, also when its
        // existing balance is exactly 0)
        sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO UPDATE
            SET balance = accounts.balance + EXCLUDED.balance
            "#,
        )
        .bind(to)
        .bind(BigDecimal::from(amount))
        .exec_on(self)
        .await
        .map_err(|e| format!("Failed to update recipient balance: {}", e))?;

        Ok(())
    }
}

// ---------------------------------------------------------------------
// Phase 5: state snapshot / restore, persisted module ops + receipts,
// validator staking, epoch validator sets, explorer read helpers.
//
// Phase 6: snapshot/restore is NO LONGER the rollback mechanism for
// speculative execution or block apply — those run in one ambient
// Postgres transaction (begin_ambient_tx / with_db_unit above;
// module_log::with_block_tx / speculative_execute), so a crash
// mid-apply cannot leave partial effects and there is no
// O(all-tables) dump per block. Snapshot/restore is retained only
// as a legacy/test utility and refuses to run inside an ambient
// transaction. Tables covered: accounts, module_state,
// governance_proposals, governance_votes, auth_nonces, blocks,
// transactions, block_data, module_ops_pending, module_receipts,
// validator_stakes, validator_unbonding, slashed_evidence,
// validator_epochs. Not covered: wasm_contracts.
// ---------------------------------------------------------------------

/// Opaque snapshot of all replicated-state tables. See module docs
/// above for the covered table list and the in-memory caveat.
pub struct StateSnapshot {
    inner: SnapshotInner,
}

enum SnapshotInner {
    Memory(Box<MemoryDb>),
    Pg(Box<PgSnapshot>),
}

#[derive(Default)]
struct PgSnapshot {
    accounts: Vec<(String, String, String, i64)>,
    module_state: Vec<(String, serde_json::Value)>,
    // id,title,description,proposer,amount,recipient,votes_for,
    // votes_against,status,created_at,voting_ends_at,executed_at
    proposals: Vec<(
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        i64,
        String,
        String,
        String,
        Option<String>,
    )>,
    votes: Vec<(i64, i64, String, bool, String)>,
    auth_nonces: Vec<(String, i64)>,
    blocks: Vec<(i64, String, String, i64, i32)>,
    // hash,height,from,to,amount,fee,sequence,status,ts
    transactions: Vec<(
        String,
        i64,
        String,
        String,
        String,
        String,
        i64,
        String,
        i64,
    )>,
    block_data: Vec<(i64, serde_json::Value)>,
    pending: Vec<(String, serde_json::Value, String)>,
    // op_id,height,idx,success,http_status,response,signer,path
    receipts: Vec<(
        String,
        i64,
        i64,
        bool,
        i32,
        serde_json::Value,
        String,
        String,
    )>,
    // validator,stake,status,updated_height,suspended_at_height,jailed,jailed_at_height,signed_w,missed_w
    stakes: Vec<(
        String,
        String,
        String,
        i64,
        Option<i64>,
        bool,
        Option<i64>,
        i64,
        i64,
    )>,
    unbonding: Vec<(i64, String, String, i64, bool)>,
    evidence: Vec<(String, String, i64)>,
    epochs: Vec<(i64, serde_json::Value, i64, serde_json::Value)>,
}

/// Canonical JSON of validator state for the module state hash.
/// Sorted by validator / (validator, release_height, amount) so the
/// encoding is identical on every node.
fn validators_hash_json(
    stakes: &[ValidatorStake],
    unbonding: Vec<&UnbondingEntry>,
    evidence: &[String],
) -> serde_json::Value {
    let mut stakes: Vec<&ValidatorStake> = stakes.iter().collect();
    stakes.sort_by(|a, b| a.validator.cmp(&b.validator));
    let mut unbonding = unbonding;
    unbonding.sort_by(|a, b| {
        (&a.validator, a.release_height, a.amount, a.slashed).cmp(&(
            &b.validator,
            b.release_height,
            b.amount,
            b.slashed,
        ))
    });
    let mut evidence: Vec<&String> = evidence.iter().collect();
    evidence.sort();
    serde_json::json!({
        "stakes": stakes.iter().map(|s| serde_json::json!({
            "validator": s.validator, "stake": s.stake.to_string(),
            "status": s.status, "updated_height": s.updated_height,
            "suspended_at_height": s.suspended_at_height,
            "jailed": s.jailed,
            "jailed_at_height": s.jailed_at_height,
            "signed_blocks_window": s.signed_blocks_window,
            "missed_blocks_window": s.missed_blocks_window,
        })).collect::<Vec<_>>(),
        "unbonding": unbonding.iter().map(|u| serde_json::json!({
            "validator": u.validator, "amount": u.amount.to_string(),
            "release_height": u.release_height, "slashed": u.slashed,
        })).collect::<Vec<_>>(),
        "slashed_evidence": evidence,
    })
}

/// Encode epoch weights + suspended set for the `weights` JSONB
/// column: `{"v":1,"weights":{"<addr>":"<base units>"},"suspended":[...]}`.
/// Keys sorted (serde_json Map preserves insertion order as built
/// here from a BTreeMap) so the stored form is canonical.
fn epoch_weights_json(weights: &HashMap<String, u128>, suspended: &[String]) -> serde_json::Value {
    let sorted: std::collections::BTreeMap<&String, &u128> = weights.iter().collect();
    let weights_obj: serde_json::Map<String, serde_json::Value> = sorted
        .into_iter()
        .map(|(addr, w)| (addr.clone(), serde_json::json!(w.to_string())))
        .collect();
    serde_json::json!({
        "v": 1,
        "weights": weights_obj,
        "suspended": suspended,
    })
}

/// Decode the `weights` JSONB column. Tolerates the phase 5
/// default `'{}'` and a bare `{addr: "weight"}` map (empty
/// weights/suspended = equal-weight quorum fallback), but
/// Batch 39: a PRESENT entry that does not parse is corrupt
/// state, not a dropped validator — silently filtering it
/// changed quorum weights vs memory/KV nodes, and a corrupt
/// `suspended` list silently re-included a slashed
/// validator. Those now error; callers abort/retry.
fn parse_epoch_weights_json(
    value: &serde_json::Value,
) -> Result<(HashMap<String, u128>, Vec<String>), String> {
    fn parse_map(
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<HashMap<String, u128>, String> {
        let mut out = HashMap::with_capacity(obj.len());
        for (addr, w) in obj {
            let weight = match w {
                serde_json::Value::String(s) => pg_u128_str("validator_epochs.weights", s)?,
                serde_json::Value::Number(n) => n.as_u64().map(|x| x as u128).ok_or_else(|| {
                    format!("corrupt validator_epochs.weights for {}: {}", addr, n)
                })?,
                other => {
                    return Err(format!(
                        "corrupt validator_epochs.weights for {}: {}",
                        addr, other
                    ))
                }
            };
            out.insert(addr.clone(), weight);
        }
        Ok(out)
    }
    let obj = value
        .as_object()
        .ok_or_else(|| format!("corrupt validator_epochs.weights: not an object: {}", value))?;
    if obj.is_empty() {
        return Ok((HashMap::new(), Vec::new()));
    }
    match obj.get("weights") {
        Some(w) => {
            let weights_obj = w
                .as_object()
                .ok_or_else(|| format!("corrupt validator_epochs.weights: {}", w))?;
            let suspended = match obj.get("suspended") {
                Some(sv) => serde_json::from_value::<Vec<String>>(sv.clone())
                    .map_err(|e| format!("corrupt validator_epochs.suspended: {}", e))?,
                None => Vec::new(),
            };
            Ok((parse_map(weights_obj)?, suspended))
        }
        // Legacy bare {addr: "weight"} map.
        None => Ok((parse_map(obj)?, Vec::new())),
    }
}

impl WorldState {
    /// All persisted module snapshots, sorted by module name. This is
    /// what the RPC restore hook needs to rebuild in-memory module
    /// services after a rollback.
    pub async fn load_all_module_states(&self) -> Result<Vec<(String, serde_json::Value)>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<(String, serde_json::Value)> = db
                .module_state
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            out.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            return Ok(out);
        }
        sqlx::query_as("SELECT module, state FROM module_state ORDER BY module COLLATE \"C\" ASC")
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("load_all_module_states: {}", e))
    }

    /// Legacy (phase 5) dump of every replicated-state table.
    /// Phase 6 apply/speculation do not use this; kept for tests
    /// and manual recovery tooling. Refuses inside an ambient
    /// block transaction, where it would read uncommitted state.
    pub async fn snapshot_state(&self) -> Result<StateSnapshot, String> {
        if self.ambient_tx_active() {
            return Err(
                "snapshot_state inside ambient block transaction (phase 6: use tx rollback)"
                    .to_string(),
            );
        }
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(StateSnapshot {
                inner: SnapshotInner::Memory(Box::new(db.clone())),
            });
        }
        macro_rules! q {
            ($sql:expr) => {
                sqlx::query_as($sql)
                    .fetch_all_on(self)
                    .await
                    .map_err(|e| format!("snapshot_state: {}", e))?
            };
        }
        let snap = PgSnapshot {
            accounts: q!("SELECT address, balance::text, nonce::text, sequence FROM accounts"),
            module_state: q!("SELECT module, state FROM module_state"),
            proposals: q!(
                "SELECT id, title, description, proposer, amount::text, recipient, \
                 votes_for, votes_against, status, created_at::text, \
                 voting_ends_at::text, executed_at::text FROM governance_proposals"
            ),
            votes: q!(
                "SELECT id, proposal_id, voter, vote_for, created_at::text \
                 FROM governance_votes"
            ),
            auth_nonces: q!("SELECT address, nonce FROM auth_nonces"),
            blocks: q!("SELECT height, hash, prev_hash, ts, tx_count FROM blocks"),
            transactions: q!(
                "SELECT hash, height, from_addr, to_addr, amount::text, fee::text, \
                 sequence, status, ts FROM transactions"
            ),
            block_data: q!("SELECT height, payload FROM block_data"),
            pending: q!("SELECT op_id, payload, status FROM module_ops_pending"),
            receipts: q!(
                "SELECT op_id, height, idx, success, http_status, response, signer, path \
                 FROM module_receipts"
            ),
            stakes: q!(
                "SELECT validator, stake::text, status, updated_height, \
                 suspended_at_height, jailed, jailed_at_height, \
                 signed_blocks_window, missed_blocks_window FROM validator_stakes"
            ),
            unbonding: q!(
                "SELECT id, validator, amount::text, release_height, slashed FROM validator_unbonding"
            ),
            evidence: q!("SELECT evidence_hash, validator, height FROM slashed_evidence"),
            epochs: q!(
                "SELECT epoch, validators, effective_height, weights FROM validator_epochs"
            ),
        };
        Ok(StateSnapshot {
            inner: SnapshotInner::Pg(Box::new(snap)),
        })
    }

    /// Restore a snapshot taken by [`Self::snapshot_state`], replacing
    /// the covered tables wholesale in one DB transaction (Postgres)
    /// or by swapping the in-memory DB. Serial sequences are reset
    /// to the restored max id so speculative governance/unbonding
    /// inserts do not consume ids (ids feed the state hash).
    pub async fn restore_state(&self, snap: &StateSnapshot) -> Result<(), String> {
        self.invalidate_cache_if_not_ambient();
        if self.ambient_tx_active() {
            return Err(
                "restore_state inside ambient block transaction (phase 6: use tx rollback)"
                    .to_string(),
            );
        }
        match (&self.backend, &snap.inner) {
            (Backend::Memory(db), SnapshotInner::Memory(saved)) => {
                *db.lock().unwrap() = (**saved).clone();
                Ok(())
            }
            (Backend::Kv(kv), SnapshotInner::Memory(saved)) => {
                // Snapshot import / restore onto the KV backend:
                // swap the working set, then persist atomically.
                // This is also the Postgres -> KV migration path
                // (export snapshot on PG, import here).
                let _gate = kv.gate.clone().lock_owned().await;
                {
                    let mut live = kv.db.lock().unwrap();
                    *live = (**saved).clone();
                    // Batch 35: the snapshot's dirty sets describe
                    // the source state, not the diff against this
                    // disk. Fail closed: full encode+diff, which
                    // also deletes records absent from the snapshot.
                    live.full_dirty = true;
                }
                kv.persist_locked().map(|_| ())
            }
            (Backend::Pg(db), SnapshotInner::Pg(s)) => {
                let mut tx = db.begin().await.map_err(|e| e.to_string())?;
                macro_rules! exec {
                    ($q:expr) => {
                        $q.execute(&mut *tx)
                            .await
                            .map_err(|e| format!("restore_state: {}", e))?
                    };
                }
                // FK order: votes before proposals.
                // Fixed statement list, preserving foreign-key deletion order.
                for sql in [
                    "DELETE FROM governance_votes",
                    "DELETE FROM governance_proposals",
                    "DELETE FROM accounts",
                    "DELETE FROM module_state",
                    "DELETE FROM auth_nonces",
                    "DELETE FROM blocks",
                    "DELETE FROM transactions",
                    "DELETE FROM block_data",
                    "DELETE FROM module_ops_pending",
                    "DELETE FROM module_receipts",
                    "DELETE FROM validator_stakes",
                    "DELETE FROM validator_unbonding",
                    "DELETE FROM slashed_evidence",
                    "DELETE FROM validator_epochs",
                ] {
                    exec!(sqlx::query(sql));
                }
                for (address, balance, nonce, sequence) in &s.accounts {
                    exec!(sqlx::query(
                        "INSERT INTO accounts (address, balance, nonce, sequence) \
                         VALUES ($1, $2::numeric, $3::numeric, $4)"
                    )
                    .bind(address)
                    .bind(balance)
                    .bind(nonce)
                    .bind(sequence));
                }
                for (module, state) in &s.module_state {
                    exec!(
                        sqlx::query("INSERT INTO module_state (module, state) VALUES ($1, $2)")
                            .bind(module)
                            .bind(state)
                    );
                }
                for p in &s.proposals {
                    exec!(sqlx::query(
                        "INSERT INTO governance_proposals (id, title, description, \
                         proposer, amount, recipient, votes_for, votes_against, status, \
                         created_at, voting_ends_at, executed_at) VALUES \
                         ($1,$2,$3,$4,$5::numeric,$6,$7,$8,$9,$10::timestamptz,\
                         $11::timestamptz,$12::timestamptz)"
                    )
                    .bind(p.0)
                    .bind(&p.1)
                    .bind(&p.2)
                    .bind(&p.3)
                    .bind(&p.4)
                    .bind(&p.5)
                    .bind(p.6)
                    .bind(p.7)
                    .bind(&p.8)
                    .bind(&p.9)
                    .bind(&p.10)
                    .bind(&p.11));
                }
                for v in &s.votes {
                    exec!(sqlx::query(
                        "INSERT INTO governance_votes (id, proposal_id, voter, vote_for, \
                         created_at) VALUES ($1,$2,$3,$4,$5::timestamptz)"
                    )
                    .bind(v.0)
                    .bind(v.1)
                    .bind(&v.2)
                    .bind(v.3)
                    .bind(&v.4));
                }
                for (address, nonce) in &s.auth_nonces {
                    exec!(
                        sqlx::query("INSERT INTO auth_nonces (address, nonce) VALUES ($1, $2)")
                            .bind(address)
                            .bind(nonce)
                    );
                }
                for b in &s.blocks {
                    exec!(sqlx::query(
                        "INSERT INTO blocks (height, hash, prev_hash, ts, tx_count) \
                         VALUES ($1,$2,$3,$4,$5)"
                    )
                    .bind(b.0)
                    .bind(&b.1)
                    .bind(&b.2)
                    .bind(b.3)
                    .bind(b.4));
                }
                if !s.transactions.is_empty() {
                    let hashes: Vec<&str> = s.transactions.iter().map(|t| t.0.as_str()).collect();
                    let heights: Vec<i64> = s.transactions.iter().map(|t| t.1).collect();
                    let froms: Vec<&str> = s.transactions.iter().map(|t| t.2.as_str()).collect();
                    let tos: Vec<&str> = s.transactions.iter().map(|t| t.3.as_str()).collect();
                    let amounts: Vec<&str> = s.transactions.iter().map(|t| t.4.as_str()).collect();
                    let fees: Vec<&str> = s.transactions.iter().map(|t| t.5.as_str()).collect();
                    let seqs: Vec<i64> = s.transactions.iter().map(|t| t.6).collect();
                    let statuses: Vec<&str> = s.transactions.iter().map(|t| t.7.as_str()).collect();
                    let tss: Vec<i64> = s.transactions.iter().map(|t| t.8).collect();
                    exec!(sqlx::query(
                        "INSERT INTO transactions (hash, height, from_addr, to_addr, \
                         amount, fee, sequence, status, ts) \
                         SELECT u.hash, u.height, u.from_addr, u.to_addr, \
                         u.amount::numeric, u.fee::numeric, u.sequence, u.status, u.ts \
                         FROM UNNEST($1::text[], $2::bigint[], $3::text[], $4::text[], \
                         $5::text[], $6::text[], $7::bigint[], $8::text[], $9::bigint[]) \
                         AS u(hash, height, from_addr, to_addr, amount, fee, sequence, status, ts)"
                    )
                    .bind(&hashes)
                    .bind(&heights)
                    .bind(&froms)
                    .bind(&tos)
                    .bind(&amounts)
                    .bind(&fees)
                    .bind(&seqs)
                    .bind(&statuses)
                    .bind(&tss));
                }
                for (height, payload) in &s.block_data {
                    exec!(
                        sqlx::query("INSERT INTO block_data (height, payload) VALUES ($1, $2)")
                            .bind(height)
                            .bind(payload)
                    );
                }
                for (op_id, payload, status) in &s.pending {
                    exec!(sqlx::query(
                        "INSERT INTO module_ops_pending (op_id, payload, status) \
                         VALUES ($1,$2,$3)"
                    )
                    .bind(op_id)
                    .bind(payload)
                    .bind(status));
                }
                if !s.receipts.is_empty() {
                    let op_ids: Vec<&str> = s.receipts.iter().map(|r| r.0.as_str()).collect();
                    let heights: Vec<i64> = s.receipts.iter().map(|r| r.1).collect();
                    let idxs: Vec<i64> = s.receipts.iter().map(|r| r.2).collect();
                    let successes: Vec<bool> = s.receipts.iter().map(|r| r.3).collect();
                    let statuses: Vec<i32> = s.receipts.iter().map(|r| r.4).collect();
                    let responses: Vec<String> =
                        s.receipts.iter().map(|r| r.5.to_string()).collect();
                    let signers: Vec<&str> = s.receipts.iter().map(|r| r.6.as_str()).collect();
                    let paths: Vec<&str> = s.receipts.iter().map(|r| r.7.as_str()).collect();
                    exec!(sqlx::query(
                        "INSERT INTO module_receipts (op_id, height, idx, success, \
                         http_status, response, signer, path) \
                         SELECT u.op_id, u.height, u.idx, u.success, u.http_status, \
                         u.response::jsonb, u.signer, u.path \
                         FROM UNNEST($1::text[], $2::bigint[], $3::bigint[], $4::boolean[], \
                         $5::int[], $6::text[], $7::text[], $8::text[]) \
                         AS u(op_id, height, idx, success, http_status, response, signer, path)"
                    )
                    .bind(&op_ids)
                    .bind(&heights)
                    .bind(&idxs)
                    .bind(&successes)
                    .bind(&statuses)
                    .bind(&responses)
                    .bind(&signers)
                    .bind(&paths));
                }
                for st in &s.stakes {
                    exec!(sqlx::query(
                        "INSERT INTO validator_stakes (validator, stake, status, \
                         updated_height, suspended_at_height, jailed, jailed_at_height, \
                         signed_blocks_window, missed_blocks_window) \
                         VALUES ($1,$2::numeric,$3,$4,$5,$6,$7,$8,$9)"
                    )
                    .bind(&st.0)
                    .bind(&st.1)
                    .bind(&st.2)
                    .bind(st.3)
                    .bind(st.4)
                    .bind(st.5)
                    .bind(st.6)
                    .bind(st.7)
                    .bind(st.8));
                }
                for u in &s.unbonding {
                    exec!(sqlx::query(
                        "INSERT INTO validator_unbonding (id, validator, amount, \
                         release_height, slashed) VALUES ($1,$2,$3::numeric,$4,$5)"
                    )
                    .bind(u.0)
                    .bind(&u.1)
                    .bind(&u.2)
                    .bind(u.3)
                    .bind(u.4));
                }
                for e in &s.evidence {
                    exec!(sqlx::query(
                        "INSERT INTO slashed_evidence (evidence_hash, validator, height) \
                         VALUES ($1,$2,$3)"
                    )
                    .bind(&e.0)
                    .bind(&e.1)
                    .bind(e.2));
                }
                for e in &s.epochs {
                    exec!(sqlx::query(
                        "INSERT INTO validator_epochs (epoch, validators, \
                         effective_height, weights) VALUES ($1,$2,$3,$4)"
                    )
                    .bind(e.0)
                    .bind(&e.1)
                    .bind(e.2)
                    .bind(&e.3));
                }
                for sql in [
                    "SELECT setval(pg_get_serial_sequence('governance_proposals', 'id'), \
                     COALESCE((SELECT MAX(id) FROM governance_proposals), 1), \
                     EXISTS(SELECT 1 FROM governance_proposals))",
                    "SELECT setval(pg_get_serial_sequence('governance_votes', 'id'), \
                     COALESCE((SELECT MAX(id) FROM governance_votes), 1), \
                     EXISTS(SELECT 1 FROM governance_votes))",
                    "SELECT setval(pg_get_serial_sequence('validator_unbonding', 'id'), \
                     COALESCE((SELECT MAX(id) FROM validator_unbonding), 1), \
                     EXISTS(SELECT 1 FROM validator_unbonding))",
                ] {
                    exec!(sqlx::query(sql));
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
            _ => Err("snapshot backend mismatch".to_string()),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedAccount {
    pub address: String,
    pub balance: String,
    pub nonce: String,
    pub sequence: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedValidatorStake {
    pub validator: String,
    pub stake: String,
    pub status: String,
    pub updated_height: u64,
    pub suspended_at_height: Option<u64>,
    #[serde(default)]
    pub jailed: bool,
    #[serde(default)]
    pub jailed_at_height: Option<u64>,
    #[serde(default)]
    pub signed_blocks_window: u64,
    #[serde(default)]
    pub missed_blocks_window: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedUnbondingEntry {
    pub validator: String,
    pub amount: String,
    pub release_height: u64,
    #[serde(default)]
    pub slashed: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedValidatorEpoch {
    pub epoch: u64,
    pub validators: Vec<String>,
    pub weights: BTreeMap<String, String>,
    pub suspended: Vec<String>,
    pub effective_height: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedGovernanceProposal {
    pub id: i64,
    pub title: String,
    pub description: String,
    pub proposer: String,
    pub amount: String,
    pub recipient: Option<String>,
    pub votes_for: i64,
    pub votes_against: i64,
    pub status: String,
    pub created_at: String,
    pub voting_ends_at: String,
    pub executed_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ExportedGovernanceVote {
    pub id: i64,
    pub proposal_id: i64,
    pub voter: String,
    pub vote_for: bool,
    pub created_at: String,
}

/// Self-contained finalized state snapshot used for Fast State-Sync across peers
/// and `/state/snapshot/export` + `/state/snapshot/import`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExportedStateSnapshot {
    pub version: u32,
    pub chain_id: u32,
    pub height: u64,
    pub block_hash: String,
    pub prev_hash: String,
    pub timestamp: i64,
    pub module_state_hash_post: String,
    pub accounts: Vec<ExportedAccount>,
    pub module_states: Vec<(String, serde_json::Value)>,
    pub auth_nonces: Vec<(String, u64)>,
    pub validator_stakes: Vec<ExportedValidatorStake>,
    pub unbonding: Vec<ExportedUnbondingEntry>,
    pub slashed_evidence: Vec<String>,
    pub validator_epochs: Vec<ExportedValidatorEpoch>,
    #[serde(default)]
    pub governance_proposals: Vec<ExportedGovernanceProposal>,
    #[serde(default)]
    pub governance_votes: Vec<ExportedGovernanceVote>,
    /// Certified `+2/3` precommit votes authorizing `(height, block_hash)`.
    #[serde(default)]
    pub precommits: Vec<serde_json::Value>,
    /// Block header fields required to recompute `block_hash` during certified snapshot verification.
    #[serde(default)]
    pub proposer: String,
    #[serde(default)]
    pub module_state_hash_prev: String,
    #[serde(default)]
    pub tx_hashes: Vec<String>,
    #[serde(default)]
    pub module_op_ids: Vec<String>,
    #[serde(default)]
    pub last_commit_signers: Vec<String>,
    /// HMAC-SHA256 (hex) over the canonical snapshot payload (this
    /// field cleared), keyed by `NUSA_SNAPSHOT_MAC_KEY`. Empty only
    /// for legacy/dev snapshots; production import/export fail
    /// closed without a key. See `apply_snapshot_mac`.
    #[serde(default)]
    pub snapshot_mac: String,
}

/// Env var holding the snapshot MAC key: 32+ byte hex (optional
/// `0x`) recommended, or a raw passphrase of at least 16 bytes.
/// All nodes that exchange snapshots must share the same key; it
/// is a symmetric secret, so anyone holding it can forge a MAC —
/// the +2/3 precommit quorum remains the trust anchor, the MAC
/// only proves the payload was not altered after export.
pub const SNAPSHOT_MAC_KEY_ENV: &str = "NUSA_SNAPSHOT_MAC_KEY";
const SNAPSHOT_MAC_DOMAIN: &[u8] = b"nusa-snapshot-mac-v1\0";

/// HMAC-SHA256 (RFC 2104) built on the existing `sha2` dep; no
/// new dependency. Keys longer than the 64-byte block are hashed.
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(key_block.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(key_block.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Production-like mode for snapshot MAC enforcement, mirroring
/// `core::upgrade` detection plus public testnet (batch-10 limit:
/// no unsigned snapshots before public testnet):
/// `NUSA_NETWORK=mainnet|testnet`, non-empty `VALIDATORS`, or
/// `NUSA_PRODUCTION=true|1`.
fn snapshot_production_mode(get: &impl Fn(&str) -> Option<String>) -> bool {
    get("NUSA_NETWORK")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
        })
        .unwrap_or(false)
        || get("VALIDATORS")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
        || get("NUSA_PRODUCTION")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false)
}

/// Parse the MAC key: hex (optional `0x`, even length, >= 32 hex
/// chars) is decoded; anything else is taken as raw bytes. Keys
/// under 16 bytes are rejected outright — a configured-but-weak
/// key must never silently downgrade to unsigned.
fn snapshot_mac_key_from(get: &impl Fn(&str) -> Option<String>) -> Result<Option<Vec<u8>>, String> {
    let raw = match get(SNAPSHOT_MAC_KEY_ENV) {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => return Ok(None),
    };
    let hex_part = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"));
    let key = match hex_part {
        Some(h) => hex::decode(h)
            .map_err(|e| format!("{}: invalid hex key: {}", SNAPSHOT_MAC_KEY_ENV, e))?,
        None if raw.len() >= 32
            && raw.len() % 2 == 0
            && raw.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            hex::decode(&raw)
                .map_err(|e| format!("{}: invalid hex key: {}", SNAPSHOT_MAC_KEY_ENV, e))?
        }
        None => raw.into_bytes(),
    };
    if key.len() < 16 {
        return Err(format!(
            "{} is too short ({} bytes); use at least 16 bytes, 32-byte hex recommended",
            SNAPSHOT_MAC_KEY_ENV,
            key.len()
        ));
    }
    Ok(Some(key))
}

impl ExportedStateSnapshot {
    /// Canonical bytes covered by the MAC: domain separator plus
    /// the JSON serialization with `snapshot_mac` cleared. Struct
    /// field order is fixed and `serde_json` maps are key-sorted,
    /// so export and import derive identical bytes.
    fn canonical_mac_payload(&self) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.snapshot_mac.clear();
        let json = serde_json::to_vec(&unsigned)
            .map_err(|e| format!("snapshot MAC canonical serialization: {}", e))?;
        let mut payload = Vec::with_capacity(SNAPSHOT_MAC_DOMAIN.len() + json.len());
        payload.extend_from_slice(SNAPSHOT_MAC_DOMAIN);
        payload.extend_from_slice(&json);
        Ok(payload)
    }

    /// Sign with an explicit key (tests / re-signing after the
    /// certified-export header fields are filled in).
    pub fn sign_snapshot_mac_with_key(&mut self, key: &[u8]) -> Result<(), String> {
        let mac = hmac_sha256(key, &self.canonical_mac_payload()?);
        self.snapshot_mac = hex::encode(mac);
        Ok(())
    }

    /// Verify against an explicit key. Constant-time comparison;
    /// a missing MAC is an error, never a pass.
    pub fn verify_snapshot_mac_with_key(&self, key: &[u8]) -> Result<(), String> {
        if self.snapshot_mac.trim().is_empty() {
            return Err("snapshot missing snapshot_mac (unsigned snapshot rejected)".to_string());
        }
        let expected = hmac_sha256(key, &self.canonical_mac_payload()?);
        let provided = hex::decode(self.snapshot_mac.trim())
            .map_err(|_| "snapshot_mac is not valid hex".to_string())?;
        if provided.len() != expected.len() {
            return Err("snapshot_mac length mismatch (tampered snapshot?)".to_string());
        }
        let mut diff = 0u8;
        for (a, b) in provided.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(
                "snapshot_mac verification failed (tampered snapshot or wrong NUSA_SNAPSHOT_MAC_KEY)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Sign on export using `NUSA_SNAPSHOT_MAC_KEY`. Production
    /// (mainnet/testnet/VALIDATORS/NUSA_PRODUCTION) fails closed
    /// without a key; dev warns and exports unsigned.
    pub fn apply_snapshot_mac(&mut self) -> Result<(), String> {
        self.apply_snapshot_mac_from(&|k| std::env::var(k).ok())
    }

    pub fn apply_snapshot_mac_from(
        &mut self,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        match snapshot_mac_key_from(get)? {
            Some(key) => self.sign_snapshot_mac_with_key(&key),
            None if snapshot_production_mode(get) => Err(format!(
                "{} is not set but this node is in production mode \
                 (NUSA_NETWORK=mainnet/testnet, VALIDATORS non-empty, or \
                 NUSA_PRODUCTION=true); refusing to export an unsigned snapshot",
                SNAPSHOT_MAC_KEY_ENV
            )),
            None => {
                eprintln!(
                    "⚠️ {} not set (dev mode): exporting UNSIGNED state snapshot",
                    SNAPSHOT_MAC_KEY_ENV
                );
                self.snapshot_mac.clear();
                Ok(())
            }
        }
    }

    /// Verify on import using `NUSA_SNAPSHOT_MAC_KEY`. With a key
    /// configured the MAC must be present and valid; production
    /// without a key fails closed; dev without a key warns and
    /// accepts (legacy unsigned snapshots stay importable locally).
    pub fn verify_snapshot_mac(&self) -> Result<(), String> {
        self.verify_snapshot_mac_from(&|k| std::env::var(k).ok())
    }

    pub fn verify_snapshot_mac_from(
        &self,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        match snapshot_mac_key_from(get)? {
            Some(key) => self.verify_snapshot_mac_with_key(&key),
            None if snapshot_production_mode(get) => Err(format!(
                "{} is not set but this node is in production mode \
                 (NUSA_NETWORK=mainnet/testnet, VALIDATORS non-empty, or \
                 NUSA_PRODUCTION=true); refusing to import an unverified snapshot",
                SNAPSHOT_MAC_KEY_ENV
            )),
            None => {
                eprintln!(
                    "⚠️ {} not set (dev mode): importing state snapshot WITHOUT MAC verification",
                    SNAPSHOT_MAC_KEY_ENV
                );
                Ok(())
            }
        }
    }
}

impl WorldState {
    /// Export a canonical, deterministic finalized snapshot of replicated chain state
    /// at the current tip, bound to `module_state_hash()` and `precommits`.
    pub async fn export_state_snapshot(
        &self,
        precommits: Vec<serde_json::Value>,
    ) -> Result<ExportedStateSnapshot, String> {
        if self.ambient_tx_active() {
            return Err("export_state_snapshot refused inside ambient block tx".to_string());
        }
        let tip = self
            .try_latest_block()
            .await?
            .ok_or_else(|| "no tip block available to export snapshot".to_string())?;
        let tip_height_u64 = height_u64(tip.height)
            .ok_or_else(|| format!("tip height {} exceeds u64; snapshot refused", tip.height))?;
        let state_hash = self.module_state_hash().await?;
        let chain_id = crate::core::nusa_tx::active_chain_id();

        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut accounts: Vec<ExportedAccount> = db
                .accounts
                .iter()
                .map(|(addr, a)| ExportedAccount {
                    address: addr.clone(),
                    balance: a.balance.to_string(),
                    nonce: a.nonce.to_string(),
                    sequence: a.sequence,
                })
                .collect();
            accounts.sort_by(|a, b| a.address.as_bytes().cmp(b.address.as_bytes()));

            let mut module_states: Vec<(String, serde_json::Value)> = db
                .module_state
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            module_states.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

            let mut auth_nonces: Vec<(String, u64)> = db
                .auth_nonces
                .iter()
                .filter_map(|(a, n)| {
                    consensus_nonce_signer(a).map(|signer| (signer.to_string(), *n))
                })
                .collect();
            auth_nonces.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));

            let mut validator_stakes: Vec<ExportedValidatorStake> = db
                .validator_stakes
                .values()
                .map(|s| ExportedValidatorStake {
                    validator: s.validator.clone(),
                    stake: s.stake.to_string(),
                    status: s.status.clone(),
                    updated_height: s.updated_height,
                    suspended_at_height: s.suspended_at_height,
                    jailed: s.jailed,
                    jailed_at_height: s.jailed_at_height,
                    signed_blocks_window: s.signed_blocks_window,
                    missed_blocks_window: s.missed_blocks_window,
                })
                .collect();
            validator_stakes.sort_by(|a, b| a.validator.as_bytes().cmp(b.validator.as_bytes()));

            let mut unbonding: Vec<ExportedUnbondingEntry> = db
                .unbonding
                .iter()
                .map(|u| ExportedUnbondingEntry {
                    validator: u.validator.clone(),
                    amount: u.amount.to_string(),
                    release_height: u.release_height,
                    slashed: u.slashed,
                })
                .collect();
            unbonding.sort_by(|a, b| {
                a.validator
                    .as_bytes()
                    .cmp(b.validator.as_bytes())
                    .then(a.release_height.cmp(&b.release_height))
            });

            let mut slashed_evidence: Vec<String> = db.slashed_evidence.iter().cloned().collect();
            slashed_evidence.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

            let mut validator_epochs: Vec<ExportedValidatorEpoch> = db
                .validator_epochs
                .values()
                .map(|e| ExportedValidatorEpoch {
                    epoch: e.epoch,
                    validators: e.validators.clone(),
                    weights: e
                        .weights
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_string()))
                        .collect(),
                    suspended: e.suspended.clone(),
                    effective_height: e.effective_height,
                })
                .collect();
            validator_epochs.sort_by_key(|e| e.epoch);

            let mut snap = ExportedStateSnapshot {
                version: STATE_SNAPSHOT_VERSION,
                chain_id,
                height: tip_height_u64,
                block_hash: tip.hash,
                prev_hash: tip.prev_hash,
                timestamp: tip.ts,
                module_state_hash_post: state_hash,
                accounts,
                module_states,
                auth_nonces,
                validator_stakes,
                unbonding,
                slashed_evidence,
                validator_epochs,
                governance_proposals: {
                    let mut rows: Vec<ExportedGovernanceProposal> = db
                        .governance_proposals
                        .iter()
                        .map(|p| ExportedGovernanceProposal {
                            id: p.id,
                            title: p.title.clone(),
                            description: p.description.clone(),
                            proposer: p.proposer.clone(),
                            amount: p.amount.to_string(),
                            recipient: p.recipient.clone(),
                            votes_for: p.votes_for,
                            votes_against: p.votes_against,
                            status: p.status.clone(),
                            created_at: format_epoch_pg_text(p.created_epoch),
                            voting_ends_at: format_epoch_pg_text(p.voting_ends_epoch),
                            executed_at: p.executed_epoch.map(format_epoch_pg_text),
                        })
                        .collect();
                    rows.sort_by_key(|p| p.id);
                    rows
                },
                governance_votes: {
                    let mut rows: Vec<ExportedGovernanceVote> = db
                        .governance_votes
                        .iter()
                        .map(|v| ExportedGovernanceVote {
                            id: v.id,
                            proposal_id: v.proposal_id,
                            voter: v.voter.clone(),
                            vote_for: v.vote_for,
                            created_at: format_epoch_pg_text(v.created_epoch),
                        })
                        .collect();
                    rows.sort_by_key(|v| v.id);
                    rows
                },
                precommits,
                proposer: String::new(),
                module_state_hash_prev: String::new(),
                tx_hashes: Vec::new(),
                module_op_ids: Vec::new(),
                last_commit_signers: Vec::new(),
                snapshot_mac: String::new(),
            };
            snap.apply_snapshot_mac()?;
            return Ok(snap);
        }

        let snap = match self.snapshot_state().await?.inner {
            SnapshotInner::Pg(pg) => *pg,
            SnapshotInner::Memory(_) => return Err("unexpected snapshot backend".to_string()),
        };

        // Batch 40: export is signed under a MAC — a corrupt
        // row must fail the export, never be clamped into a
        // valid-looking snapshot (sequence/auth-nonce reset
        // to 0 = replay window on the importing node;
        // release_height 0 = unbonding instantly liquid;
        // suspended/jailed height 0 = cooldown bypass).
        let mut accounts: Vec<ExportedAccount> = snap
            .accounts
            .into_iter()
            .map(|(address, balance, nonce, sequence)| {
                Ok(ExportedAccount {
                    address,
                    balance: pg_u128_str("accounts.balance", &balance)?.to_string(),
                    nonce: pg_u128_str("accounts.nonce", &nonce)?.to_string(),
                    sequence: pg_u64_nonneg("accounts.sequence", sequence)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        accounts.sort_by(|a, b| a.address.as_bytes().cmp(b.address.as_bytes()));

        let mut module_states = snap.module_state;
        module_states.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut auth_nonces: Vec<(String, u64)> = snap
            .auth_nonces
            .into_iter()
            .filter_map(|(a, n)| {
                consensus_nonce_signer(&a).map(|signer| (signer.to_string(), n as u64))
            })
            .collect();
        auth_nonces.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));

        let mut validator_stakes: Vec<ExportedValidatorStake> = snap
            .stakes
            .into_iter()
            .map(|s| {
                Ok(ExportedValidatorStake {
                    validator: s.0,
                    stake: pg_u128_str("validator_stakes.stake", &s.1)?.to_string(),
                    status: s.2,
                    updated_height: pg_u64_nonneg("validator_stakes.updated_height", s.3)?,
                    suspended_at_height: pg_opt_u64_nonneg(
                        "validator_stakes.suspended_at_height",
                        s.4,
                    )?,
                    jailed: s.5,
                    jailed_at_height: pg_opt_u64_nonneg("validator_stakes.jailed_at_height", s.6)?,
                    signed_blocks_window: pg_u64_nonneg(
                        "validator_stakes.signed_blocks_window",
                        s.7,
                    )?,
                    missed_blocks_window: pg_u64_nonneg(
                        "validator_stakes.missed_blocks_window",
                        s.8,
                    )?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        validator_stakes.sort_by(|a, b| a.validator.as_bytes().cmp(b.validator.as_bytes()));

        let mut unbonding: Vec<ExportedUnbondingEntry> = snap
            .unbonding
            .into_iter()
            .map(|u| {
                Ok(ExportedUnbondingEntry {
                    validator: u.1,
                    amount: pg_u128_str("validator_unbonding.amount", &u.2)?.to_string(),
                    release_height: pg_u64_nonneg("validator_unbonding.release_height", u.3)?,
                    slashed: u.4,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        unbonding.sort_by(|a, b| {
            a.validator
                .as_bytes()
                .cmp(b.validator.as_bytes())
                .then(a.release_height.cmp(&b.release_height))
        });

        let mut slashed_evidence: Vec<String> = snap.evidence.into_iter().map(|e| e.0).collect();
        slashed_evidence.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        // Batch 39: corrupt epoch row must fail the export,
        // not export an empty validator set under a valid MAC.
        let mut validator_epochs: Vec<ExportedValidatorEpoch> = snap
            .epochs
            .into_iter()
            .map(|(epoch, vals_json, eff_h, weights_json)| {
                let validators: Vec<String> = serde_json::from_value(vals_json)
                    .map_err(|e| format!("corrupt validator_epochs.validators: {}", e))?;
                let (weights_map, suspended) = parse_epoch_weights_json(&weights_json)?;
                let weights = weights_map
                    .into_iter()
                    .map(|(k, v)| (k, v.to_string()))
                    .collect();
                Ok(ExportedValidatorEpoch {
                    epoch: pg_u64_nonneg("validator_epochs.epoch", epoch)?,
                    validators,
                    weights,
                    suspended,
                    effective_height: pg_u64_nonneg("validator_epochs.effective_height", eff_h)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        validator_epochs.sort_by_key(|e| e.epoch);

        let governance_proposals = snap
            .proposals
            .into_iter()
            .map(|p| {
                if p.0 < 0 || p.6 < 0 || p.7 < 0 {
                    return Err(format!(
                        "corrupt governance_proposals row id={} votes {}/{}",
                        p.0, p.6, p.7
                    ));
                }
                Ok(ExportedGovernanceProposal {
                    id: p.0,
                    title: p.1,
                    description: p.2,
                    proposer: p.3,
                    amount: pg_u128_str("governance_proposals.amount", &p.4)?.to_string(),
                    recipient: p.5,
                    votes_for: p.6,
                    votes_against: p.7,
                    status: p.8,
                    created_at: p.9,
                    voting_ends_at: p.10,
                    executed_at: p.11,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let governance_votes = snap
            .votes
            .into_iter()
            .map(|v| {
                if v.0 < 0 || v.1 < 0 {
                    return Err(format!(
                        "corrupt governance_votes row id={} proposal_id={}",
                        v.0, v.1
                    ));
                }
                Ok(ExportedGovernanceVote {
                    id: v.0,
                    proposal_id: v.1,
                    voter: v.2,
                    vote_for: v.3,
                    created_at: v.4,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;

        let mut snap = ExportedStateSnapshot {
            version: STATE_SNAPSHOT_VERSION,
            chain_id,
            height: tip_height_u64,
            block_hash: tip.hash,
            prev_hash: tip.prev_hash,
            timestamp: tip.ts,
            module_state_hash_post: state_hash,
            accounts,
            module_states,
            auth_nonces,
            validator_stakes,
            unbonding,
            slashed_evidence,
            validator_epochs,
            governance_proposals,
            governance_votes,
            precommits,
            proposer: String::new(),
            module_state_hash_prev: String::new(),
            tx_hashes: Vec::new(),
            module_op_ids: Vec::new(),
            last_commit_signers: Vec::new(),
            snapshot_mac: String::new(),
        };
        snap.apply_snapshot_mac()?;
        Ok(snap)
    }

    /// Validate the replacement state and restore the saved state on any
    /// root error, root mismatch or durability failure. Do not hide a
    /// failed restoration: that requires operator recovery before serving.
    async fn verify_imported_snapshot(
        &self,
        expected: &str,
        backup: &StateSnapshot,
    ) -> Result<String, String> {
        let result = async {
            let recomputed = self.module_state_hash().await?;
            if recomputed != expected {
                return Err(format!(
                    "snapshot state hash mismatch: expected {}, got {}",
                    expected, recomputed
                ));
            }
            self.persist_kv().await?;
            Ok(recomputed)
        }
        .await;
        match result {
            Ok(root) => Ok(root),
            Err(error) => {
                self.restore_state(backup).await.map_err(|rollback| {
                    format!(
                        "{error}; snapshot rollback failed: {rollback}; operator recovery required"
                    )
                })?;
                Err(error)
            }
        }
    }

    /// Import an [`ExportedStateSnapshot`] and verify that the resulting
    /// `module_state_hash()` exactly matches `snap.module_state_hash_post`.
    /// Caller serializes against execution. On post-replacement errors
    /// attempt backup restoration and propagate any restoration failure.
    pub async fn import_state_snapshot(
        &self,
        snap: &ExportedStateSnapshot,
    ) -> Result<String, String> {
        if self.ambient_tx_active() {
            return Err("import_state_snapshot refused inside ambient block tx".to_string());
        }
        // v3 commits to the nonce-aware Merkle root. Older exports have
        // ambiguous replay state; never silently reinterpret them.
        if snap.version != STATE_SNAPSHOT_VERSION {
            return Err(format!(
                "unsupported state snapshot version {} (this node requires version 3, \
                 state-hash scheme {}; re-export the snapshot from an upgraded node)",
                snap.version, STATE_HASH_SCHEME
            ));
        }
        let expected_chain = crate::core::nusa_tx::active_chain_id();
        if snap.chain_id != expected_chain {
            return Err(format!(
                "snapshot chain_id mismatch: expected {}, got {}",
                expected_chain, snap.chain_id
            ));
        }
        if snap.block_hash.trim().is_empty() || snap.module_state_hash_post.trim().is_empty() {
            return Err("snapshot missing block_hash or module_state_hash_post".to_string());
        }
        // Batch 11: authenticate the payload before trusting any of
        // it. Production fails closed without NUSA_SNAPSHOT_MAC_KEY.
        snap.verify_snapshot_mac()?;

        // Retain the already-verified local immutable genesis record even
        // when importing a later checkpoint. The old import path discarded
        // every block except the checkpoint tip, losing this startup identity
        // anchor. Never synthesize a missing genesis from today's env.
        let local_genesis = self
            .verify_stored_genesis_record(&genesis_block_hash())
            .await?;
        let imported_height = pg_height_i64("snapshot height", snap.height as u128)?;
        let restored_blocks = if imported_height == 0 {
            if snap.block_hash != local_genesis.hash
                || snap.prev_hash != local_genesis.prev_hash
                || snap.timestamp != local_genesis.ts
            {
                return Err("height-zero snapshot does not match the local genesis record".into());
            }
            vec![local_genesis]
        } else {
            vec![
                local_genesis,
                BlockInfo {
                    height: snap.height as u128,
                    hash: snap.block_hash.clone(),
                    prev_hash: snap.prev_hash.clone(),
                    ts: snap.timestamp,
                    tx_count: 0,
                },
            ]
        };

        let mut parsed_accounts = HashMap::with_capacity(snap.accounts.len());
        for a in &snap.accounts {
            let balance = a
                .balance
                .parse::<u128>()
                .map_err(|_| format!("invalid snapshot balance for {}", a.address))?;
            let nonce = a
                .nonce
                .parse::<u128>()
                .map_err(|_| format!("invalid snapshot nonce for {}", a.address))?;
            parsed_accounts.insert(
                a.address.clone(),
                MemAccount {
                    balance,
                    nonce,
                    sequence: a.sequence,
                },
            );
        }

        let mut parsed_stakes = HashMap::with_capacity(snap.validator_stakes.len());
        for s in &snap.validator_stakes {
            let stake = s
                .stake
                .parse::<u128>()
                .map_err(|_| format!("invalid snapshot stake for {}", s.validator))?;
            parsed_stakes.insert(
                s.validator.clone(),
                ValidatorStake {
                    validator: s.validator.clone(),
                    stake,
                    status: s.status.clone(),
                    updated_height: s.updated_height,
                    suspended_at_height: s.suspended_at_height,
                    jailed: s.jailed,
                    jailed_at_height: s.jailed_at_height,
                    signed_blocks_window: s.signed_blocks_window,
                    missed_blocks_window: s.missed_blocks_window,
                },
            );
        }

        let mut parsed_unbonding = Vec::with_capacity(snap.unbonding.len());
        for u in &snap.unbonding {
            let amount = u
                .amount
                .parse::<u128>()
                .map_err(|_| format!("invalid snapshot unbonding for {}", u.validator))?;
            parsed_unbonding.push(UnbondingEntry {
                validator: u.validator.clone(),
                amount,
                release_height: u.release_height,
                slashed: u.slashed,
            });
        }

        let mut parsed_epochs = HashMap::with_capacity(snap.validator_epochs.len());
        for e in &snap.validator_epochs {
            let mut weights = HashMap::with_capacity(e.weights.len());
            for (k, v) in &e.weights {
                let w = v
                    .parse::<u128>()
                    .map_err(|_| format!("invalid snapshot epoch weight for {}", k))?;
                weights.insert(k.clone(), w);
            }
            parsed_epochs.insert(
                e.epoch,
                ValidatorEpochRecord {
                    epoch: e.epoch,
                    validators: e.validators.clone(),
                    weights,
                    suspended: e.suspended.clone(),
                    effective_height: e.effective_height,
                },
            );
        }

        // Batch 20: governance rows for the in-memory import
        // (PG import below uses the exported text form directly).
        let mut parsed_gov_proposals = Vec::with_capacity(snap.governance_proposals.len());
        for p in &snap.governance_proposals {
            parsed_gov_proposals.push(GovernanceProposalRecord {
                id: p.id,
                title: p.title.clone(),
                description: p.description.clone(),
                proposer: p.proposer.clone(),
                amount: p
                    .amount
                    .parse::<u128>()
                    .map_err(|_| format!("invalid snapshot governance amount for {}", p.id))?,
                recipient: p.recipient.clone(),
                votes_for: p.votes_for,
                votes_against: p.votes_against,
                status: p.status.clone(),
                created_epoch: parse_pg_text_epoch(&p.created_at)?,
                voting_ends_epoch: parse_pg_text_epoch(&p.voting_ends_at)?,
                executed_epoch: p
                    .executed_at
                    .as_deref()
                    .map(parse_pg_text_epoch)
                    .transpose()?,
            });
        }
        let mut parsed_gov_votes = Vec::with_capacity(snap.governance_votes.len());
        for v in &snap.governance_votes {
            parsed_gov_votes.push(GovernanceVoteRecord {
                id: v.id,
                proposal_id: v.proposal_id,
                voter: v.voter.clone(),
                vote_for: v.vote_for,
                created_epoch: parse_pg_text_epoch(&v.created_at)?,
            });
        }

        let mut incoming_nonces = HashSet::new();
        for (signer, nonce) in &snap.auth_nonces {
            if signer.is_empty()
                || !incoming_nonces.insert((consensus_nonce_address(signer), *nonce))
            {
                return Err("invalid or duplicate consensus auth nonce in snapshot".into());
            }
        }
        let backup = self.snapshot_state().await?;

        if let Some(db) = self.mem() {
            {
                let mut guard = db.lock().unwrap();
                guard.accounts.replace_all(parsed_accounts);
                guard
                    .module_state
                    .replace_all(snap.module_states.iter().cloned().collect());
                // Preserve local/legacy replay history of this node, never copy it from a peer.
                incoming_nonces.extend(
                    guard
                        .auth_nonces
                        .iter()
                        .filter(|(a, _)| consensus_nonce_signer(a).is_none())
                        .cloned(),
                );
                guard.auth_nonces.replace_all(incoming_nonces);
                guard.validator_stakes.replace_all(parsed_stakes);
                guard.unbonding.replace_all(parsed_unbonding);
                guard
                    .slashed_evidence
                    .replace_all(snap.slashed_evidence.iter().cloned().collect());
                guard.validator_epochs.replace_all(parsed_epochs);
                guard
                    .next_governance_proposal_id
                    .set(parsed_gov_proposals.iter().map(|p| p.id).max().unwrap_or(0));
                guard
                    .next_governance_vote_id
                    .set(parsed_gov_votes.iter().map(|v| v.id).max().unwrap_or(0));
                guard.governance_proposals.replace_all(parsed_gov_proposals);
                guard.governance_votes.replace_all(parsed_gov_votes);
                guard.blocks.replace_all(restored_blocks.clone());
                guard.transactions.clear();
                guard.block_data.clear();
                guard.pending_ops.clear();
                guard.module_receipts.clear();
            }
            return self
                .verify_imported_snapshot(&snap.module_state_hash_post, &backup)
                .await;
        }

        // Batch 39: epoch weights were re-parsed with
        // filter_map here, silently dropping a corrupt
        // weight (already validated above for the memory
        // path, so this is unreachable — fail closed anyway).
        let pg_epochs = snap
            .validator_epochs
            .iter()
            .map(|e| {
                let mut w_map: HashMap<String, u128> = HashMap::with_capacity(e.weights.len());
                for (k, v) in &e.weights {
                    w_map.insert(
                        k.clone(),
                        v.parse::<u128>()
                            .map_err(|_| format!("invalid snapshot epoch weight for {}", k))?,
                    );
                }
                Ok((
                    e.epoch as i64,
                    serde_json::json!(e.validators),
                    e.effective_height as i64,
                    epoch_weights_json(&w_map, &e.suspended),
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        if let SnapshotInner::Pg(previous) = &backup.inner {
            incoming_nonces.extend(
                previous
                    .auth_nonces
                    .iter()
                    .filter(|(a, _)| consensus_nonce_signer(a).is_none())
                    .map(|(a, n)| (a.clone(), *n as u64)),
            );
        }
        let pg_snap = PgSnapshot {
            accounts: snap
                .accounts
                .iter()
                .map(|a| {
                    (
                        a.address.clone(),
                        a.balance.clone(),
                        a.nonce.clone(),
                        a.sequence as i64,
                    )
                })
                .collect(),
            module_state: snap.module_states.clone(),
            proposals: snap
                .governance_proposals
                .iter()
                .map(|p| {
                    (
                        p.id,
                        p.title.clone(),
                        p.description.clone(),
                        p.proposer.clone(),
                        p.amount.clone(),
                        p.recipient.clone(),
                        p.votes_for,
                        p.votes_against,
                        p.status.clone(),
                        p.created_at.clone(),
                        p.voting_ends_at.clone(),
                        p.executed_at.clone(),
                    )
                })
                .collect(),
            votes: snap
                .governance_votes
                .iter()
                .map(|v| {
                    (
                        v.id,
                        v.proposal_id,
                        v.voter.clone(),
                        v.vote_for,
                        v.created_at.clone(),
                    )
                })
                .collect(),
            auth_nonces: incoming_nonces
                .into_iter()
                .map(|(a, n)| (a, n as i64))
                .collect(),
            blocks: restored_blocks
                .iter()
                .map(|block| {
                    (
                        block.height as i64,
                        block.hash.clone(),
                        block.prev_hash.clone(),
                        block.ts,
                        block.tx_count,
                    )
                })
                .collect(),
            transactions: Vec::new(),
            block_data: Vec::new(),
            pending: Vec::new(),
            receipts: Vec::new(),
            stakes: snap
                .validator_stakes
                .iter()
                .map(|s| {
                    (
                        s.validator.clone(),
                        s.stake.clone(),
                        s.status.clone(),
                        s.updated_height as i64,
                        s.suspended_at_height.map(|h| h as i64),
                        s.jailed,
                        s.jailed_at_height.map(|h| h as i64),
                        s.signed_blocks_window as i64,
                        s.missed_blocks_window as i64,
                    )
                })
                .collect(),
            unbonding: snap
                .unbonding
                .iter()
                .enumerate()
                .map(|(idx, u)| {
                    (
                        (idx + 1) as i64,
                        u.validator.clone(),
                        u.amount.clone(),
                        u.release_height as i64,
                        u.slashed,
                    )
                })
                .collect(),
            evidence: snap
                .slashed_evidence
                .iter()
                .map(|h| (h.clone(), String::new(), snap.height as i64))
                .collect(),
            epochs: pg_epochs,
        };
        let state_snap = StateSnapshot {
            inner: SnapshotInner::Pg(Box::new(pg_snap)),
        };
        self.restore_state(&state_snap).await?;
        self.verify_imported_snapshot(&snap.module_state_hash_post, &backup)
            .await
    }

    /// Persist a pending module op before admission is acknowledged /
    /// gossiped. Executes directly on `PgPool` (outside any ambient
    /// block transaction) so speculative rollbacks never undo newly
    /// admitted ops and DB errors never poison an active block tx.
    /// Rejects NUL (`\0` / `\u0000`) bytes before touching Postgres JSONB.
    pub async fn persist_pending_op(
        &self,
        op: &crate::core::module_log::ModuleOp,
    ) -> Result<bool, String> {
        if op.contains_nul() {
            return Err(
                "persist_pending_op: module op contains NUL (\\u0000) character".to_string(),
            );
        }
        let op_id = op.id();
        // Mirror Postgres pool behavior (batch 35 ambient,
        // batch 36 op-savepoint, batch 37 atomic): live insert
        // + record into every snapshot a rollback would
        // restore, so a newly admitted op survives ambient and
        // non-ambient op rollbacks. The snapshot insert marks
        // it dirty, so after a KV rollback the next persist
        // writes it to disk. `inserted` is the LIVE result
        // (first application); snapshot applications discard
        // theirs.
        let mut first = true;
        let mut inserted = false;
        if self
            .admission_mutate(|db| {
                let was_absent = !db.pending_ops.contains_key(&op_id);
                if was_absent {
                    db.pending_ops.insert(op_id.clone(), op.clone());
                }
                if first {
                    inserted = was_absent;
                    first = false;
                }
            })
            .is_some()
        {
            return Ok(inserted);
        }
        let pool = self
            .pg()
            .ok_or_else(|| "persist_pending_op requires Postgres or Memory backend".to_string())?;
        let payload = serde_json::to_value(op).map_err(|e| e.to_string())?;
        let res = sqlx::query(
            "INSERT INTO module_ops_pending (op_id, payload, status) \
             VALUES ($1, $2, 'pending') ON CONFLICT (op_id) DO NOTHING",
        )
        .bind(&op_id)
        .bind(payload)
        .execute(pool)
        .await
        .map_err(|e| format!("persist_pending_op: {}", e))?;
        Ok(res.rows_affected() == 1)
    }

    /// All persisted pending ops, oldest first (restart recovery).
    /// Reads directly from `PgPool` outside any ambient block transaction.
    pub async fn load_pending_ops(&self) -> Result<Vec<crate::core::module_log::ModuleOp>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut ops: Vec<_> = db.pending_ops.values().cloned().collect();
            ops.sort_by_key(|op| (op.timestamp, op.id()));
            return Ok(ops);
        }
        let pool = self
            .pg()
            .ok_or_else(|| "load_pending_ops requires Postgres or Memory backend".to_string())?;
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT payload FROM module_ops_pending WHERE status = 'pending' \
             ORDER BY received_at ASC, op_id COLLATE \"C\" ASC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| format!("load_pending_ops: {}", e))?;
        // Batch 36 fail-closed: a corrupt pending row is an
        // acknowledged op that cannot be recovered — surface
        // it loudly instead of silently dropping it (the
        // caller logs and recovers nothing, an operator sees
        // the corruption instead of a mysteriously lost op).
        let mut ops = Vec::with_capacity(rows.len());
        for (v,) in rows {
            ops.push(
                serde_json::from_value(v)
                    .map_err(|e| format!("load_pending_ops: corrupt pending op row: {}", e))?,
            );
        }
        Ok(ops)
    }

    /// Drop pending rows without receipts (expired ops pruned by the
    /// proposer; clients may resubmit with a fresh nonce/timestamp).
    /// Executes directly on `PgPool` outside any ambient block transaction.
    pub async fn delete_pending_ops(&self, op_ids: &[String]) -> Result<(), String> {
        if op_ids.is_empty() {
            return Ok(());
        }
        // Batch 36+37: delete live + in every rollback
        // snapshot atomically. Before batch 36 only the memory
        // ambient snapshot was updated: a KV ambient rollback
        // resurrected pruned pending ops, and any op-savepoint
        // rollback did too.
        if self
            .admission_mutate(|db| {
                for id in op_ids {
                    db.pending_ops.remove(id);
                }
            })
            .is_some()
        {
            return Ok(());
        }
        let pool = self
            .pg()
            .ok_or_else(|| "delete_pending_ops requires Postgres or Memory backend".to_string())?;
        sqlx::query("DELETE FROM module_ops_pending WHERE op_id = ANY($1)")
            .bind(op_ids)
            .execute(pool)
            .await
            .map_err(|e| format!("delete_pending_ops: {}", e))?;
        Ok(())
    }

    /// Persist finalized receipts and delete their pending rows in
    /// one transaction. Receipt retention: kept indefinitely unless
    /// `MODULE_RECEIPT_RETENTION_BLOCKS` > 0, in which case receipts
    /// older than that many blocks behind the newest receipt height
    /// are pruned here.
    pub async fn persist_receipts(
        &self,
        ops: &[crate::core::module_log::ModuleOp],
        receipts: &[crate::core::module_log::ModuleReceipt],
    ) -> Result<(), String> {
        if receipts.is_empty() && ops.is_empty() {
            return Ok(());
        }
        let retention: i64 = resolve_receipt_retention_blocks(
            std::env::var("MODULE_RECEIPT_RETENTION_BLOCKS")
                .ok()
                .as_deref(),
        );
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for receipt in receipts {
                db.module_receipts
                    .insert(receipt.op_id.clone(), receipt.clone());
                db.pending_ops.remove(&receipt.op_id);
            }
            for op in ops {
                db.pending_ops.remove(&op.id());
            }
            if retention > 0 {
                if let Some(max_h) = db.module_receipts.values().map(|r| r.height).max() {
                    let cutoff = max_h.saturating_sub(retention.max(0) as u64);
                    db.module_receipts.retain(|_, r| r.height >= cutoff);
                }
            }
            return Ok(());
        }
        let ops = ops.to_vec();
        let receipts = receipts.to_vec();
        self.with_db_unit(move |conn| Box::pin(persist_receipts_pg(conn, ops, receipts, retention)))
            .await
    }

    /// Finalized receipt by op id (survives restart).
    pub async fn load_receipt(
        &self,
        op_id: &str,
    ) -> Result<Option<crate::core::module_log::ModuleReceipt>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.module_receipts.get(op_id).cloned());
        }
        let row: Option<(i64, i64, bool, i32, serde_json::Value)> = sqlx::query_as(
            "SELECT height, idx, success, http_status, response \
             FROM module_receipts WHERE op_id = $1",
        )
        .bind(op_id)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("load_receipt: {}", e))?;
        // Batch 40: corrupt receipt row errors instead of
        // reading as height/index/status 0 (a finalized
        // receipt at height 0 could confuse dedupe/replay
        // checks that compare against the tip).
        row.map(|(height, idx, success, http_status, response)| {
            Ok(crate::core::module_log::ModuleReceipt {
                op_id: op_id.to_string(),
                height: pg_u64_nonneg("module_receipts.height", height)?,
                index: usize::try_from(pg_u64_nonneg("module_receipts.idx", idx)?)
                    .map_err(|_| "corrupt module_receipts.idx".to_string())?,
                success,
                http_status: u16::try_from(pg_u64_nonneg(
                    "module_receipts.http_status",
                    http_status as i64,
                )?)
                .map_err(|_| format!("corrupt module_receipts.http_status: {}", http_status))?,
                response,
            })
        })
        .transpose()
    }

    // ---- Phase 5: validator staking / unbonding / slashing ----

    pub async fn list_validator_stakes(&self) -> Result<Vec<ValidatorStake>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<_> = db.validator_stakes.values().cloned().collect();
            out.sort_by(|a, b| a.validator.cmp(&b.validator));
            return Ok(out);
        }
        let rows: Vec<(
            String,
            String,
            String,
            i64,
            Option<i64>,
            bool,
            Option<i64>,
            i64,
            i64,
        )> = sqlx::query_as(
            "SELECT validator, stake::text, status, updated_height, \
                 suspended_at_height, jailed, jailed_at_height, \
                 signed_blocks_window, missed_blocks_window \
                 FROM validator_stakes ORDER BY validator COLLATE \"C\" ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("list_validator_stakes: {}", e))?;
        // Batch 38 fail-closed: an unparseable stake is
        // corrupt state, not a zero stake — silently
        // zeroing it would derive a wrong epoch set and a
        // wrong committed validators leaf vs memory/KV
        // nodes. Surface the error; callers abort/retry.
        rows.into_iter()
            .map(
                |(
                    validator,
                    stake,
                    status,
                    updated_height,
                    suspended_at_height,
                    jailed,
                    jailed_at_height,
                    signed_blocks_window,
                    missed_blocks_window,
                )| {
                    Ok(ValidatorStake {
                        validator: validator.clone(),
                        stake: stake.parse().map_err(|_| {
                            format!(
                                "list_validator_stakes: unparseable stake \
                                 for {}: {:?}",
                                validator, stake
                            )
                        })?,
                        status,
                        // Batch 39: negative height/counter is
                        // corrupt, not 0 (0 would pass every
                        // cooldown and reset liveness windows).
                        updated_height: pg_u64_nonneg(
                            "validator_stakes.updated_height",
                            updated_height,
                        )?,
                        suspended_at_height: pg_opt_u64_nonneg(
                            "validator_stakes.suspended_at_height",
                            suspended_at_height,
                        )?,
                        jailed,
                        jailed_at_height: pg_opt_u64_nonneg(
                            "validator_stakes.jailed_at_height",
                            jailed_at_height,
                        )?,
                        signed_blocks_window: pg_u64_nonneg(
                            "validator_stakes.signed_blocks_window",
                            signed_blocks_window,
                        )?,
                        missed_blocks_window: pg_u64_nonneg(
                            "validator_stakes.missed_blocks_window",
                            missed_blocks_window,
                        )?,
                    })
                },
            )
            .collect()
    }

    pub async fn get_validator_stake(
        &self,
        validator: &str,
    ) -> Result<Option<ValidatorStake>, String> {
        Ok(self
            .list_validator_stakes()
            .await?
            .into_iter()
            .find(|s| s.validator == validator))
    }

    pub async fn list_unbonding(&self) -> Result<Vec<UnbondingEntry>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.unbonding.to_vec());
        }
        let rows: Vec<(String, String, i64, bool)> = sqlx::query_as(
            "SELECT validator, amount::text, release_height, slashed FROM validator_unbonding \
             ORDER BY validator COLLATE \"C\" ASC, release_height ASC, id ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("list_unbonding: {}", e))?;
        // Batch 38 fail-closed: see list_validator_stakes.
        rows.into_iter()
            .map(|(validator, amount, release_height, slashed)| {
                Ok(UnbondingEntry {
                    amount: amount.parse().map_err(|_| {
                        format!(
                            "list_unbonding: unparseable amount for {}: {:?}",
                            validator, amount
                        )
                    })?,
                    validator,
                    release_height: pg_u64_nonneg(
                        "validator_unbonding.release_height",
                        release_height,
                    )?,
                    slashed,
                })
            })
            .collect()
    }

    /// Batch 76: load replicated delegation records
    /// (fail-closed on malformed state).
    pub async fn load_delegations(&self) -> Result<Vec<DelegationEntry>, String> {
        // Batch 81: per-delegation rows (legacy blob still loads).
        match super::module_rows::load_module_snapshot(self, DELEGATIONS_STATE_KEY).await? {
            None => Ok(Vec::new()),
            Some(v) => {
                serde_json::from_value(v).map_err(|e| format!("delegations state malformed: {e}"))
            }
        }
    }

    /// Persist delegation records canonically: sorted by
    /// (validator, delegator, status, release_height), zero
    /// amounts pruned, identical records merged.
    pub async fn save_delegations(&self, entries: Vec<DelegationEntry>) -> Result<(), String> {
        let mut merged: std::collections::BTreeMap<(String, String, String, u64), u128> =
            std::collections::BTreeMap::new();
        for entry in entries {
            let amount = entry.amount_u128()?;
            if amount == 0 {
                continue;
            }
            *merged
                .entry((
                    entry.validator,
                    entry.delegator,
                    entry.status,
                    entry.release_height,
                ))
                .or_default() += amount;
        }
        let canonical: Vec<DelegationEntry> = merged
            .into_iter()
            .map(
                |((validator, delegator, status, release_height), amount)| DelegationEntry {
                    validator,
                    delegator,
                    amount: amount.to_string(),
                    status,
                    release_height,
                },
            )
            .collect();
        super::module_rows::save_module_snapshot(
            self,
            DELEGATIONS_STATE_KEY,
            &serde_json::to_value(&canonical).map_err(|e| e.to_string())?,
        )
        .await
        .map(|_| ())
    }

    /// (locked stake, status) for a validator, if a stake
    /// row exists.
    pub async fn validator_stake_record(
        &self,
        validator: &str,
    ) -> Result<Option<(u128, String)>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db
                .validator_stakes
                .get(validator)
                .map(|e| (e.stake, e.status.clone())));
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String)> = sqlx::query_as(
                    "SELECT stake::text, status FROM validator_stakes WHERE validator = $1",
                )
                .bind(&validator)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
                match row {
                    Some((stake, status)) => Ok(Some((
                        pg_u128_str("validator_stakes.stake", &stake)?,
                        status,
                    ))),
                    None => Ok(None),
                }
            })
        })
        .await
    }

    /// Sum of active delegated stake for a validator.
    pub async fn delegated_active_total(&self, validator: &str) -> Result<u128, String> {
        let mut total: u128 = 0;
        for entry in self.load_delegations().await? {
            if entry.validator == validator && entry.status == "active" {
                total = total
                    .checked_add(entry.amount_u128()?)
                    .ok_or("delegated total overflow")?;
            }
        }
        Ok(total)
    }

    /// Batch 76: delegate stake to an active validator. The
    /// delegator's funds move into the validator's locked
    /// stake (epoch weight and slash collateral include them);
    /// ownership stays with the delegator in the delegation
    /// record. Self-delegation is rejected (own stake already
    /// earns directly; counting it twice would double-pay).
    pub async fn delegate_stake_apply(
        &self,
        validator: &str,
        delegator: &str,
        amount: u128,
        height: u64,
    ) -> Result<u128, String> {
        if amount == 0 {
            return Err("delegate amount must be > 0".to_string());
        }
        if validator == delegator {
            return Err("self-delegation is not allowed; stake directly as validator".to_string());
        }
        match self.validator_stake_record(validator).await? {
            Some((_, status)) if status == "active" => {}
            Some((_, status)) => {
                return Err(format!(
                    "validator {validator} is {status}; delegation rejected"
                ))
            }
            None => return Err(format!("no stake record for validator {validator}")),
        }
        self.transfer_balance(delegator, validator, amount).await?;
        let total_stake = self
            .validator_stake_apply(validator, amount, height)
            .await?;
        let mut entries = self.load_delegations().await?;
        entries.push(DelegationEntry {
            validator: validator.to_string(),
            delegator: delegator.to_string(),
            amount: amount.to_string(),
            status: "active".to_string(),
            release_height: 0,
        });
        self.save_delegations(entries).await?;
        Ok(total_stake)
    }

    /// Batch 76: undelegate: move `amount` of the delegator's
    /// active delegation out of the validator's locked stake
    /// into an unbonding record credited back at
    /// `height + unbonding_blocks`. Rejected while the
    /// validator is suspended (stake locked, same rule as
    /// validator unstake).
    pub async fn undelegate_stake_apply(
        &self,
        validator: &str,
        delegator: &str,
        amount: u128,
        height: u64,
        unbonding_blocks: u64,
    ) -> Result<u64, String> {
        if amount == 0 {
            return Err("undelegate amount must be > 0".to_string());
        }
        let release_height = height
            .checked_add(unbonding_blocks)
            .ok_or("unbonding release height overflow")?;
        let mut entries = self.load_delegations().await?;
        let active = entries
            .iter()
            .filter(|e| {
                e.validator == validator && e.delegator == delegator && e.status == "active"
            })
            .map(|e| e.amount_u128())
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .sum::<u128>();
        if active < amount {
            return Err(format!(
                "insufficient active delegation: has {active}, needs {amount}"
            ));
        }
        // Reduce locked stake first (suspended check inside);
        // the funds now back the unbonding record.
        self.validator_stake_reduce_apply(validator, amount, height)
            .await?;
        let mut remaining = amount;
        for entry in entries.iter_mut() {
            if remaining == 0 {
                break;
            }
            if entry.validator == validator
                && entry.delegator == delegator
                && entry.status == "active"
            {
                let current = entry.amount_u128()?;
                let cut = current.min(remaining);
                entry.amount = (current - cut).to_string();
                remaining -= cut;
            }
        }
        entries.push(DelegationEntry {
            validator: validator.to_string(),
            delegator: delegator.to_string(),
            amount: amount.to_string(),
            status: "unbonding".to_string(),
            release_height,
        });
        self.save_delegations(entries).await?;
        Ok(release_height)
    }

    /// Reduce a validator's locked stake without creating an
    /// unbonding-table entry (the caller holds the liability,
    /// e.g. a delegation unbonding record). Suspended stake
    /// stays locked.
    pub async fn validator_stake_reduce_apply(
        &self,
        validator: &str,
        amount: u128,
        height: u64,
    ) -> Result<u128, String> {
        self.invalidate_cache_if_not_ambient();
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let entry = db
                .validator_stakes
                .get_mut(validator)
                .ok_or_else(|| format!("no stake for validator {validator}"))?;
            if entry.status == "suspended" {
                return Err(format!(
                    "validator {validator} is suspended; stake is locked until unsuspended"
                ));
            }
            if entry.stake < amount {
                return Err(format!(
                    "insufficient stake: has {}, needs {amount}",
                    entry.stake
                ));
            }
            entry.stake -= amount;
            entry.updated_height = height;
            return Ok(entry.stake);
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(async move {
                let row: Option<(String, String)> = sqlx::query_as(
                    "SELECT stake::text, status FROM validator_stakes WHERE validator = $1 FOR UPDATE",
                )
                .bind(&validator)
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
                let (stake, status) = match row {
                    Some((s, status)) => (pg_u128_str("validator_stakes.stake", &s)?, status),
                    None => return Err(format!("no stake for validator {validator}")),
                };
                if status == "suspended" {
                    return Err(format!(
                        "validator {validator} is suspended; stake is locked until unsuspended"
                    ));
                }
                if stake < amount {
                    return Err(format!(
                        "insufficient stake: has {stake}, needs {amount}"
                    ));
                }
                sqlx::query(
                    "UPDATE validator_stakes SET stake = stake - $2::numeric, \
                     updated_height = $3 WHERE validator = $1",
                )
                .bind(&validator)
                .bind(amount.to_string())
                .bind(pg_i64("height", height)?)
                .execute(&mut *conn)
                .await
                .map_err(|e| e.to_string())?;
                Ok(stake - amount)
            })
        })
        .await
    }

    /// Batch 76: after `validator_slash_apply` cut the locked
    /// stake from `stake_before` by `stake_slashed`, reduce
    /// delegation records consistently: active records share
    /// the delegated portion of the actual stake cut pro-rata
    /// (exact total, dust to the largest record), unbonding
    /// records are cut by `percent` with the cut credited to
    /// `system:treasury` (those funds are outside the stake
    /// table, so the slash did not collect them). Returns
    /// (active_cut, unbonding_cut).
    pub async fn slash_delegations_apply(
        &self,
        validator: &str,
        percent: u64,
        stake_before: u128,
        stake_slashed: u128,
    ) -> Result<(u128, u128), String> {
        let mut entries = self.load_delegations().await?;
        if !entries.iter().any(|e| e.validator == validator) {
            return Ok((0, 0));
        }
        let pct = percent.min(100) as u128;
        let percent_cut = |total: u128| (total / 100) * pct + (total % 100) * pct / 100;
        // Active: delegated share of the actual stake cut.
        let active_total: u128 = entries
            .iter()
            .filter(|e| e.validator == validator && e.status == "active")
            .map(|e| e.amount_u128())
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .sum();
        let active_cut_total = if stake_before > 0 && active_total > 0 {
            stake_slashed
                .checked_mul(active_total)
                .map(|v| v / stake_before)
                .unwrap_or(0)
                .min(active_total)
        } else {
            0
        };
        let unbonding_total: u128 = entries
            .iter()
            .filter(|e| e.validator == validator && e.status == "unbonding")
            .map(|e| e.amount_u128())
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .sum();
        let unbonding_cut_total = percent_cut(unbonding_total).min(unbonding_total);
        // Distribute exact totals pro-rata; dust to the
        // largest record of each class (deterministic order:
        // entries are stored canonically sorted).
        for (status, class_total, cut_total) in [
            ("active", active_total, active_cut_total),
            ("unbonding", unbonding_total, unbonding_cut_total),
        ] {
            if class_total == 0 || cut_total == 0 {
                continue;
            }
            let mut cuts: Vec<u128> = entries
                .iter()
                .map(|e| {
                    if e.validator == validator && e.status == status {
                        e.amount_u128().map(|a| {
                            a.checked_mul(cut_total)
                                .map(|v| v / class_total)
                                .unwrap_or(0)
                        })
                    } else {
                        Ok(0)
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut dust = cut_total - cuts.iter().sum::<u128>();
            // Largest record first for dust.
            let mut order: Vec<usize> = (0..entries.len())
                .filter(|&i| entries[i].validator == validator && entries[i].status == status)
                .collect();
            order.sort_by(|&a, &b| {
                entries[b]
                    .amount_u128()
                    .unwrap_or(0)
                    .cmp(&entries[a].amount_u128().unwrap_or(0))
                    .then(a.cmp(&b))
            });
            for i in order {
                if dust == 0 {
                    break;
                }
                let room = entries[i].amount_u128()? - cuts[i];
                let add = room.min(dust);
                cuts[i] += add;
                dust -= add;
            }
            for (entry, cut) in entries.iter_mut().zip(cuts) {
                if cut > 0 {
                    entry.amount = (entry.amount_u128()? - cut).to_string();
                }
            }
        }
        self.save_delegations(entries).await?;
        if unbonding_cut_total > 0 {
            self.add_balance("system:treasury", unbonding_cut_total)
                .await?;
        }
        Ok((active_cut_total, unbonding_cut_total))
    }

    /// Debit `amount` from the validator's account into locked stake.
    /// Returns the new total stake. A suspended validator may top up
    /// but stays suspended.
    pub async fn validator_stake_apply(
        &self,
        validator: &str,
        amount: u128,
        height: u64,
    ) -> Result<u128, String> {
        self.invalidate_cache_if_not_ambient();
        if amount == 0 {
            return Err("stake amount must be > 0".to_string());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let balance = db.accounts.get(validator).map(|a| a.balance).unwrap_or(0);
            if balance < amount {
                return Err(format!(
                    "insufficient balance to stake: has {}, needs {}",
                    balance, amount
                ));
            }
            db.accounts.get_mut(validator).unwrap().balance -= amount;
            let entry =
                db.validator_stakes
                    .entry(validator.to_string())
                    .or_insert(ValidatorStake {
                        validator: validator.to_string(),
                        stake: 0,
                        status: "active".to_string(),
                        updated_height: height,
                        suspended_at_height: None,
                        jailed: false,
                        jailed_at_height: None,
                        signed_blocks_window: 0,
                        missed_blocks_window: 0,
                    });
            entry.stake += amount;
            entry.updated_height = height;
            return Ok(entry.stake);
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| Box::pin(validator_stake_pg(conn, validator, amount, height)))
            .await
    }

    /// Move `amount` of stake into unbonding, released at
    /// `height + unbonding_blocks`. Returns (remaining stake,
    /// release height). Phase 6: rejected while suspended — the
    /// stake stays locked as slash collateral / unsuspend minimum
    /// until an operator unsuspends the validator.
    pub async fn validator_unstake_apply(
        &self,
        validator: &str,
        amount: u128,
        height: u64,
        unbonding_blocks: u64,
    ) -> Result<(u128, u64), String> {
        self.invalidate_cache_if_not_ambient();
        if amount == 0 {
            return Err("unstake amount must be > 0".to_string());
        }
        let release_height = height
            .checked_add(unbonding_blocks)
            .ok_or_else(|| "unbonding release height overflow".to_string())?;
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let entry = db
                .validator_stakes
                .get_mut(validator)
                .ok_or_else(|| format!("no stake for validator {}", validator))?;
            if entry.status == "suspended" {
                return Err(format!(
                    "validator {} is suspended; stake is locked until unsuspended",
                    validator
                ));
            }
            if entry.stake < amount {
                return Err(format!(
                    "insufficient stake to unstake: has {}, needs {}",
                    entry.stake, amount
                ));
            }
            entry.stake -= amount;
            entry.updated_height = height;
            let remaining = entry.stake;
            db.unbonding.push(UnbondingEntry {
                validator: validator.to_string(),
                amount,
                release_height,
                slashed: false,
            });
            return Ok((remaining, release_height));
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_unstake_pg(
                conn,
                validator,
                amount,
                height,
                release_height,
            ))
        })
        .await
    }

    /// Slash `percent` of the validator's stake to the treasury
    /// account (`system:treasury`, auditable rather than burned) and
    /// suspend the validator. Records `evidence_hash` so the same
    /// equivocation cannot be slashed twice. Returns
    /// (slashed amount, remaining stake).
    pub async fn validator_slash_apply(
        &self,
        validator: &str,
        percent: u64,
        height: u64,
        evidence_hash: &str,
    ) -> Result<(u128, u128), String> {
        self.invalidate_cache_if_not_ambient();
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            if !db.slashed_evidence.insert(evidence_hash.to_string()) {
                return Err("evidence already slashed".to_string());
            }
            let pct = percent.min(100) as u128;
            let (stake_slashed, remaining) = {
                let entry =
                    db.validator_stakes
                        .entry(validator.to_string())
                        .or_insert(ValidatorStake {
                            validator: validator.to_string(),
                            stake: 0,
                            status: "active".to_string(),
                            updated_height: height,
                            suspended_at_height: None,
                            jailed: false,
                            jailed_at_height: None,
                            signed_blocks_window: 0,
                            missed_blocks_window: 0,
                        });
                let stake_slashed = (entry.stake / 100)
                    .saturating_mul(pct)
                    .saturating_add((entry.stake % 100) * pct / 100);
                entry.stake = entry.stake.saturating_sub(stake_slashed);
                entry.status = "suspended".to_string();
                entry.updated_height = height;
                entry.suspended_at_height = Some(height);
                (stake_slashed, entry.stake)
            };
            let mut unbonding_slashed: u128 = 0;
            for u in db.unbonding.iter_mut() {
                if u.validator == validator {
                    let cut = (u.amount / 100)
                        .saturating_mul(pct)
                        .saturating_add((u.amount % 100) * pct / 100);
                    u.amount = u.amount.saturating_sub(cut);
                    u.slashed = true;
                    unbonding_slashed = unbonding_slashed.saturating_add(cut);
                }
            }
            db.unbonding.retain(|u| u.amount > 0);
            let total_slashed = stake_slashed.saturating_add(unbonding_slashed);
            if total_slashed > 0 {
                let acc = db
                    .accounts
                    .entry("system:treasury".to_string())
                    .or_default();
                acc.balance = acc.balance.saturating_add(total_slashed);
            }
            return Ok((total_slashed, remaining));
        }
        let validator = validator.to_string();
        let evidence_hash = evidence_hash.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_slash_pg(
                conn,
                validator,
                percent,
                height,
                evidence_hash,
            ))
        })
        .await
    }

    /// Phase 6: unsuspend a slashed validator (operator action,
    /// core-executed via `validator/unsuspend`). Requires status
    /// suspended, `height >= suspended_at + cooldown_blocks`, and
    /// stake >= `min_stake` (see [`check_unsuspend`]). Sets status
    /// active and clears `suspended_at_height`; the validator
    /// rejoins the active set/weights only at the next epoch
    /// boundary derivation. Returns (stake, suspended_at_height).
    pub async fn validator_unsuspend_apply(
        &self,
        validator: &str,
        height: u64,
        cooldown_blocks: u64,
        min_stake: u128,
    ) -> Result<(u128, u64), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let entry = db
                .validator_stakes
                .get_mut(validator)
                .ok_or_else(|| format!("no stake record for validator {}", validator))?;
            let suspended_at = check_unsuspend(
                validator,
                &entry.status.clone(),
                entry.stake,
                entry.suspended_at_height,
                entry.updated_height,
                height,
                cooldown_blocks,
                min_stake,
            )?;
            entry.status = "active".to_string();
            entry.suspended_at_height = None;
            entry.updated_height = height;
            return Ok((entry.stake, suspended_at));
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_unsuspend_pg(
                conn,
                validator,
                height,
                cooldown_blocks,
                min_stake,
            ))
        })
        .await
    }

    /// Record block liveness for active staked validators and auto-jail any validator
    /// missing more than `max_missed_pct`% over a `window_blocks` window without
    /// confiscating its stake. Returns newly jailed validator addresses.
    pub async fn record_block_liveness(
        &self,
        active_validators: &[String],
        signers: &HashSet<String>,
        height: u64,
        window_blocks: u64,
        max_missed_pct: u64,
    ) -> Result<Vec<String>, String> {
        let window = window_blocks.max(1);
        let max_missed_pct = max_missed_pct.clamp(1, 99);
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let mut newly_jailed = Vec::new();
            for validator in active_validators {
                let Some(entry) = db.validator_stakes.get_mut(validator) else {
                    continue;
                };
                if entry.status != "active" || entry.jailed {
                    continue;
                }
                if signers.contains(validator) {
                    entry.signed_blocks_window = entry.signed_blocks_window.saturating_add(1);
                } else {
                    entry.missed_blocks_window = entry.missed_blocks_window.saturating_add(1);
                }
                let total = entry
                    .signed_blocks_window
                    .saturating_add(entry.missed_blocks_window);
                if total >= window {
                    let should_jail = (entry.missed_blocks_window as u128) * 100
                        > (total as u128) * (max_missed_pct as u128);
                    if should_jail {
                        entry.jailed = true;
                        entry.jailed_at_height = Some(height);
                        entry.updated_height = height;
                        newly_jailed.push(validator.clone());
                    }
                    entry.signed_blocks_window = 0;
                    entry.missed_blocks_window = 0;
                }
            }
            return Ok(newly_jailed);
        }
        let active_owned = active_validators.to_vec();
        let signers_owned = signers.clone();
        self.with_db_unit(move |conn| {
            Box::pin(record_block_liveness_pg(
                conn,
                active_owned,
                signers_owned,
                height,
                window,
                max_missed_pct,
            ))
        })
        .await
    }

    /// Unjail a validator that was auto-jailed for downtime once `cooldown_blocks`
    /// have elapsed and remaining stake meets `min_stake`. Takes effect at the next
    /// epoch boundary derivation.
    pub async fn validator_unjail_apply(
        &self,
        validator: &str,
        height: u64,
        cooldown_blocks: u64,
        min_stake: u128,
    ) -> Result<(u128, u64), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let entry = db
                .validator_stakes
                .get_mut(validator)
                .ok_or_else(|| format!("no stake record for validator {}", validator))?;
            let jailed_at = check_unjail(
                validator,
                &entry.status,
                entry.jailed,
                entry.stake,
                entry.jailed_at_height,
                entry.updated_height,
                height,
                cooldown_blocks,
                min_stake,
            )?;
            entry.jailed = false;
            entry.jailed_at_height = None;
            entry.signed_blocks_window = 0;
            entry.missed_blocks_window = 0;
            entry.updated_height = height;
            return Ok((entry.stake, jailed_at));
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_unjail_pg(
                conn,
                validator,
                height,
                cooldown_blocks,
                min_stake,
            ))
        })
        .await
    }

    /// Credit unbonding entries maturing at or before `height` back
    /// to their accounts. Called deterministically at the start of
    /// every block execution (speculative and real) for that height.
    /// Returns the released (validator, amount) pairs.
    pub async fn process_unbonding(&self, height: u64) -> Result<Vec<(String, u128)>, String> {
        self.invalidate_cache_if_not_ambient();
        let mut released = if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let mut released = Vec::new();
            let mut keep = Vec::new();
            for entry in db.unbonding.drain_all() {
                if entry.release_height <= height {
                    db.accounts
                        .entry(entry.validator.clone())
                        .or_default()
                        .balance += entry.amount;
                    released.push((entry.validator, entry.amount));
                } else {
                    keep.push(entry);
                }
            }
            db.unbonding.replace_all(keep);
            released
        } else {
            self.with_db_unit(move |conn| Box::pin(process_unbonding_pg(conn, height)))
                .await?
        };
        // Batch 76: matured delegation unbonding records are
        // credited back to their delegators.
        let delegations = self.load_delegations().await?;
        if delegations
            .iter()
            .any(|d| d.status == "unbonding" && d.release_height <= height)
        {
            let mut keep = Vec::new();
            for entry in delegations {
                if entry.status == "unbonding" && entry.release_height <= height {
                    let amount = entry.amount_u128()?;
                    if amount > 0 {
                        self.add_balance(&entry.delegator, amount).await?;
                        released.push((entry.delegator.clone(), amount));
                    }
                } else {
                    keep.push(entry);
                }
            }
            self.save_delegations(keep).await?;
        }
        Ok(released)
    }

    /// C1-2: Persist consensus WAL outside any ambient block transaction
    /// (survives speculative rollbacks on both PgPool and Memory backends).
    pub async fn save_consensus_wal(
        &self,
        node_id: &str,
        height: u64,
        round: u64,
        wal_json: &serde_json::Value,
    ) -> Result<(), String> {
        // WAL is documented to survive speculative rollbacks
        // (batch 35 ambient memory/KV, batch 36 op-savepoint,
        // batch 37 atomic): write live + every rollback
        // snapshot; the insert marks it dirty for KV.
        if self
            .admission_mutate(|db| {
                db.consensus_wal
                    .insert(node_id.to_string(), wal_json.clone());
            })
            .is_some()
        {
            return Ok(());
        }
        let pool = self
            .pg()
            .ok_or_else(|| "save_consensus_wal requires Postgres or Memory backend".to_string())?;
        let now = chrono::Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO consensus_wal (node_id, height, round, wal_json, updated_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (node_id) DO UPDATE \
             SET height = EXCLUDED.height, round = EXCLUDED.round, \
             wal_json = EXCLUDED.wal_json, updated_at = EXCLUDED.updated_at",
        )
        .bind(node_id)
        .bind(pg_i64("height", height)?)
        .bind(pg_i64("consensus_wal.round", round)?)
        .bind(wal_json)
        .bind(now)
        .execute(pool)
        .await
        .map_err(|e| format!("save_consensus_wal: {}", e))?;
        Ok(())
    }

    pub async fn load_consensus_wal(
        &self,
        node_id: &str,
    ) -> Result<Option<serde_json::Value>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.consensus_wal.get(node_id).cloned());
        }
        let pool = self
            .pg()
            .ok_or_else(|| "load_consensus_wal requires Postgres or Memory backend".to_string())?;
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT wal_json FROM consensus_wal WHERE node_id = $1")
                .bind(node_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| format!("load_consensus_wal: {}", e))?;
        Ok(row.map(|(v,)| v))
    }

    // ---- Batch 20: governance store (in-memory backend) ----
    // The rpc::governance handler keeps all validation/escrow/
    // tally logic shared; only these persistence seams branch.
    // Postgres keeps using its tables via with_db_unit. Error
    // strings match the PG path exactly so receipts are identical
    // across backends for the same op sequence.

    fn governance_mem(&self) -> Result<&Arc<Mutex<MemoryDb>>, String> {
        self.mem()
            .ok_or_else(|| "governance store called on Postgres backend".to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn governance_insert_proposal(
        &self,
        title: &str,
        description: &str,
        proposer: &str,
        amount: u128,
        recipient: Option<&str>,
        created_epoch: i64,
        voting_ends_epoch: i64,
    ) -> Result<GovernanceProposalRecord, String> {
        let db = self.governance_mem()?;
        let mut db = db.lock().unwrap();
        *db.next_governance_proposal_id += 1;
        let record = GovernanceProposalRecord {
            id: *db.next_governance_proposal_id,
            title: title.to_string(),
            description: description.to_string(),
            proposer: proposer.to_string(),
            amount,
            recipient: recipient.map(|r| r.to_string()),
            votes_for: 0,
            votes_against: 0,
            status: "active".to_string(),
            created_epoch,
            voting_ends_epoch,
            executed_epoch: None,
        };
        db.governance_proposals.push(record.clone());
        Ok(record)
    }

    pub async fn governance_proposal(
        &self,
        proposal_id: i64,
    ) -> Result<Option<GovernanceProposalRecord>, String> {
        let db = self.governance_mem()?;
        let db = db.lock().unwrap();
        let found = db
            .governance_proposals
            .iter()
            .find(|p| p.id == proposal_id)
            .cloned();
        Ok(found)
    }

    pub async fn governance_proposals(
        &self,
        status: Option<&str>,
    ) -> Result<Vec<GovernanceProposalRecord>, String> {
        let db = self.governance_mem()?;
        let db = db.lock().unwrap();
        let mut rows: Vec<GovernanceProposalRecord> = db
            .governance_proposals
            .iter()
            .filter(|p| status.is_none_or(|st| p.status == st))
            .cloned()
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse(row.id));
        rows.truncate(100);
        Ok(rows)
    }

    /// Atomic status claim, mirroring the PG conditional UPDATE.
    pub async fn governance_transition_status(
        &self,
        proposal_id: i64,
        from_status: &str,
        to_status: &str,
    ) -> Result<bool, String> {
        let db = self.governance_mem()?;
        let mut db = db.lock().unwrap();
        match db
            .governance_proposals
            .iter_mut()
            .find(|p| p.id == proposal_id && p.status == from_status)
        {
            Some(p) => {
                p.status = to_status.to_string();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Record a vote + bump tally as one unit, mirroring the PG
    /// vote transaction (same checks, same error strings).
    pub async fn governance_record_vote(
        &self,
        proposal_id: i64,
        voter: &str,
        vote_for: bool,
        now_epoch: i64,
    ) -> Result<(i64, i64), String> {
        let db = self.governance_mem()?;
        let mut db = db.lock().unwrap();
        let proposal = db
            .governance_proposals
            .iter()
            .find(|p| p.id == proposal_id)
            .cloned()
            .ok_or_else(|| "Proposal not found".to_string())?;
        if proposal.status != "active" {
            return Err(format!(
                "Proposal is not active (status: {})",
                proposal.status
            ));
        }
        let voting_ended = now_epoch >= proposal.voting_ends_epoch;
        let zero_period = proposal.voting_ends_epoch <= proposal.created_epoch + 1;
        if voting_ended && !zero_period {
            return Err(format!(
                "Voting period has ended (voting_ends_at: {})",
                format_epoch_pg_text(proposal.voting_ends_epoch)
            ));
        }
        if db
            .governance_votes
            .iter()
            .any(|v| v.proposal_id == proposal_id && v.voter == voter)
        {
            return Err("Voter has already voted on this proposal".to_string());
        }
        *db.next_governance_vote_id += 1;
        let vote_id = *db.next_governance_vote_id;
        db.governance_votes.push(GovernanceVoteRecord {
            id: vote_id,
            proposal_id,
            voter: voter.to_string(),
            vote_for,
            created_epoch: now_epoch,
        });
        let proposal = db
            .governance_proposals
            .iter_mut()
            .find(|p| p.id == proposal_id)
            .expect("proposal checked above");
        if vote_for {
            proposal.votes_for += 1;
        } else {
            proposal.votes_against += 1;
        }
        Ok((proposal.votes_for, proposal.votes_against))
    }

    /// Mark executing -> executed with executed_at, mirroring PG.
    pub async fn governance_mark_executed(
        &self,
        proposal_id: i64,
        now_epoch: i64,
    ) -> Result<bool, String> {
        let db = self.governance_mem()?;
        let mut db = db.lock().unwrap();
        match db
            .governance_proposals
            .iter_mut()
            .find(|p| p.id == proposal_id && p.status == "executing")
        {
            Some(p) => {
                p.status = "executed".to_string();
                p.executed_epoch = Some(now_epoch);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    // ---- Phase 5/6: epoch validator sets + weights ----

    /// Record the active validator set + stake weights + suspended
    /// set for `epoch` (effective from `effective_height`). Written
    /// deterministically by every node when it applies the last
    /// block of the previous epoch (inside that block's ambient
    /// transaction), so the snapshot is identical everywhere and
    /// stake/slash/unsuspend changes only take effect at epoch
    /// boundaries. Weights JSON column shape:
    /// `{"v":1,"weights":{"<addr>":"<base units>"},"suspended":["<addr>"]}`
    /// (decimal strings: weights can exceed u64).
    pub async fn save_validator_epoch(
        &self,
        epoch: u64,
        validators: &[String],
        weights: &HashMap<String, u128>,
        suspended: &[String],
        effective_height: u64,
    ) -> Result<(), String> {
        let mut suspended_sorted = suspended.to_vec();
        suspended_sorted.sort();
        suspended_sorted.dedup();
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.validator_epochs.insert(
                epoch,
                ValidatorEpochRecord {
                    epoch,
                    validators: validators.to_vec(),
                    weights: weights.clone(),
                    suspended: suspended_sorted,
                    effective_height,
                },
            );
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO validator_epochs \
             (epoch, validators, effective_height, weights) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (epoch) DO UPDATE \
             SET validators = EXCLUDED.validators, \
             effective_height = EXCLUDED.effective_height, \
             weights = EXCLUDED.weights",
        )
        .bind(pg_i64("validator_epochs.epoch", epoch)?)
        .bind(serde_json::json!(validators))
        .bind(pg_i64(
            "validator_epochs.effective_height",
            effective_height,
        )?)
        .bind(epoch_weights_json(weights, &suspended_sorted))
        .exec_on(self)
        .await
        .map_err(|e| format!("save_validator_epoch: {}", e))?;
        Ok(())
    }

    /// Load the epoch snapshot recorded at the previous boundary.
    /// `None` is an absent row, not a substitute validator set.
    /// The live consensus/snapshot trust rule rejects missing or
    /// legacy empty-weight records for epochs after zero.
    pub async fn load_validator_epoch(
        &self,
        epoch: u64,
    ) -> Result<Option<ValidatorEpochRecord>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.validator_epochs.get(&epoch).cloned());
        }
        let row: Option<(serde_json::Value, i64, serde_json::Value)> = sqlx::query_as(
            "SELECT validators, effective_height, weights \
             FROM validator_epochs WHERE epoch = $1",
        )
        .bind(pg_i64("validator_epochs.epoch", epoch)?)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("load_validator_epoch: {}", e))?;
        // Batch 39 fail-closed: corrupt validators JSON used
        // to load as an EMPTY set (quorum fallback / wrong
        // active set vs memory/KV); corrupt weights/suspended
        // likewise. Error instead — caller aborts/retries.
        match row {
            None => Ok(None),
            Some((validators, effective_height, weights)) => {
                let (weights, suspended) = parse_epoch_weights_json(&weights)?;
                Ok(Some(ValidatorEpochRecord {
                    epoch,
                    validators: serde_json::from_value(validators)
                        .map_err(|e| format!("corrupt validator_epochs.validators: {}", e))?,
                    weights,
                    suspended,
                    effective_height: pg_u64_nonneg(
                        "validator_epochs.effective_height",
                        effective_height,
                    )?,
                }))
            }
        }
    }

    // ---- Phase 5: explorer read helpers (rpc wires the routes) ----

    /// Stored block payload JSON at `height` (txs, module ops,
    /// precommits, state hashes), if present.
    pub async fn block_payload(&self, height: u64) -> Result<Option<serde_json::Value>, String> {
        self.load_block_payload(height as u128).await
    }

    /// Native txs recorded at `height`, in insertion order.
    pub async fn txs_at_height(&self, height: u64) -> Result<Vec<TxInfo>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<TxInfo> = db
                .transactions
                .values()
                .filter(|t| t.height == height as u128)
                .cloned()
                .collect();
            out.sort_by(|a, b| (a.sequence, &a.hash).cmp(&(b.sequence, &b.hash)));
            return Ok(out);
        }
        let rows = sqlx::query_as::<_, TxRow>(
            "SELECT hash, height, from_addr, to_addr, amount, fee, sequence, status, ts \
             FROM transactions WHERE height = $1 ORDER BY sequence ASC, hash ASC",
        )
        .bind(pg_height_i64("txs_at_height", height as u128)?)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("txs_at_height: {}", e))?;
        rows.into_iter().map(pg_tx_info).collect()
    }

    /// Module ops executed at `height` with their receipts, as JSON:
    /// `[{op_id, index, path, signer, success, http_status, response}]`
    /// ordered by index. Sourced from persisted receipts (signer/path
    /// recorded at finalization).
    pub async fn ops_at_height(&self, height: u64) -> Result<Vec<serde_json::Value>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<_> = db
                .module_receipts
                .values()
                .filter(|r| r.height == height)
                .map(|r| {
                    serde_json::json!({
                        "op_id": r.op_id, "index": r.index, "height": r.height,
                        "success": r.success, "http_status": r.http_status,
                        "response": r.response,
                    })
                })
                .collect();
            out.sort_by_key(|v| v["index"].as_u64().unwrap_or(0));
            return Ok(out);
        }
        let rows: Vec<(String, i64, bool, i32, serde_json::Value, String, String)> =
            sqlx::query_as(
                "SELECT op_id, idx, success, http_status, response, signer, path \
                 FROM module_receipts WHERE height = $1 ORDER BY idx ASC",
            )
            .bind(pg_height_i64("ops_at_height", height as u128)?)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("ops_at_height: {}", e))?;
        rows.into_iter()
            .map(
                |(op_id, idx, success, http_status, response, signer, path)| {
                    Ok(serde_json::json!({
                        "op_id": op_id,
                        "index": pg_u64_nonneg("module_receipts.idx", idx)?,
                        "height": height,
                        "path": path, "signer": signer, "success": success,
                        "http_status": pg_u64_nonneg(
                            "module_receipts.http_status",
                            http_status as i64,
                        )?,
                        "response": response,
                    }))
                },
            )
            .collect()
    }

    /// Address history JSON: `{address, balance, txs: [...],
    /// module_ops: [...]}` — native txs where the address is sender
    /// or recipient plus module-op receipts it signed, newest first,
    /// each list capped at `limit`.
    pub async fn address_history(
        &self,
        addr: &str,
        limit: u32,
    ) -> Result<serde_json::Value, String> {
        let balance = self.try_get_balance(addr).await?.map(|b| b.to_string());
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut txs: Vec<&TxInfo> = db
                .transactions
                .values()
                .filter(|t| t.from_addr == addr || t.to_addr == addr)
                .collect();
            txs.sort_by_key(|tx| std::cmp::Reverse(tx.height));
            txs.truncate(limit as usize);
            return Ok(serde_json::json!({
                "address": addr,
                "balance": balance,
                "txs": txs.iter().map(|t| tx_info_json(t)).collect::<Vec<_>>(),
                "module_ops": [],
            }));
        }
        let rows = sqlx::query_as::<_, TxRow>(
            "SELECT hash, height, from_addr, to_addr, amount, fee, sequence, status, ts \
             FROM transactions WHERE from_addr = $1 OR to_addr = $1 \
             ORDER BY height DESC, sequence DESC LIMIT $2",
        )
        .bind(addr)
        .bind(limit as i64)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("address_history txs: {}", e))?;
        let txs: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|row| pg_tx_info(row).map(|t| tx_info_json(&t)))
            .collect::<Result<Vec<_>, String>>()?;
        let ops: Vec<(String, i64, i64, bool, i32, serde_json::Value, String)> = sqlx::query_as(
            "SELECT op_id, height, idx, success, http_status, response, path \
                 FROM module_receipts WHERE signer = $1 \
                 ORDER BY height DESC, idx DESC LIMIT $2",
        )
        .bind(addr)
        .bind(limit as i64)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("address_history ops: {}", e))?;
        Ok(serde_json::json!({
            "address": addr,
            "balance": balance,
            "txs": txs,
            "module_ops": ops
                .into_iter()
                .map(|(op_id, height, idx, success, http_status, response, path)| {
                    Ok(serde_json::json!({
                        "op_id": op_id,
                        "height": pg_u64_nonneg("module_receipts.height", height)?,
                        "index": pg_u64_nonneg("module_receipts.idx", idx)?,
                        "path": path, "success": success,
                        "http_status": pg_u64_nonneg(
                            "module_receipts.http_status",
                            http_status as i64,
                        )?,
                        "response": response,
                    }))
                })
                .collect::<Result<Vec<_>, String>>()?,
        }))
    }
}

fn tx_info_json(t: &TxInfo) -> serde_json::Value {
    serde_json::json!({
        "hash": t.hash, "height": t.height.to_string(),
        "from": t.from_addr, "to": t.to_addr, "amount": t.amount,
        "fee": t.fee, "sequence": t.sequence, "status": t.status,
        "ts": t.ts,
    })
}

#[cfg(test)]
mod phase2_tests {
    use super::*;

    #[tokio::test]
    async fn module_state_round_trip_in_memory() {
        let state = WorldState::new_in_memory();
        assert!(state.load_module_state("dex").await.unwrap().is_none());
        let v = serde_json::json!({"v": 1, "pools": {"ZRAX-ZRAXD": {"reserve_a": 10000}}});
        state.save_module_state("dex", &v).await.unwrap();
        assert_eq!(state.load_module_state("dex").await.unwrap(), Some(v));
        // overwrite
        let v2 = serde_json::json!({"v": 1, "pools": {}});
        state.save_module_state("dex", &v2).await.unwrap();
        assert_eq!(state.load_module_state("dex").await.unwrap(), Some(v2));
        assert!(state.pool().is_none());
    }
}

#[cfg(test)]
mod phase3_auth_block_data_tests {
    use super::*;

    #[tokio::test]
    async fn consensus_nonce_root_and_snapshot_isolate_local_claims() {
        let a = WorldState::new_in_memory();
        let b = WorldState::new_in_memory();
        let before = a.module_state_hash().await.unwrap();
        assert_eq!(b.module_state_hash().await.unwrap(), before);
        // Old unprefixed local/consensus history is ambiguous, never promoted.
        assert!(a.claim_nonce_key("nusa1legacy", 9).await.unwrap());
        assert!(!a.claim_local_auth_nonce("nusa1legacy", 9).await.unwrap());
        assert!(!a.auth_nonce_claimed("nusa1legacy", 9).await.unwrap());
        assert_eq!(a.module_state_hash().await.unwrap(), before);
        a.begin_ambient_tx().await.unwrap();
        assert!(a.claim_local_auth_nonce("nusa1alice", 1).await.is_err());
        a.rollback_ambient_tx().await.unwrap();
        assert!(a
            .claim_local_auth_nonce("nusa1alice", u64::MAX)
            .await
            .unwrap());
        assert!(!a
            .claim_local_auth_nonce("nusa1alice", u64::MAX)
            .await
            .unwrap());
        assert!(!a.auth_nonce_claimed("nusa1alice", u64::MAX).await.unwrap());
        assert_eq!(a.module_state_hash().await.unwrap(), before);
        assert!(a.claim_auth_nonce("nusa1alice", u64::MAX).await.unwrap());
        let after = a.module_state_hash().await.unwrap();
        assert_ne!(before, after);
        assert_ne!(after, b.module_state_hash().await.unwrap());
        assert!(b.claim_auth_nonce("nusa1alice", u64::MAX).await.unwrap());
        assert_eq!(after, b.module_state_hash().await.unwrap());
        let entries = a.state_merkle_entries().await.unwrap();
        let rebuilt = super::super::merkle::IncrementalTree::build(&entries);
        assert_eq!(after, format!("0x{}", rebuilt.root_hex()));

        a.insert_block(1, "0xnonce", &genesis_block_hash(), 1_700_000_000, 0)
            .await
            .unwrap();
        let snap = a.export_state_snapshot(Vec::new()).await.unwrap();
        assert_eq!(snap.auth_nonces, vec![("nusa1alice".into(), u64::MAX)]);
        let dst = WorldState::new_in_memory();
        assert!(dst.claim_local_auth_nonce("nusa1local", 7).await.unwrap());
        assert_eq!(dst.import_state_snapshot(&snap).await.unwrap(), after);
        assert!(dst
            .auth_nonce_claimed("nusa1alice", u64::MAX)
            .await
            .unwrap());
        assert!(!dst.claim_local_auth_nonce("nusa1local", 7).await.unwrap());
        assert!(dst
            .claim_local_auth_nonce("nusa1alice", u64::MAX)
            .await
            .unwrap());
        let mut tampered = snap.clone();
        tampered.auth_nonces.clear();
        tampered.apply_snapshot_mac().unwrap();
        assert!(dst.import_state_snapshot(&tampered).await.is_err());
        assert!(dst
            .auth_nonce_claimed("nusa1alice", u64::MAX)
            .await
            .unwrap());
        assert_eq!(dst.module_state_hash().await.unwrap(), after);
    }

    #[tokio::test]
    async fn nonce_schema_cutover_requires_fresh_pretestnet_state() {
        let fresh = WorldState::new_in_memory();
        fresh.verify_or_initialize_nonce_schema().await.unwrap();
        fresh.verify_or_initialize_nonce_schema().await.unwrap();
        let old = WorldState::new_in_memory();
        old.insert_block(1, "0xlegacy", &genesis_block_hash(), 1_700_000_000, 0)
            .await
            .unwrap();
        assert!(old.verify_or_initialize_nonce_schema().await.is_err());
        assert_eq!(old.latest_block().await.unwrap().height, 1);
    }

    #[tokio::test]
    async fn auth_nonce_claim_replay_in_memory() {
        let state = WorldState::new_in_memory();
        // First claim succeeds, replay of the same (address, nonce) fails.
        assert!(state.claim_auth_nonce("nusa1alice", 42).await.unwrap());
        assert!(!state.claim_auth_nonce("nusa1alice", 42).await.unwrap());
        // A different nonce or a different address is independent.
        assert!(state.claim_auth_nonce("nusa1alice", 43).await.unwrap());
        assert!(state.claim_auth_nonce("nusa1bob", 42).await.unwrap());
    }

    #[tokio::test]
    async fn block_payload_round_trip_in_memory() {
        let state = WorldState::new_in_memory();
        assert!(state.load_block_payload(1).await.unwrap().is_none());

        let p1 = serde_json::json!({"height": 1, "txs": ["a"]});
        let p2 = serde_json::json!({"height": 2, "txs": []});
        let p3 = serde_json::json!({"height": 3, "txs": ["b", "c"]});
        state.save_block_payload(2, &p2).await.unwrap();
        state.save_block_payload(1, &p1).await.unwrap();
        state.save_block_payload(3, &p3).await.unwrap();
        assert_eq!(state.load_block_payload(1).await.unwrap(), Some(p1.clone()));

        // Upsert replaces the payload at the same height.
        let p1b = serde_json::json!({"height": 1, "txs": ["a", "a2"]});
        state.save_block_payload(1, &p1b).await.unwrap();
        assert_eq!(
            state.load_block_payload(1).await.unwrap(),
            Some(p1b.clone())
        );

        // Range load: ascending order, from_height filter, limit.
        let all = state.load_block_payloads(1, 10).await.unwrap();
        assert_eq!(all, vec![(1, p1b), (2, p2.clone()), (3, p3.clone())]);
        let tail = state.load_block_payloads(2, 1).await.unwrap();
        assert_eq!(tail, vec![(2, p2)]);
        assert!(state.load_block_payloads(99, 10).await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod phase5_state_tests {
    use super::*;

    #[test]
    fn pg_savepoint_statements_are_fixed_syntax_and_numeric_identifiers() {
        let unit = PgSavepoint::Unit(0);
        assert_eq!(
            unit.statement(PgSavepointAction::Create).0,
            "SAVEPOINT nusa_sp_0"
        );
        assert_eq!(
            unit.statement(PgSavepointAction::Release).0,
            "RELEASE SAVEPOINT nusa_sp_0"
        );
        let op = PgSavepoint::Operation(u64::MAX);
        assert_eq!(
            op.statement(PgSavepointAction::Rollback).0,
            "ROLLBACK TO SAVEPOINT nusa_op_sp_18446744073709551615"
        );
    }
    use crate::core::module_log::ModuleOp;

    fn op(nonce: u64) -> ModuleOp {
        ModuleOp {
            path: "/token/create".to_string(),
            query: String::new(),
            body: "{}".to_string(),
            signer: "nusa1alice".to_string(),
            pubkey: "0x00".to_string(),
            nonce,
            timestamp: 100,
            signature: "0x00".to_string(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        }
    }

    #[tokio::test]
    async fn snapshot_restore_rolls_back_everything_in_memory() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 1000).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        let snap = state.snapshot_state().await.unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        // Mutate accounts, module state, nonces, blocks, stakes.
        state.set_balance("nusa1alice", 5).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 2}))
            .await
            .unwrap();
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        state
            .insert_block(1, "0xabc", &genesis_block_hash(), 10, 0)
            .await
            .unwrap();
        state
            .validator_stake_apply("nusa1alice", 3, 1)
            .await
            .unwrap();
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);
        state.restore_state(&snap).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(1000));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(serde_json::json!({"v": 1}))
        );
        // The rollback restores both the nonce and root. A new claim
        // is now a consensus state mutation and must change the root.
        assert!(!state.auth_nonce_claimed("nusa1alice", 7).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert!(state.list_validator_stakes().await.unwrap().is_empty());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);
    }

    #[tokio::test]
    async fn pending_and_receipt_persistence_in_memory() {
        let state = WorldState::new_in_memory();
        let o = op(1);
        assert!(state.persist_pending_op(&o).await.unwrap());
        assert!(!state.persist_pending_op(&o).await.unwrap());
        assert_eq!(state.load_pending_ops().await.unwrap().len(), 1);
        let receipt = crate::core::module_log::ModuleReceipt {
            op_id: o.id(),
            height: 4,
            index: 0,
            success: true,
            http_status: 200,
            response: serde_json::json!({"ok": true}),
        };
        state
            .persist_receipts(std::slice::from_ref(&o), &[receipt])
            .await
            .unwrap();
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        let loaded = state.load_receipt(&o.id()).await.unwrap().unwrap();
        assert_eq!(loaded.height, 4);
        assert!(loaded.success);
        assert_eq!(state.ops_at_height(4).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn stake_unstake_unbonding_slash_in_memory() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1val".to_string(), 10_000).await;
        assert_eq!(
            state
                .validator_stake_apply("nusa1val", 4_000, 1)
                .await
                .unwrap(),
            4_000
        );
        assert_eq!(state.get_balance("nusa1val").await, Some(6_000));
        // Over-stake and over-unstake rejected without state change.
        assert!(state
            .validator_stake_apply("nusa1val", 99_000, 1)
            .await
            .is_err());
        assert!(state
            .validator_unstake_apply("nusa1val", 99_000, 1, 10)
            .await
            .is_err());
        let (remaining, release) = state
            .validator_unstake_apply("nusa1val", 1_500, 5, 10)
            .await
            .unwrap();
        assert_eq!((remaining, release), (2_500, 15));
        // Not released before maturity, released at maturity, once.
        assert!(state.process_unbonding(14).await.unwrap().is_empty());
        assert_eq!(
            state.process_unbonding(15).await.unwrap(),
            vec![("nusa1val".to_string(), 1_500)]
        );
        assert!(state.process_unbonding(16).await.unwrap().is_empty());
        assert_eq!(state.get_balance("nusa1val").await, Some(7_500));
        // Slash 50% of 2500 -> 1250 to treasury, suspended, no double slash.
        let (slashed, remaining) = state
            .validator_slash_apply("nusa1val", 50, 20, "0xevidence")
            .await
            .unwrap();
        assert_eq!((slashed, remaining), (1_250, 1_250));
        assert_eq!(state.get_balance("system:treasury").await, Some(1_250));
        let stake = state
            .get_validator_stake("nusa1val")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "suspended");
        assert!(state
            .validator_slash_apply("nusa1val", 50, 21, "0xevidence")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn batch76_delegation_reward_unbonding_slash() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1val".to_string(), 10_000).await;
        state.create_account("nusa1del".to_string(), 10_000).await;
        state
            .validator_stake_apply("nusa1val", 4_000, 1)
            .await
            .unwrap();
        // Self-delegation and unknown validator rejected.
        assert!(state
            .delegate_stake_apply("nusa1val", "nusa1val", 1, 1)
            .await
            .is_err());
        assert!(state
            .delegate_stake_apply("nusa1ghost", "nusa1del", 1, 1)
            .await
            .is_err());
        // Delegate 6000: total stake 10000, delegator owns 60%.
        assert_eq!(
            state
                .delegate_stake_apply("nusa1val", "nusa1del", 6_000, 1)
                .await
                .unwrap(),
            10_000
        );
        assert_eq!(state.get_balance("nusa1del").await, Some(4_000));
        assert_eq!(
            state.delegated_active_total("nusa1val").await.unwrap(),
            6_000
        );
        // Block reward 5 ZRAX: 98% validator credit split
        // 60/40 delegator/proposer, 2% UBI pool.
        let receipt = state
            .apply_block_economics(1, 1_700_000_000, "nusa1val", 0)
            .await
            .unwrap();
        assert_eq!(receipt.validator_reward, 4_900_000_000_000);
        assert_eq!(
            state.get_balance("nusa1del").await,
            Some(4_000 + 2_940_000_000_000)
        );
        assert_eq!(
            state.get_balance("nusa1val").await,
            Some(6_000 + 1_960_000_000_000)
        );
        // Undelegate 2000 -> unbonding until height 12.
        assert_eq!(
            state
                .undelegate_stake_apply("nusa1val", "nusa1del", 2_000, 2, 10)
                .await
                .unwrap(),
            12
        );
        assert_eq!(
            state
                .validator_stake_record("nusa1val")
                .await
                .unwrap()
                .unwrap()
                .0,
            8_000
        );
        assert_eq!(
            state.delegated_active_total("nusa1val").await.unwrap(),
            4_000
        );
        assert!(state.process_unbonding(11).await.unwrap().is_empty());
        assert_eq!(
            state.process_unbonding(12).await.unwrap(),
            vec![("nusa1del".to_string(), 2_000)]
        );
        // Over-undelegate rejected.
        assert!(state
            .undelegate_stake_apply("nusa1val", "nusa1del", 4_001, 3, 10)
            .await
            .is_err());
        // Slash 50%: stake 8000 -> 4000, active delegation
        // 4000 -> 2000 (delegated share of the actual cut).
        let (slashed, remaining) = state
            .validator_slash_apply("nusa1val", 50, 20, "0xevidence76")
            .await
            .unwrap();
        assert_eq!((slashed, remaining), (4_000, 4_000));
        let (active_cut, unbonding_cut) = state
            .slash_delegations_apply("nusa1val", 50, 8_000, 4_000)
            .await
            .unwrap();
        assert_eq!((active_cut, unbonding_cut), (2_000, 0));
        assert_eq!(
            state.delegated_active_total("nusa1val").await.unwrap(),
            2_000
        );
        assert_eq!(state.get_balance("system:treasury").await, Some(4_000));
        // Suspended: delegate/undelegate locked.
        assert!(state
            .delegate_stake_apply("nusa1val", "nusa1del", 1, 21)
            .await
            .is_err());
        assert!(state
            .undelegate_stake_apply("nusa1val", "nusa1del", 1, 21, 10)
            .await
            .is_err());
        // Supply invariant: accounts + locked stake ==
        // initial 20000 + minted block reward 5 ZRAX.
        let accounts = state.total_account_balances().await.unwrap();
        assert_eq!(accounts + 4_000, 20_000 + 5_000_000_000_000);
    }

    #[tokio::test]
    async fn explorer_helpers_in_memory() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 100).await;
        assert!(state.block_payload(9).await.unwrap().is_none());
        state
            .save_block_payload(1, &serde_json::json!({"height": 1}))
            .await
            .unwrap();
        assert_eq!(
            state.block_payload(1).await.unwrap(),
            Some(serde_json::json!({"height": 1}))
        );
        assert!(state.txs_at_height(1).await.unwrap().is_empty());
        let hist = state.address_history("nusa1alice", 10).await.unwrap();
        assert_eq!(hist["balance"], "100");
        assert_eq!(hist["txs"].as_array().unwrap().len(), 0);
    }
    #[tokio::test]
    async fn ambient_tx_rollback_and_commit_in_memory() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 1000).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        // Rollback: every kind of write inside the tx disappears.
        state.begin_ambient_tx().await.unwrap();
        assert!(state.ambient_tx_active());
        // Nested begin is an error, not a savepoint.
        assert!(state.begin_ambient_tx().await.is_err());
        state.set_balance("nusa1alice", 1).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 2}))
            .await
            .unwrap();
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        state
            .insert_block(1, "0xpartial", &genesis_block_hash(), 10, 0)
            .await
            .unwrap();
        state
            .validator_stake_apply("nusa1alice", 1, 1)
            .await
            .unwrap();
        // Pending ops persist outside the ambient block transaction (C4-3),
        // so rollback must NOT wipe a pending op admitted concurrently.
        let o = op(3);
        state.persist_pending_op(&o).await.unwrap();
        // Snapshot/restore refuse inside the ambient tx.
        assert!(state.snapshot_state().await.is_err());
        state.rollback_ambient_tx().await.unwrap();
        assert!(!state.ambient_tx_active());
        assert_eq!(state.get_balance("nusa1alice").await, Some(1000));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(serde_json::json!({"v": 1}))
        );
        assert!(!state.auth_nonce_claimed("nusa1alice", 7).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert!(state.list_validator_stakes().await.unwrap().is_empty());
        assert_eq!(state.load_pending_ops().await.unwrap().len(), 1);
        state.delete_pending_ops(&[o.id()]).await.unwrap();
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        // Commit: writes persist, including the re-claimed consensus nonce.
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1alice", 900).await;
        state
            .insert_block(1, "0xfull", &genesis_block_hash(), 10, 0)
            .await
            .unwrap();
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(900));
        assert_eq!(state.latest_block().await.unwrap().height, 1);
        // Commit/rollback with no tx active are errors.
        assert!(state.commit_ambient_tx().await.is_err());
        assert!(state.rollback_ambient_tx().await.is_err());
    }

    #[tokio::test]
    async fn internal_transfer_reference_is_replay_deterministic_and_nonce_scoped() {
        let a = WorldState::new_in_memory();
        let b = WorldState::new_in_memory();
        for state in [&a, &b] {
            state.create_account("alice".to_string(), 10).await;
        }
        let first = a.transfer_balance("alice", "bob", 1).await.unwrap();
        assert_eq!(first, b.transfer_balance("alice", "bob", 1).await.unwrap());
        assert_eq!(first, internal_transfer_reference("alice", "bob", 1, 0));
        let second = a.transfer_balance("alice", "bob", 1).await.unwrap();
        assert_ne!(first, second);
        assert_eq!(second, b.transfer_balance("alice", "bob", 1).await.unwrap());
        assert_ne!(
            internal_transfer_reference("a:b", "c", 1, 0),
            internal_transfer_reference("a", "b:c", 1, 0)
        );
    }

    /// Postgres ambient-transaction integration test. Ignored by
    /// default; run against a scratch DB:
    /// NUSA_TEST_DATABASE_URL=postgres://... \
    ///   cargo test pg_ambient_tx -- --ignored --nocapture
    /// Proves: rollback leaves no partial writes, a failed unit
    /// (savepoint) does not poison the block tx, governance serial
    /// ids are deterministic across speculative rollback + re-apply
    /// (sequence reset), and commit persists everything together.
    #[tokio::test]
    #[ignore]
    async fn pg_ambient_tx_atomicity_and_sequence_reset() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        let state = WorldState::new().await;
        state.create_account("nusa1pgtx".to_string(), 5000).await;
        state.set_balance("nusa1pgtx", 5000).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        let tip_before = state.latest_block().await.unwrap().height;

        // Speculative-style tx: mutate everything, insert a
        // governance proposal (serial id), then roll back.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1pgtx", 1).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 2}))
            .await
            .unwrap();
        assert!(state.claim_auth_nonce("nusa1pgtx", 11).await.unwrap());
        let speculative_id: i64 = state
            .with_db_unit(|conn| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        "INSERT INTO governance_proposals \
                         (title, description, proposer, voting_ends_at) \
                         VALUES ('t','d','nusa1pgtx', NOW()) RETURNING id",
                    )
                    .fetch_one(conn)
                    .await
                    .map_err(|e| e.to_string())
                })
            })
            .await
            .unwrap();
        // Failed unit inside the tx must not poison it.
        assert!(state
            .transfer_balance("nusa1pgtx", "nusa1other", 999_999)
            .await
            .is_err());
        let speculative_transfer = state
            .transfer_balance("nusa1pgtx", "nusa1other", 1)
            .await
            .unwrap();
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1pgtx").await, Some(5000));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(serde_json::json!({"v": 1}))
        );
        assert!(!state.auth_nonce_claimed("nusa1pgtx", 11).await.unwrap());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        assert_eq!(state.latest_block().await.unwrap().height, tip_before);

        // Real apply: same proposal insert gets the SAME id as the
        // rolled-back speculative one (sequence reset at tx begin).
        state.begin_ambient_tx().await.unwrap();
        let applied_id: i64 = state
            .with_db_unit(|conn| {
                Box::pin(async move {
                    sqlx::query_scalar(
                        "INSERT INTO governance_proposals \
                         (title, description, proposer, voting_ends_at) \
                         VALUES ('t','d','nusa1pgtx', NOW()) RETURNING id",
                    )
                    .fetch_one(conn)
                    .await
                    .map_err(|e| e.to_string())
                })
            })
            .await
            .unwrap();
        assert_eq!(applied_id, speculative_id);
        let applied_transfer = state
            .transfer_balance("nusa1pgtx", "nusa1other", 1)
            .await
            .unwrap();
        assert_eq!(applied_transfer, speculative_transfer);
        state.set_balance("nusa1pgtx", 4900).await;
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1pgtx").await, Some(4900));

        // This existing integration test runs in the CI scratch database.
        // Compare the optimized native transfer path with the original
        // locked-read/write reference, including receipt error classification,
        // read-your-writes, and savepoint rollback after actual SQL errors.
        pg_native_transfer_fast_path_matches_checked(&state).await;
    }

    async fn pg_native_transfer_fast_path_matches_checked(state: &WorldState) {
        let cases = [
            ("pg-native-a", "pg-native-b", 0, 12, 3),
            ("pg-native-a", "pg-native-b", 0, 12, 3), // replay
            ("pg-native-b", "pg-native-b", 4, 20, 2), // self
            ("pg-native-b", "pg-native-new", 5, 10, 1),
            ("pg-native-new", "pg-native-a", 0, 9, 1), // read own writes
            ("pg-native-a", "pg-native-a", 1, 900, 8),
            ("pg-native-a", "pg-native-absent", 2, 100_000, 0),
            ("pg-native-a", "pg-native-absent", 999, u128::MAX, 1),
            ("pg-native-missing", "pg-native-absent", 0, u128::MAX, 1),
            ("pg-native-a", "pg-native-absent", 2, u128::MAX, 1),
            ("pg-native-a", "pg-native-absent", u64::MAX, 0, 0),
            ("pg-native-max", "pg-native-absent", 0, u128::MAX, 0),
            ("pg-native-over", "pg-native-absent", 0, 0, 0),
            ("pg-native-neg", "pg-native-absent", 0, 0, 0),
            (
                "pg-native-exhausted",
                "pg-native-absent",
                i64::MAX as u64,
                1,
                1,
            ),
            ("pg-native-negseq", "pg-native-absent", 0, 0, 0),
            ("pg-native-nanbalance", "pg-native-absent", 0, 0, 0),
            ("pg-native-nannonce", "pg-native-absent", 0, 0, 0),
            ("pg-native-a", "pg-native-sql-overflow", 2, 1, 0),
            ("pg-native-a", "pg-native-zero", 2, 0, 0),
        ];
        let before = state.module_state_hash().await.unwrap();
        let mut reference = None;
        for fast in [false, true] {
            state.begin_ambient_tx().await.unwrap();
            state
                .with_db_unit(|conn| {
                    Box::pin(async move {
                        // Corrupt/extreme rows are confined to this rollback-only
                        // fixture. The last row triggers a real numeric field
                        // overflow when credited, after the sender debit.
                        sqlx::query(
                            r#"INSERT INTO accounts (address, balance, nonce, sequence) VALUES
                            ('pg-native-a', 1000, 42, 0),
                            ('pg-native-b', 200, 77, 4),
                            ('pg-native-max', 340282366920938463463374607431768211455, 0, 0),
                            ('pg-native-over', 340282366920938463463374607431768211456, 0, 0),
                            ('pg-native-neg', -1, 0, 0),
                            ('pg-native-exhausted', 99, 0, 9223372036854775807),
                            ('pg-native-negseq', 5, 0, -1),
                            ('pg-native-nanbalance', 'NaN', 0, 0),
                            ('pg-native-nannonce', 5, 'NaN', 0),
                            ('pg-native-sql-overflow', repeat('9', 78)::numeric, 0, 0)"#,
                        )
                        .execute(conn)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                    })
                })
                .await
                .unwrap();
            let mut outcomes = Vec::new();
            for (from, to, sequence, amount, fee) in cases {
                let result = if fast {
                    state.apply_nusa_tx(from, to, sequence, amount, fee).await
                } else {
                    state
                        .with_db_unit(move |conn| {
                            Box::pin(apply_nusa_tx_pg_checked(
                                conn,
                                from.to_string(),
                                to.to_string(),
                                sequence,
                                amount,
                                fee,
                            ))
                        })
                        .await
                };
                let rows: Vec<(String, String, String, i64)> = state
                    .with_db_unit(|conn| {
                        Box::pin(async move {
                            sqlx::query_as(
                                r#"SELECT address, balance::text, nonce::text, sequence
                                FROM accounts WHERE address LIKE 'pg-native-%'
                                ORDER BY address"#,
                            )
                            .fetch_all(conn)
                            .await
                            .map_err(|e| e.to_string())
                        })
                    })
                    .await
                    .unwrap();
                outcomes.push((result, rows));
            }
            state.rollback_ambient_tx().await.unwrap();
            assert_eq!(state.module_state_hash().await.unwrap(), before);
            if let Some(checked) = &reference {
                assert_eq!(&outcomes, checked);
            } else {
                // Confirm the intended paths really ran and succeeded/failed
                // before accepting differential equality.
                assert_eq!(
                    outcomes.iter().map(|(r, _)| r.is_ok()).collect::<Vec<_>>(),
                    vec![
                        true, false, true, true, true, true, false, false, false, false, false,
                        true, false, false, false, false, false, false, false, true,
                    ],
                );
                // Failed SQL credit must roll back the debit; the next
                // zero-value transfer creates its recipient at sequence 0.
                let last = &outcomes.last().unwrap().1;
                assert!(last.contains(&(
                    "pg-native-a".to_string(),
                    "986".to_string(),
                    "42".to_string(),
                    3,
                )));
                assert!(last.contains(&(
                    "pg-native-zero".to_string(),
                    "0".to_string(),
                    "0".to_string(),
                    0,
                )));
                reference = Some(outcomes);
            }
        }
    }

    /// Latency comparison, ignored by default. Run against scratch
    /// Postgres with a seeded state size:
    /// NUSA_TEST_DATABASE_URL=... NUSA_BENCH_ACCOUNTS=10000 \
    ///   cargo test pg_apply_latency_benchmark -- --ignored --nocapture
    /// Measures phase 5 snapshot+restore vs phase 6 ambient
    /// begin+rollback, and a 100-op apply under both mechanisms.
    #[tokio::test]
    #[ignore]
    async fn pg_apply_latency_benchmark() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        let state = WorldState::new().await;
        let accounts: usize = std::env::var("NUSA_BENCH_ACCOUNTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000);
        // Seed accounts + receipts + block payloads in bulk.
        let pool = state.pool().unwrap();
        sqlx::query(
            "INSERT INTO accounts (address, balance, nonce, sequence) \
             SELECT 'bench' || g, 1000000, 0, 0 FROM generate_series(1, $1) g \
             ON CONFLICT (address) DO UPDATE SET balance = 1000000",
        )
        .bind(accounts as i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO module_receipts (op_id, height, idx, success, http_status, response) \
             SELECT 'benchop' || g, 1, g, true, 200, '{}'::jsonb FROM generate_series(1, $1) g \
             ON CONFLICT (op_id) DO NOTHING",
        )
        .bind(accounts as i64)
        .execute(&pool)
        .await
        .unwrap();
        for m in [
            "token",
            "dex",
            "lending",
            "stablecoin",
            "bridge",
            "marketplace",
            "rollups",
            "gamefi",
            "oracle",
        ] {
            state
                .save_module_state(m, &serde_json::json!({"blob": "x".repeat(4096)}))
                .await
                .unwrap();
        }
        let bench = |label: &str, started: std::time::Instant| {
            println!(
                "BENCH {} accounts={} elapsed_ms={:.3}",
                label,
                accounts,
                started.elapsed().as_secs_f64() * 1000.0
            );
        };
        // Phase 5: snapshot + restore (speculative rollback cost).
        let t = std::time::Instant::now();
        let snap = state.snapshot_state().await.unwrap();
        bench("phase5_snapshot", t);
        let t = std::time::Instant::now();
        state.restore_state(&snap).await.unwrap();
        bench("phase5_restore", t);
        // Phase 6: begin + rollback (speculative rollback cost).
        let t = std::time::Instant::now();
        state.begin_ambient_tx().await.unwrap();
        state.rollback_ambient_tx().await.unwrap();
        bench("phase6_begin_rollback", t);
        // 100 balance-moving ops inside one ambient tx + commit.
        let t = std::time::Instant::now();
        state.begin_ambient_tx().await.unwrap();
        for i in 1..=100 {
            state
                .transfer_balance(&format!("bench{}", i), "bench_sink", 1)
                .await
                .unwrap();
        }
        state.commit_ambient_tx().await.unwrap();
        bench("phase6_apply_100_ops_commit", t);
        // Same 100 ops under phase 5 snapshot protection (success
        // path: snapshot taken, ops autocommit, no restore).
        let t = std::time::Instant::now();
        let _snap = state.snapshot_state().await.unwrap();
        for i in 101..=200 {
            state
                .transfer_balance(&format!("bench{}", i), "bench_sink", 1)
                .await
                .unwrap();
        }
        bench("phase5_apply_100_ops_snapshot_only", t);
        // Speculative 100 ops phase 6 (begin+ops+rollback).
        let t = std::time::Instant::now();
        state.begin_ambient_tx().await.unwrap();
        for i in 201..=300 {
            state
                .transfer_balance(&format!("bench{}", i), "bench_sink", 1)
                .await
                .unwrap();
        }
        state.rollback_ambient_tx().await.unwrap();
        bench("phase6_speculative_100_ops_rollback", t);
        // Speculative 100 ops phase 5 (snapshot+ops+restore).
        let t = std::time::Instant::now();
        let snap = state.snapshot_state().await.unwrap();
        for i in 201..=300 {
            state
                .transfer_balance(&format!("bench{}", i), "bench_sink", 1)
                .await
                .unwrap();
        }
        state.restore_state(&snap).await.unwrap();
        bench("phase5_speculative_100_ops_restore", t);
    }

    /// Postgres snapshot/restore integration test. Ignored by
    /// default; run against a scratch DB:
    /// NUSA_TEST_DATABASE_URL=postgres://... cargo test --lib \
    ///   pg_snapshot_restore -- --ignored
    #[tokio::test]
    #[ignore]
    async fn pg_snapshot_restore_round_trip() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        let state = WorldState::new().await;
        state.create_account("nusa1pgtest".to_string(), 5000).await;
        state.set_balance("nusa1pgtest", 5000).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        let snap = state.snapshot_state().await.unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        state.set_balance("nusa1pgtest", 4000).await;
        state
            .save_module_state("token", &serde_json::json!({"v": 2}))
            .await
            .unwrap();
        assert!(state.claim_auth_nonce("nusa1pgtest", 3).await.unwrap());
        state
            .validator_stake_apply("nusa1pgtest", 100, 1)
            .await
            .unwrap();
        let o = op(9);
        state.persist_pending_op(&o).await.unwrap();
        state.restore_state(&snap).await.unwrap();
        assert_eq!(state.get_balance("nusa1pgtest").await, Some(5000));
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(serde_json::json!({"v": 1}))
        );
        assert!(!state.auth_nonce_claimed("nusa1pgtest", 3).await.unwrap());
        assert!(state
            .get_validator_stake("nusa1pgtest")
            .await
            .unwrap()
            .is_none());
        assert!(state
            .load_pending_ops()
            .await
            .unwrap()
            .iter()
            .all(|p| p.id() != o.id()));
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);

        // Exercise nonce-aware dirty tracking against the complete PG scan.
        let signer = format!("nusa1pgnonce{}", std::process::id());
        assert!(state
            .claim_local_auth_nonce(&signer, u64::MAX)
            .await
            .unwrap());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        assert!(!state.auth_nonce_claimed(&signer, u64::MAX).await.unwrap());
        assert!(state.claim_auth_nonce(&signer, u64::MAX).await.unwrap());
        let changed = state.module_state_hash().await.unwrap();
        assert_ne!(changed, hash_before);
        let entries = state.state_merkle_entries().await.unwrap();
        let full = super::super::merkle::IncrementalTree::build(&entries);
        assert_eq!(changed, format!("0x{}", full.root_hex()));
        let genesis_before = state.try_get_block(0).await.unwrap().unwrap();
        let exported = state.export_state_snapshot(Vec::new()).await.unwrap();
        assert!(exported.auth_nonces.contains(&(signer.clone(), u64::MAX)));
        assert_eq!(
            state.import_state_snapshot(&exported).await.unwrap(),
            changed
        );
        let genesis_after = state.try_get_block(0).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(genesis_before).unwrap(),
            serde_json::to_value(genesis_after).unwrap()
        );
        assert!(state.ensure_genesis_block().await.is_ok());
        assert!(!state
            .claim_local_auth_nonce(&signer, u64::MAX)
            .await
            .unwrap());
        assert!(state.auth_nonce_claimed(&signer, u64::MAX).await.unwrap());
        state.restore_state(&snap).await.unwrap();
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
    }

    /// Batch 12B: Postgres integration for the batch-11 helpers
    /// (gate-4 supply counters, snapshot MAC) whose PG paths had
    /// only in-memory coverage. Ignored by default; run against a
    /// scratch DB (CI: boot-test-postgres job via
    /// `scripts/boot_test_postgres.py --pg-integration-tests`):
    ///   NUSA_TEST_DATABASE_URL=postgres://... \
    ///     cargo test pg_batch11_supply_and_snapshot_mac -- --ignored --nocapture
    ///
    /// Proves against real Postgres: `mint_with_cap` /
    /// `apply_genesis_allocation` counters persist in
    /// `module_state` across a restart (fresh `WorldState`, new
    /// pool + cache), genesis re-application after restart is a
    /// no-op (no double-count/re-credit), `total_account_balances`
    /// PG SUM tracks the mint exactly, tampered persisted
    /// tokenomics fail closed on load, and snapshot export signs
    /// with `NUSA_SNAPSHOT_MAC_KEY`, tampered import is rejected
    /// before any mutation, and a valid signed snapshot imports
    /// back with supply counters intact.
    ///
    /// Delta-based + unique addresses so it also passes on the
    /// shared scratch DB the boot test already wrote to. Run it
    /// alone (one test per process, as the boot script does): it
    /// sets `NUSA_SNAPSHOT_MAC_KEY` and imports a snapshot, which
    /// replaces replicated tables with the exported contents.
    /// Contract registry is file-backed, not PG — its restart
    /// persistence is covered by normal tests in
    /// `core::contract` (`deployed_contracts_and_abi_survive_restart_via_file_store`).
    #[tokio::test]
    #[ignore]
    async fn pg_batch11_supply_and_snapshot_mac_restart() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        // 32-byte hex test key (not a secret; scratch DB only).
        std::env::set_var(
            SNAPSHOT_MAC_KEY_ENV,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        let uniq = format!(
            "{}{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mint_addr = format!("nusa1pgb12mint{}", uniq);
        let genesis_addr = format!("nusa1pgb12gen{}", uniq);

        let state = WorldState::new().await;
        assert!(state.is_postgres());
        // The boot-test database already has finalized blocks. A fresh
        // scratch DB can still run this test directly at genesis.
        state.initialize_genesis_system_accounts().await.unwrap();
        let tok0 = state.load_tokenomics_state().await.unwrap();
        let sum0 = state.total_account_balances().await.unwrap();
        state.initialize_genesis_system_accounts().await.unwrap();
        assert_eq!(state.total_account_balances().await.unwrap(), sum0);
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok0);

        if state.try_latest_block().await.unwrap().unwrap().height > 0 {
            // Simulate a missing bucket in a real PG transaction without
            // ever committing the deletion to the scratch database.
            let _execution = super::super::module_log::execution_guard().await;
            let tx = state.begin_ambient_tx_guard().await.unwrap();
            sqlx::query("DELETE FROM accounts WHERE address = $1")
                .bind(FOUNDER_VESTING_ACCOUNT)
                .exec_on(&state)
                .await
                .unwrap();
            let err = state
                .initialize_genesis_system_accounts_in_tx()
                .await
                .unwrap_err();
            assert!(err.contains("refusing re-credit"));
            assert_eq!(
                state
                    .try_get_balance(FOUNDER_VESTING_ACCOUNT)
                    .await
                    .unwrap(),
                None
            );
            tx.rollback().await.unwrap();
            assert_eq!(state.total_account_balances().await.unwrap(), sum0);
        }

        // A real PG statement failure must not leave the write half of
        // a row delta committed. PostgreSQL text rejects embedded NUL.
        // Unique scratch keys are removed after the check.
        let delta_key = format!("pg-delta-write-{uniq}");
        let remove_key = format!("pg-delta-remove-{uniq}");
        state
            .save_module_state(&delta_key, &serde_json::json!(1))
            .await
            .unwrap();
        state
            .save_module_state(&remove_key, &serde_json::json!(2))
            .await
            .unwrap();
        let delta = [(delta_key.clone(), serde_json::json!(3))];
        let invalid_deletes = [remove_key.clone(), "invalid\0key".to_string()];
        assert!(state
            .apply_module_state_delta(&delta, &invalid_deletes)
            .await
            .is_err());
        assert_eq!(
            state.load_module_state(&delta_key).await.unwrap(),
            Some(serde_json::json!(1))
        );
        assert_eq!(
            state.load_module_state(&remove_key).await.unwrap(),
            Some(serde_json::json!(2))
        );
        state
            .apply_module_state_delta(&delta, std::slice::from_ref(&remove_key))
            .await
            .unwrap();
        assert_eq!(
            state.load_module_state(&delta_key).await.unwrap(),
            Some(serde_json::json!(3))
        );
        assert_eq!(state.load_module_state(&remove_key).await.unwrap(), None);
        state.delete_module_state(&delta_key).await.unwrap();

        // Accounted mint: counted once, credited once, PG SUM moves
        // by exactly the minted amount.
        state
            .mint_with_cap(&mint_addr, 123_456, "pg-batch12b-test")
            .await
            .unwrap();
        assert_eq!(state.get_balance(&mint_addr).await, Some(123_456));
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            tok0.total_minted + 123_456
        );
        assert_eq!(
            state.total_account_balances().await.unwrap(),
            sum0 + 123_456
        );

        // Genesis allocation: credited + marker persisted.
        assert_eq!(
            state
                .apply_genesis_allocation(&genesis_addr, 77_000)
                .await
                .unwrap(),
            "credited"
        );
        assert_eq!(state.get_balance(&genesis_addr).await, Some(77_000));
        let tok1 = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok1.total_minted, tok0.total_minted + 123_456 + 77_000);
        assert_eq!(tok1.genesis_allocations.get(&genesis_addr), Some(&77_000));
        drop(state);

        // Restart: fresh pool/cache against the same database.
        // Counters and balances must come from Postgres, and
        // genesis re-application must be a no-op.
        let state = WorldState::new().await;
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok1);
        assert_eq!(state.get_balance(&mint_addr).await, Some(123_456));
        assert_eq!(state.get_balance(&genesis_addr).await, Some(77_000));
        assert_eq!(
            state
                .apply_genesis_allocation(&genesis_addr, 77_000)
                .await
                .unwrap(),
            "already-counted"
        );
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok1);
        assert_eq!(state.get_balance(&genesis_addr).await, Some(77_000));

        // Tokenomics is persisted as per-entity rows. Tamper with the
        // actual persisted counter row (bypassing the validated tokenomics
        // writer), then restore it before asserting on the load result.
        use crate::core::module_rows;
        assert!(
            state
                .load_module_state(TOKENOMICS_STATE_KEY)
                .await
                .unwrap()
                .is_none(),
            "legacy tokenomics blob must have been migrated"
        );
        let original = module_rows::load_module_snapshot(&state, TOKENOMICS_STATE_KEY)
            .await
            .unwrap()
            .expect("tokenomics rows persisted by mint/genesis above");
        let original_rows = module_rows::decompose(TOKENOMICS_STATE_KEY, &original).unwrap();
        let mut tampered = original.clone();
        tampered["total_minted"] = serde_json::Value::String((MAX_SUPPLY + 1).to_string());
        let tampered_rows = module_rows::decompose(TOKENOMICS_STATE_KEY, &tampered).unwrap();
        let changed: Vec<_> = tampered_rows
            .iter()
            .filter(|(key, value)| original_rows.get(*key) != Some(*value))
            .collect();
        assert_eq!(changed.len(), 1, "only the counter row should change");
        let (key, value) = changed[0];
        let persisted = state
            .load_module_state(key)
            .await
            .unwrap()
            .expect("counter row must physically exist");
        assert_eq!(Some(&persisted), original_rows.get(key));
        state.save_module_state(key, value).await.unwrap();
        let load_result = state.load_tokenomics_state().await;
        state.save_module_state(key, &persisted).await.unwrap();
        let err = load_result.expect_err("over-cap persisted total_minted must fail closed");
        assert!(err.contains("supply invariant"), "unexpected: {}", err);
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok1);

        // Snapshot MAC over the PG export path: signed on export,
        // verifies, tampering is rejected on import before any
        // mutation, valid snapshot imports with counters intact.
        let snap = state.export_state_snapshot(Vec::new()).await.unwrap();
        assert_eq!(snap.snapshot_mac.len(), 64, "export must be MAC-signed");
        snap.verify_snapshot_mac().unwrap();
        let mut bad = snap.clone();
        let victim = bad
            .accounts
            .iter_mut()
            .find(|a| a.address == mint_addr)
            .expect("mint account in exported snapshot");
        victim.balance = "999999999".to_string();
        assert!(bad.verify_snapshot_mac().is_err());
        let import_err = state
            .import_state_snapshot(&bad)
            .await
            .expect_err("tampered snapshot import must be rejected");
        assert!(
            import_err.contains("snapshot_mac"),
            "unexpected: {}",
            import_err
        );
        assert_eq!(state.get_balance(&mint_addr).await, Some(123_456));
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok1);

        state.import_state_snapshot(&snap).await.unwrap();
        assert_eq!(state.get_balance(&mint_addr).await, Some(123_456));
        assert_eq!(state.get_balance(&genesis_addr).await, Some(77_000));
        assert_eq!(state.load_tokenomics_state().await.unwrap(), tok1);

        std::env::remove_var(SNAPSHOT_MAC_KEY_ENV);
    }

    #[tokio::test]
    async fn pending_ops_survive_speculative_rollback_and_reject_nul() {
        let state = WorldState::new_in_memory();
        let o_valid = op(10);
        let mut o_nul = op(11);
        o_nul.body = "{\"note\":\"bad\\u0000\"}".to_string();

        // NUL characters must be rejected before touching storage.
        let err = state.persist_pending_op(&o_nul).await.unwrap_err();
        assert!(err.contains("NUL"), "unexpected error: {}", err);

        // Pending op admitted during an active ambient tx survives rollback.
        let guard = state.begin_ambient_tx_guard().await.unwrap();
        state.set_balance("nusa1temp", 999).await;
        assert!(state.persist_pending_op(&o_valid).await.unwrap());
        guard.rollback().await.unwrap();

        assert_eq!(state.get_balance("nusa1temp").await, None);
        let loaded = state.load_pending_ops().await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id(), o_valid.id());
    }

    #[tokio::test]
    async fn ambient_tx_guard_cleans_up_on_drop_and_panic() {
        let state = WorldState::new_in_memory();
        state.set_balance("nusa1alice", 500).await;

        // Dropping guard without commit/rollback rolls back and clears active flag.
        {
            let _guard = state.begin_ambient_tx_guard().await.unwrap();
            assert!(state.ambient_tx_active());
            state.set_balance("nusa1alice", 1).await;
        }
        assert!(!state.ambient_tx_active());
        assert_eq!(state.get_balance("nusa1alice").await, Some(500));

        // Subsequent ambient tx works cleanly (node is not wedged).
        let state_for_panic = state.clone();
        let res = tokio::spawn(async move {
            let _guard = state_for_panic.begin_ambient_tx_guard().await.unwrap();
            state_for_panic.set_balance("nusa1alice", 42).await;
            panic!("simulated handler panic inside ambient tx");
        })
        .await;
        assert!(res.is_err());
        assert!(!state.ambient_tx_active());
        assert_eq!(state.get_balance("nusa1alice").await, Some(500));

        let guard2 = state.begin_ambient_tx_guard().await.unwrap();
        state.set_balance("nusa1alice", 750).await;
        guard2.commit().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(750));
    }
}

#[cfg(test)]
mod phase6_state_tests {
    use super::*;

    #[tokio::test]
    async fn unsuspend_cooldown_min_stake_and_unstake_lock() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1val".to_string(), 10_000).await;
        state
            .validator_stake_apply("nusa1val", 4_000, 1)
            .await
            .unwrap();
        // Unsuspend while active: rejected.
        assert!(state
            .validator_unsuspend_apply("nusa1val", 10, 100, 1_000)
            .await
            .is_err());
        // Slash 50% at height 20: suspended_at_height recorded.
        let (slashed, remaining) = state
            .validator_slash_apply("nusa1val", 50, 20, "0xev1")
            .await
            .unwrap();
        assert_eq!((slashed, remaining), (2_000, 2_000));
        let stake = state
            .get_validator_stake("nusa1val")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "suspended");
        assert_eq!(stake.suspended_at_height, Some(20));
        // Unstake while suspended: locked.
        let err = state
            .validator_unstake_apply("nusa1val", 100, 21, 10)
            .await
            .unwrap_err();
        assert!(err.contains("suspended"), "unexpected: {}", err);
        // Cooldown not passed (20 + 100 > 119).
        let err = state
            .validator_unsuspend_apply("nusa1val", 119, 100, 1_000)
            .await
            .unwrap_err();
        assert!(err.contains("cooldown"), "unexpected: {}", err);
        // Cooldown passed but stake below minimum.
        let err = state
            .validator_unsuspend_apply("nusa1val", 120, 100, 3_000)
            .await
            .unwrap_err();
        assert!(err.contains("below minimum"), "unexpected: {}", err);
        // Top up while suspended (stays suspended), then unsuspend.
        state
            .validator_stake_apply("nusa1val", 1_500, 121)
            .await
            .unwrap();
        let stake = state
            .get_validator_stake("nusa1val")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "suspended");
        assert_eq!(stake.suspended_at_height, Some(20));
        let (stake_amount, suspended_at) = state
            .validator_unsuspend_apply("nusa1val", 122, 100, 3_000)
            .await
            .unwrap();
        assert_eq!((stake_amount, suspended_at), (3_500, 20));
        let stake = state
            .get_validator_stake("nusa1val")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stake.status, "active");
        assert_eq!(stake.suspended_at_height, None);
        // Unstake works again after unsuspend.
        state
            .validator_unstake_apply("nusa1val", 500, 123, 10)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn epoch_weights_snapshot_round_trip() {
        let state = WorldState::new_in_memory();
        assert!(state.load_validator_epoch(1).await.unwrap().is_none());
        let weights: HashMap<String, u128> = HashMap::from([
            ("nusa1a".to_string(), 60u128),
            ("nusa1b".to_string(), 20u128),
            ("nusa1c".to_string(), 20u128),
        ]);
        state
            .save_validator_epoch(
                1,
                &[
                    "nusa1a".to_string(),
                    "nusa1b".to_string(),
                    "nusa1c".to_string(),
                ],
                &weights,
                &["nusa1z".to_string()],
                100,
            )
            .await
            .unwrap();
        let record = state.load_validator_epoch(1).await.unwrap().unwrap();
        assert_eq!(record.epoch, 1);
        assert_eq!(record.validators.len(), 3);
        assert_eq!(record.weights, weights);
        assert_eq!(record.suspended, vec!["nusa1z".to_string()]);
        assert_eq!(record.effective_height, 100);
        // Weights JSON codec: decimal strings, legacy '{}' empty.
        let encoded = epoch_weights_json(&weights, &record.suspended);
        assert_eq!(encoded["weights"]["nusa1a"], "60");
        let (decoded, suspended) = parse_epoch_weights_json(&encoded).unwrap();
        assert_eq!(decoded, weights);
        assert_eq!(suspended, record.suspended);
        let (empty, none) = parse_epoch_weights_json(&serde_json::json!({})).unwrap();
        assert!(empty.is_empty() && none.is_empty());
    }

    #[tokio::test]
    async fn c1_2_consensus_wal_persists_outside_speculative_rollback() {
        let state = WorldState::new_in_memory();
        let wal = serde_json::json!({
            "height": 5,
            "round": 2,
            "sent_prevote_for": "0xblockA"
        });
        state.begin_ambient_tx().await.unwrap();
        state
            .save_consensus_wal("node-1", 5, 2, &wal)
            .await
            .unwrap();
        state.rollback_ambient_tx().await.unwrap();
        let loaded = state.load_consensus_wal("node-1").await.unwrap().unwrap();
        assert_eq!(loaded, wal);
    }

    #[tokio::test]
    async fn c1_8_slashing_also_slashes_active_unbonding_entries() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1val".to_string(), 10_000).await;
        state
            .validator_stake_apply("nusa1val", 5_000, 1)
            .await
            .unwrap();
        // Validator unstakes 2_000 at h=5 (unbonding release at h=205); 3_000 remains active.
        state
            .validator_unstake_apply("nusa1val", 2_000, 5, 200)
            .await
            .unwrap();
        // Slashed 50% at h=10: must slash 50% of 3_000 (1_500) AND 50% of unbonding 2_000 (1_000) = 2_500!
        let (slashed, remaining_stake) = state
            .validator_slash_apply("nusa1val", 50, 10, "0xev-unbond")
            .await
            .unwrap();
        assert_eq!(slashed, 2_500);
        assert_eq!(remaining_stake, 1_500);
        assert_eq!(state.get_balance("system:treasury").await, Some(2_500));

        let unbonding = state.list_unbonding().await.unwrap();
        assert_eq!(unbonding.len(), 1);
        assert_eq!(unbonding[0].amount, 1_000);
        assert!(unbonding[0].slashed);

        // Maturity only releases post-slash remainder (1_000), not original 2_000.
        let released = state.process_unbonding(205).await.unwrap();
        assert_eq!(released, vec![("nusa1val".to_string(), 1_000)]);
        assert_eq!(state.get_balance("nusa1val").await, Some(6_000));
    }

    #[tokio::test]
    async fn batch_insert_transactions_and_receipts_1000_entries() {
        let state = WorldState::new_in_memory();
        let mut txs = Vec::with_capacity(1_000);
        let mut receipts = Vec::with_capacity(1_000);
        for i in 0..1_000u64 {
            let mut tx = crate::core::NusaTxV1 {
                version: 1,
                from: "nusa1sender".to_string(),
                to: "nusa1recip".to_string(),
                amount: 100 + i as u128,
                fee: 1,
                sequence: i,
                memo: Vec::new(),
                chain_id: crate::core::nusa_tx::NUSA_CHAIN_ID,
                pubkey: [0u8; 32],
                signature: [0u8; 64],
                pq_pubkey: None,
                pq_signature: None,
                eth_tx_type: None,
                eth_gas_limit: None,
                eth_gas_price: None,
                eth_max_priority_fee_per_gas: None,
                eth_max_fee_per_gas: None,
                secp256k1_signature: None,
                eth_data: Vec::new(),
                eth_create: false,
                eth_access_list: Vec::new(),
                hash: format!("0xtx{:04}", i),
            };
            tx.hash = format!("0xtx{:04}", i);
            receipts.push(crate::core::NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: 1,
                status: true,
                error: None,
                ts: 1_700_000_001,
                fee_charged: false,
            });
            txs.push(tx);
        }
        state.insert_transactions(1, &txs, &receipts).await.unwrap();
        // Idempotent re-insert of existing hashes must succeed without duplicating.
        state
            .insert_transactions(1, &txs[..10], &receipts[..10])
            .await
            .unwrap();
        assert_eq!(state.get_tx("0xtx0000").await.unwrap().amount, "100");
        assert_eq!(state.get_tx("0xtx0999").await.unwrap().amount, "1099");

        let mod_receipts: Vec<crate::core::module_log::ModuleReceipt> = (0..250usize)
            .map(|idx| crate::core::module_log::ModuleReceipt {
                op_id: format!("0xop{:03}", idx),
                height: 1,
                index: idx,
                success: true,
                http_status: 200,
                response: serde_json::json!({"ok": idx}),
            })
            .collect();
        state.persist_receipts(&[], &mod_receipts).await.unwrap();
        assert!(state.load_receipt("0xop000").await.unwrap().is_some());
        assert!(state.load_receipt("0xop249").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn liveness_auto_jail_preserves_stake_and_unjail_respects_cooldown() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1v1".to_string(), 10_000).await;
        state.create_account("nusa1v2".to_string(), 10_000).await;
        state
            .validator_stake_apply("nusa1v1", 5_000, 1)
            .await
            .unwrap();
        state
            .validator_stake_apply("nusa1v2", 5_000, 1)
            .await
            .unwrap();

        let active = vec!["nusa1v1".to_string(), "nusa1v2".to_string()];
        // Over a 4-block window (max missed 50% => >2 missed jails):
        // v1 signs all 4 blocks; v2 signs 1 and misses 3 (75% missed > 50%).
        for h in 2..=5u64 {
            let mut signers = HashSet::new();
            signers.insert("nusa1v1".to_string());
            if h == 2 {
                signers.insert("nusa1v2".to_string());
            }
            let jailed = state
                .record_block_liveness(&active, &signers, h, 4, 50)
                .await
                .unwrap();
            if h < 5 {
                assert!(jailed.is_empty());
            } else {
                assert_eq!(jailed, vec!["nusa1v2".to_string()]);
            }
        }

        let v2 = state.get_validator_stake("nusa1v2").await.unwrap().unwrap();
        assert!(v2.jailed);
        assert_eq!(v2.jailed_at_height, Some(5));
        assert_eq!(
            v2.stake, 5_000,
            "jailing must not confiscate validator stake"
        );
        assert!(
            !state
                .get_validator_stake("nusa1v1")
                .await
                .unwrap()
                .unwrap()
                .jailed
        );

        // Unjail before cooldown (5 + 10 = 15) fails; at 15 succeeds.
        assert!(state
            .validator_unjail_apply("nusa1v2", 14, 10, 1_000)
            .await
            .is_err());
        let (stake, jailed_at) = state
            .validator_unjail_apply("nusa1v2", 15, 10, 1_000)
            .await
            .unwrap();
        assert_eq!(stake, 5_000);
        assert_eq!(jailed_at, 5);
        assert!(
            !state
                .get_validator_stake("nusa1v2")
                .await
                .unwrap()
                .unwrap()
                .jailed
        );
    }

    #[tokio::test]
    async fn fast_sync_snapshot_roundtrip_and_tamper_rejection() {
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 9_000).await;
        src.validator_stake_apply("nusa1alice", 2_000, 1)
            .await
            .unwrap();
        src.save_module_state("token", &serde_json::json!({"supply": "123"}))
            .await
            .unwrap();
        let tip = src.latest_block().await.unwrap();
        src.insert_block(1, "0xblk1", &tip.hash, 1_700_000_001, 2)
            .await
            .unwrap();

        let snap = src.export_state_snapshot(vec![]).await.unwrap();
        assert_eq!(snap.height, 1);
        assert_eq!(snap.block_hash, "0xblk1");

        let dst = WorldState::new_in_memory();
        let imported_hash = dst.import_state_snapshot(&snap).await.unwrap();
        assert_eq!(imported_hash, snap.module_state_hash_post);
        assert_eq!(dst.get_balance("nusa1alice").await, Some(7_000));
        assert_eq!(dst.latest_block().await.unwrap().height, 1);
        assert_eq!(
            dst.load_module_state("token").await.unwrap(),
            Some(serde_json::json!({"supply": "123"}))
        );

        // Tampered module_state_hash_post must fail and roll back dst cleanly.
        let dst2 = WorldState::new_in_memory();
        dst2.create_account("nusa1original".to_string(), 555).await;
        let mut tampered = snap.clone();
        tampered.accounts[0].balance = "999999999".to_string();
        assert!(dst2.import_state_snapshot(&tampered).await.is_err());
        assert_eq!(dst2.get_balance("nusa1original").await, Some(555));
        assert!(dst2.get_balance("nusa1alice").await.is_none());
    }

    #[tokio::test]
    async fn snapshot_mac_valid_tamper_and_wrong_key() {
        // RFC 4231 test case 1 sanity for the manual HMAC.
        assert_eq!(
            hex::encode(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 9_000).await;
        let tip = src.latest_block().await.unwrap();
        src.insert_block(1, "0xblk1", &tip.hash, 1_700_000_001, 2)
            .await
            .unwrap();
        let mut snap = src.export_state_snapshot(vec![]).await.unwrap();
        let key = b"batch11-test-mac-key-0123456789";
        snap.sign_snapshot_mac_with_key(key).unwrap();
        assert_eq!(snap.snapshot_mac.len(), 64);
        // Valid MAC passes, incl. after a JSON wire round-trip.
        snap.verify_snapshot_mac_with_key(key).unwrap();
        let wire: ExportedStateSnapshot =
            serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        wire.verify_snapshot_mac_with_key(key).unwrap();
        // Flip one byte of the payload (balance digit) -> rejected.
        let mut tampered = snap.clone();
        let mut bal = tampered.accounts[0].balance.clone().into_bytes();
        bal[0] ^= 1;
        tampered.accounts[0].balance = String::from_utf8(bal).unwrap();
        assert!(tampered.verify_snapshot_mac_with_key(key).is_err());
        // Flip a MAC hex digit -> rejected.
        let mut bad_mac = snap.clone();
        let mut mac = bad_mac.snapshot_mac.clone().into_bytes();
        mac[0] = if mac[0] == b'a' { b'b' } else { b'a' };
        bad_mac.snapshot_mac = String::from_utf8(mac).unwrap();
        assert!(bad_mac.verify_snapshot_mac_with_key(key).is_err());
        // Wrong key -> rejected; unsigned -> rejected when key set.
        assert!(snap
            .verify_snapshot_mac_with_key(b"wrong-key-wrong-key-wrong-key!")
            .is_err());
        let mut unsigned = snap.clone();
        unsigned.snapshot_mac.clear();
        assert!(unsigned.verify_snapshot_mac_with_key(key).is_err());
    }

    #[tokio::test]
    async fn snapshot_mac_production_fail_closed_dev_warns() {
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 100).await;
        let mut snap = src.export_state_snapshot(vec![]).await.unwrap();
        let lookup = |pairs: Vec<(&'static str, &'static str)>| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        // Production variants without a key: export+import refuse.
        for prod in [
            vec![("NUSA_NETWORK", "mainnet")],
            vec![("NUSA_NETWORK", "testnet")],
            vec![("VALIDATORS", "nusa1val1,nusa1val2")],
            vec![("NUSA_PRODUCTION", "true")],
        ] {
            let get = lookup(prod);
            assert!(snap.clone().apply_snapshot_mac_from(&get).is_err());
            assert!(snap.verify_snapshot_mac_from(&get).is_err());
        }
        // Dev without a key: warn + pass, exported unsigned.
        let dev = lookup(vec![]);
        snap.apply_snapshot_mac_from(&dev).unwrap();
        assert!(snap.snapshot_mac.is_empty());
        snap.verify_snapshot_mac_from(&dev).unwrap();
        // Production with a key: sign + verify pass; tamper fails.
        let prod_key = lookup(vec![
            ("NUSA_NETWORK", "mainnet"),
            (
                SNAPSHOT_MAC_KEY_ENV,
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
        ]);
        snap.apply_snapshot_mac_from(&prod_key).unwrap();
        assert_eq!(snap.snapshot_mac.len(), 64);
        snap.verify_snapshot_mac_from(&prod_key).unwrap();
        let mut tampered = snap.clone();
        tampered.height += 1;
        assert!(tampered.verify_snapshot_mac_from(&prod_key).is_err());
        // Configured-but-weak key is an error even in dev.
        let weak = lookup(vec![(SNAPSHOT_MAC_KEY_ENV, "short")]);
        assert!(snap.clone().apply_snapshot_mac_from(&weak).is_err());
        assert!(snap.verify_snapshot_mac_from(&weak).is_err());
    }

    #[tokio::test]
    async fn tokenomics_halving_reward_split_fee_burn_vesting_and_deploy_tax() {
        assert_eq!(NUSA_DECIMALS, 12);
        assert_eq!(NUSA_UNIT, 1_000_000_000_000);
        assert_eq!(MAX_SUPPLY, 19_000_000 * NUSA_UNIT);

        // Batch 71 halving schedule (option A): 5 ZRAX era 0,
        // halving every 1,400,000 blocks: 5 -> 2.5 -> 1.25.
        assert_eq!(INITIAL_BLOCK_REWARD, 5 * NUSA_UNIT);
        assert_eq!(HALVING_INTERVAL_BLOCKS, 1_400_000);
        assert_eq!(BLOCK_TIME_SECS, 12);
        assert!(!POW_MINING_ENABLED);
        assert_eq!(block_reward_for_height(0), 0);
        assert_eq!(block_reward_for_height(1), 5 * NUSA_UNIT);
        assert_eq!(block_reward_for_height(1_400_000), 5 * NUSA_UNIT);
        assert_eq!(block_reward_for_height(1_600_001), 25 * NUSA_UNIT / 10);
        assert_eq!(block_reward_for_height(2_800_000), 25 * NUSA_UNIT / 10);
        assert_eq!(block_reward_for_height(2_800_001), 125 * NUSA_UNIT / 100);
        assert_eq!(block_reward_for_height(4_200_001), 625 * NUSA_UNIT / 1000);
        // Era 13 ideal is 610,351,562.5 base units/block: the
        // floored-cumulative schedule alternates floor/ceil by
        // 1 unit and the era total is exact (no shift dust).
        let era13_first = 13 * HALVING_INTERVAL_BLOCKS + 1;
        assert_eq!(block_reward_for_height(era13_first), 610_351_562);
        assert_eq!(block_reward_for_height(era13_first + 1), 610_351_563);
        let era13_sum: u128 = (era13_first..era13_first + HALVING_INTERVAL_BLOCKS)
            .map(block_reward_for_height)
            .sum();
        assert_eq!(era13_sum, public_emission_era_total(13));
        // Final era is clean: last block pays the 26-unit sweep,
        // the next height pays 0 forever.
        assert_eq!(LAST_EMISSION_HEIGHT, 88_200_000);
        assert_eq!(
            block_reward_for_height(LAST_EMISSION_HEIGHT),
            FINAL_EMISSION_SWEEP_UNITS
        );
        assert_eq!(block_reward_for_height(LAST_EMISSION_HEIGHT + 1), 0);
        assert_eq!(block_reward_for_height(u64::MAX), 0);

        // Batch 66 locked allocation + batch 71 retune: cap
        // 19M = dev 2M + Founder 1M + public emission 14M.
        // Era 0 emits 5 x 1.4M = 7M; geometric total is
        // exactly 14M, so the cap never truncates a scheduled
        // reward. 98/2 split of 14M = 13.72M / 280k UBI
        // (nominal; per-block 2% floor leaves dust-era UBI
        // shares in the validator share, sum always = reward).
        assert_eq!(DEV_FUND_GENESIS_ALLOCATION, 2_000_000 * NUSA_UNIT);
        assert_eq!(FOUNDER_GENESIS_ALLOCATION, 1_000_000 * NUSA_UNIT);
        assert_eq!(COMMUNITY_AIRDROP_ALLOCATION, 2_000_000 * NUSA_UNIT);
        assert_eq!(GENESIS_ALLOCATION_TOTAL, 5_000_000 * NUSA_UNIT);
        assert_eq!(PUBLIC_EMISSION_ALLOCATION, 14_000_000 * NUSA_UNIT);
        assert_eq!(
            GENESIS_ALLOCATION_TOTAL + PUBLIC_EMISSION_ALLOCATION,
            MAX_SUPPLY
        );
        let mineable = MAX_SUPPLY - GENESIS_ALLOCATION_TOTAL;
        assert_eq!(mineable, PUBLIC_EMISSION_ALLOCATION);
        assert_eq!(mineable * 98 / 100, 13_720_000 * NUSA_UNIT);
        assert_eq!(mineable * 2 / 100, 280_000 * NUSA_UNIT);
        // Exact scheduled total: era totals sum to the 14M
        // public bucket to the base unit, and walking the
        // eras from genesis minted never hits the cap early
        // (no sudden truncation); it lands exactly on
        // MAX_SUPPLY after the final era.
        assert_eq!(public_emission_era_total(0), 7_000_000 * NUSA_UNIT);
        assert_eq!(public_emission_era_total(1), 3_500_000 * NUSA_UNIT);
        assert_eq!(public_emission_era_total(EMISSION_ERAS), 0);
        assert_eq!(
            scheduled_public_emission_total(),
            PUBLIC_EMISSION_ALLOCATION
        );
        let mut minted = GENESIS_ALLOCATION_TOTAL;
        for era in 0..EMISSION_ERAS {
            minted += public_emission_era_total(era);
            assert!(minted <= MAX_SUPPLY, "era {era} over cap");
        }
        assert_eq!(minted, MAX_SUPPLY);
        // Per-block capped reward equals scheduled reward at
        // era boundaries when minted tracks the schedule.
        assert_eq!(
            capped_block_reward(1, GENESIS_ALLOCATION_TOTAL),
            block_reward_for_height(1)
        );
        assert_eq!(
            capped_block_reward(
                LAST_EMISSION_HEIGHT,
                MAX_SUPPLY - FINAL_EMISSION_SWEEP_UNITS
            ),
            FINAL_EMISSION_SWEEP_UNITS
        );

        // Cap at MAX_SUPPLY (defence in depth if a dev-chain
        // faucet/genesis mint ate into the bucket)
        assert_eq!(
            capped_block_reward(1, MAX_SUPPLY - 3 * NUSA_UNIT),
            3 * NUSA_UNIT
        );
        assert_eq!(capped_block_reward(1, MAX_SUPPLY), 0);

        // 98% validator / 2% UBI block reward split (era 0:
        // 5 -> 4.9 validator + 0.1 UBI, exact)
        assert_eq!(
            split_block_reward(5 * NUSA_UNIT),
            (49 * NUSA_UNIT / 10, NUSA_UNIT / 10)
        );
        for h in [1u64, 1_600_001, era13_first, LAST_EMISSION_HEIGHT] {
            let r = block_reward_for_height(h);
            let (v, u) = split_block_reward(r);
            assert_eq!(v + u, r, "split must conserve reward at {h}");
        }

        // Tx fee split: pre-50% (70% validator, 30% UBI, 0% burn) vs post-50% (20% validator, 30% UBI, 50% burn)
        assert_eq!(split_tx_fee(1_000, 1_000_000 * NUSA_UNIT), (700, 300, 0));
        assert_eq!(
            split_tx_fee(1_000, DEFLATION_THRESHOLD_SUPPLY),
            (200, 300, 500)
        );

        // Batch 66 vesting: 6-month cliff (0 releasable), then
        // 24 monthly releases; full at month 30.
        let g = 1_700_000_000i64;
        assert_eq!(vesting_vested_amount(DEV_FUND_GENESIS_ALLOCATION, g, g), 0);
        assert_eq!(
            vesting_vested_amount(DEV_FUND_GENESIS_ALLOCATION, g, g + 6 * VESTING_MONTH_SECS),
            0,
            "cliff end still 0; first release month 7"
        );
        assert_eq!(
            vesting_vested_amount(DEV_FUND_GENESIS_ALLOCATION, g, g + 7 * VESTING_MONTH_SECS),
            DEV_FUND_GENESIS_ALLOCATION / 24
        );
        assert_eq!(
            vesting_vested_amount(FOUNDER_GENESIS_ALLOCATION, g, g + 18 * VESTING_MONTH_SECS),
            FOUNDER_GENESIS_ALLOCATION / 2
        );
        assert_eq!(
            vesting_vested_amount(FOUNDER_GENESIS_ALLOCATION, g, g + 30 * VESTING_MONTH_SECS),
            FOUNDER_GENESIS_ALLOCATION
        );
        assert_eq!(vesting_vested_amount(FOUNDER_GENESIS_ALLOCATION, 0, g), 0);

        // End-to-end WorldState economics + deflation + contract deploy 1% UBI fee
        let state = WorldState::new_in_memory();
        state
            .create_account(DEV_FUND_ACCOUNT.to_string(), DEV_FUND_GENESIS_ALLOCATION)
            .await;
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        state
            .create_account("nusa1deployer".to_string(), 1_000 * NUSA_UNIT)
            .await;

        let r1 = state
            .apply_block_economics(1, 1_700_000_000, "nusa1val1", 10 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(r1.validator_reward, 49 * NUSA_UNIT / 10);
        assert_eq!(r1.ubi_reward, NUSA_UNIT / 10);
        assert_eq!(r1.validator_fees, 7 * NUSA_UNIT);
        assert_eq!(r1.ubi_fees, 3 * NUSA_UNIT);
        assert_eq!(r1.burned_fees, 0);
        assert_eq!(
            state.get_balance("nusa1val1").await,
            Some(119 * NUSA_UNIT / 10)
        );
        assert_eq!(
            state.get_balance(UBI_POOL_ACCOUNT).await,
            Some(31 * NUSA_UNIT / 10)
        );

        // 1% of 100 ZRAX deploy fee goes to UBI pool
        let (ubi_cut, treasury_cut) = state
            .apply_contract_deploy_fee("nusa1deployer", 100 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(ubi_cut, NUSA_UNIT);
        assert_eq!(treasury_cut, 99 * NUSA_UNIT);
        assert_eq!(
            state.get_balance(UBI_POOL_ACCOUNT).await,
            Some(41 * NUSA_UNIT / 10)
        );

        // Trigger deflation threshold (9.5M minted) and verify 50% burn reduces total_supply
        let mut tok = state.load_tokenomics_state().await.unwrap();
        tok.total_minted = DEFLATION_THRESHOLD_SUPPLY;
        state.save_tokenomics_state(&tok).await.unwrap();
        let r2 = state
            .apply_block_economics(2, 1_700_000_010, "nusa1val1", 10 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(r2.validator_fees, 2 * NUSA_UNIT);
        assert_eq!(r2.ubi_fees, 3 * NUSA_UNIT);
        assert_eq!(r2.burned_fees, 5 * NUSA_UNIT);

        let sum = state.supply_summary(1_700_000_010).await.unwrap();
        assert_eq!(sum["deflation_active"], serde_json::json!(true));
        assert_eq!(
            sum["total_burned"],
            serde_json::json!((5 * NUSA_UNIT).to_string())
        );
    }

    #[tokio::test]
    async fn unified_rust_l1_ubi_claim_cooldown_sybil_and_pool_guard() {
        let state = WorldState::new_in_memory();
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;

        // Sybil protection: proof bound to alice cannot be reused by bob.
        state
            .ubi_verify_identity("nusa1alice", "worldid", "wid-proof-001", 1_700_000_000)
            .await
            .unwrap();
        assert!(state
            .ubi_verify_identity("nusa1bob", "worldid", "wid-proof-001", 1_700_000_001)
            .await
            .is_err());

        // Pool empty (< 5 ZRAX): claim rejected safely, pool stays 0.
        assert!(state
            .ubi_claim("nusa1alice", None, None, 1_700_000_010, 1)
            .await
            .is_err());
        assert_eq!(state.get_balance(UBI_POOL_ACCOUNT).await, Some(0));

        // Fund pool with 7 ZRAX: first claim succeeds with 5 ZRAX, 2 ZRAX remains.
        state
            .add_balance(UBI_POOL_ACCOUNT, 7 * NUSA_UNIT)
            .await
            .unwrap();
        let res = state
            .ubi_claim("nusa1alice", None, None, 1_700_000_100, 2)
            .await
            .unwrap();
        assert_eq!(
            res["amount"],
            serde_json::json!((5 * NUSA_UNIT).to_string())
        );
        assert_eq!(
            res["pool_remaining"],
            serde_json::json!((2 * NUSA_UNIT).to_string())
        );
        assert_eq!(state.get_balance("nusa1alice").await, Some(5 * NUSA_UNIT));
        assert_eq!(
            state.get_balance(UBI_POOL_ACCOUNT).await,
            Some(2 * NUSA_UNIT)
        );

        // Second claim within 24h (< 86_400s) rejected by cooldown even if pool topped up.
        state
            .add_balance(UBI_POOL_ACCOUNT, 10 * NUSA_UNIT)
            .await
            .unwrap();
        let err = state
            .ubi_claim("nusa1alice", None, None, 1_700_000_100 + 3_600, 3)
            .await
            .unwrap_err();
        assert!(err.contains("cooldown"), "unexpected: {}", err);

        // After 24h (>= 86_400s), second claim succeeds.
        let res2 = state
            .ubi_claim(
                "nusa1alice",
                None,
                None,
                1_700_000_100 + UBI_COOLDOWN_SECS,
                4,
            )
            .await
            .unwrap();
        assert_eq!(res2["claim_count"], serde_json::json!(2));
        assert_eq!(state.get_balance("nusa1alice").await, Some(10 * NUSA_UNIT));
    }

    #[test]
    fn batch69_ubi_state_invariants_reject_tampered_snapshot() {
        let good = serde_json::json!({
            "v": 1,
            "verified_identities": {
                "nusa1alice": {
                    "provider": "registry", "proof_id": "op-001",
                    "verified_at": 100, "last_claim_ts": 200,
                    "last_claim_height": 5,
                    "total_claimed": (UBI_CLAIM_AMOUNT * 2).to_string(),
                    "claim_count": 2
                }
            },
            "used_proof_ids": {"registry:op-001": "nusa1alice"},
            "total_distributed": (UBI_CLAIM_AMOUNT * 2).to_string(),
            "total_claims": 2
        });
        assert!(UbiState::from_json(&good).is_ok());
        // Proof not bound back to the identity (Sybil reuse).
        let mut bad = good.clone();
        bad["used_proof_ids"] = serde_json::json!({});
        assert!(UbiState::from_json(&bad).is_err());
        // Used proof bound to unknown identity.
        let mut bad = good.clone();
        bad["used_proof_ids"]["registry:op-002"] = serde_json::json!("nusa1mallory");
        assert!(UbiState::from_json(&bad).is_err());
        // Claim history rewritten beyond the dynamic range
        // (batch 72: total must lie in [count*min, count*cap]).
        let mut bad = good.clone();
        bad["verified_identities"]["nusa1alice"]["total_claimed"] =
            serde_json::json!((UBI_CLAIM_AMOUNT * 3).to_string());
        bad["total_distributed"] = serde_json::json!((UBI_CLAIM_AMOUNT * 3).to_string());
        assert!(UbiState::from_json(&bad).is_err());
        // Totals rewritten.
        let mut bad = good.clone();
        bad["total_distributed"] = serde_json::json!("0");
        assert!(UbiState::from_json(&bad).is_err());
        // Unknown provider / system identity.
        let mut bad = good.clone();
        bad["verified_identities"]["nusa1alice"]["provider"] = serde_json::json!("invented");
        assert!(UbiState::from_json(&bad).is_err());
    }

    /// Batch 23: UBI Sybil drain closed by default — an invented
    /// self-supplied proof_id no longer self-verifies; only the
    /// operator-verify path (`ubi_verify_identity`, operator role
    /// at the RPC layer) admits an account. Provider choice
    /// (World ID/Gitcoin/registry) remains pending Zahran; no
    /// external provider is checked in code.
    #[tokio::test]
    async fn batch23_ubi_self_verify_rejected_by_default_operator_path_works() {
        // Resolution rules (pure, no env mutation).
        assert!(
            resolve_ubi_require_operator_verify(None, false),
            "default true"
        );
        assert!(resolve_ubi_require_operator_verify(Some("true"), false));
        assert!(resolve_ubi_require_operator_verify(Some("garbage"), false));
        assert!(
            !resolve_ubi_require_operator_verify(Some("false"), false),
            "dev opt-out"
        );
        assert!(
            resolve_ubi_require_operator_verify(Some("false"), true),
            "production clamps opt-out"
        );

        let state = WorldState::new_in_memory();
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        state
            .add_balance(UBI_POOL_ACCOUNT, 100 * NUSA_UNIT)
            .await
            .unwrap();

        // Invented proof_id, plausible provider label: rejected,
        // pool untouched, account not registered.
        let err = state
            .ubi_claim(
                "nusa1sybil",
                Some("worldid"),
                Some("invented-proof-123456"),
                1_700_000_000,
                1,
            )
            .await
            .unwrap_err();
        assert!(err.contains("operator verification required"), "{err}");
        assert_eq!(state.get_balance("nusa1sybil").await, None);
        assert_eq!(
            state.get_balance(UBI_POOL_ACCOUNT).await,
            Some(100 * NUSA_UNIT)
        );
        let ubi = state.load_ubi_state().await.unwrap();
        assert!(!ubi.verified_identities.contains_key("nusa1sybil"));

        // Operator verify path remains: register, then claim.
        state
            .ubi_verify_identity(
                "nusa1sybil",
                "registry",
                "operator-checked-001",
                1_700_000_010,
            )
            .await
            .unwrap();
        let res = state
            .ubi_claim("nusa1sybil", None, None, 1_700_000_020, 2)
            .await
            .unwrap();
        assert_eq!(
            res["amount"],
            serde_json::json!((5 * NUSA_UNIT).to_string())
        );
        assert_eq!(state.get_balance("nusa1sybil").await, Some(5 * NUSA_UNIT));
    }

    /// Read-only preview uses the active day amount, not a new split.
    #[tokio::test]
    async fn ubi_public_pool_capacity_uses_locked_daily_amount_and_floor() {
        let state = WorldState::new_in_memory();
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        let now = chrono::Utc::now().timestamp();
        state
            .ubi_verify_identity("nusa1a", "registry", "test-a", now)
            .await
            .unwrap();
        state
            .ubi_verify_identity("nusa1b", "registry", "test-b", now)
            .await
            .unwrap();
        state
            .add_balance(UBI_POOL_ACCOUNT, 2 * NUSA_UNIT)
            .await
            .unwrap();
        state.ubi_claim("nusa1a", None, None, now, 1).await.unwrap();
        state
            .add_balance(UBI_POOL_ACCOUNT, 8 * NUSA_UNIT)
            .await
            .unwrap();
        let info = state.ubi_pool_info_at(now).await.unwrap();
        assert_eq!(info["claim_amount_preview"], NUSA_UNIT.to_string());
        assert_eq!(info["claim_amount_locked_today"], true);
        assert_eq!(info["can_fund_claims"], 9);
        let poor = WorldState::new_in_memory();
        poor.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        poor.ubi_verify_identity("nusa1poor", "registry", "test-poor", now)
            .await
            .unwrap();
        poor.add_balance(UBI_POOL_ACCOUNT, UBI_MIN_CLAIM_AMOUNT - 1)
            .await
            .unwrap();
        let low = poor.ubi_pool_info_at(now).await.unwrap();
        assert_eq!(low["can_fund_claims"], 0);
    }

    /// Batch 72: dynamic UBI equal split — more verified
    /// claimants means a smaller (but equal that day) share,
    /// capped at 5, floored at 0.01, pool escrow only.
    #[tokio::test]
    async fn batch72_ubi_dynamic_daily_equal_split() {
        // Pure split math.
        assert_eq!(ubi_daily_amount(720 * NUSA_UNIT, 144), 5 * NUSA_UNIT);
        assert_eq!(ubi_daily_amount(720 * NUSA_UNIT, 720), NUSA_UNIT);
        assert_eq!(
            ubi_daily_amount(720 * NUSA_UNIT, 1000),
            72 * NUSA_UNIT / 100
        );
        assert_eq!(ubi_daily_amount(10_000 * NUSA_UNIT, 10), UBI_CLAIM_AMOUNT);
        assert_eq!(ubi_daily_amount(100, 0), 0);

        let state = WorldState::new_in_memory();
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        // 4 verified claimants, pool 8 ZRAX => 2 each that day.
        for (addr, proof) in [
            ("nusa1a", "op-a"),
            ("nusa1b", "op-b"),
            ("nusa1c", "op-c"),
            ("nusa1d", "op-d"),
        ] {
            state
                .ubi_verify_identity(addr, "registry", proof, 1_700_000_000)
                .await
                .unwrap();
        }
        state
            .add_balance(UBI_POOL_ACCOUNT, 8 * NUSA_UNIT)
            .await
            .unwrap();
        let day0 = 1_700_006_400; // exact UTC day boundary
        for addr in ["nusa1a", "nusa1b", "nusa1c"] {
            let res = state
                .ubi_claim(addr, None, None, day0 + 60, 1)
                .await
                .unwrap();
            assert_eq!(
                res["amount"],
                serde_json::json!((2 * NUSA_UNIT).to_string())
            );
        }
        // Pool top-up mid-day does not change today's amount.
        state
            .add_balance(UBI_POOL_ACCOUNT, 100 * NUSA_UNIT)
            .await
            .unwrap();
        let res = state
            .ubi_claim("nusa1d", None, None, day0 + 120, 2)
            .await
            .unwrap();
        assert_eq!(
            res["amount"],
            serde_json::json!((2 * NUSA_UNIT).to_string())
        );
        // Next day recomputes: pool 100, 4 verified => cap 5.
        let res = state
            .ubi_claim("nusa1a", None, None, day0 + UBI_COOLDOWN_SECS + 60, 3)
            .await
            .unwrap();
        assert_eq!(
            res["amount"],
            serde_json::json!((5 * NUSA_UNIT).to_string())
        );
        // Persisted daily state round-trips and validates.
        let ubi = state.load_ubi_state().await.unwrap();
        assert_eq!(ubi.daily_amount, 5 * NUSA_UNIT);
        assert!(UbiState::from_json(&ubi.to_json()).is_ok());

        // Below-floor day refused, nothing stored/paid.
        let poor = WorldState::new_in_memory();
        poor.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        for i in 0..200 {
            poor.ubi_verify_identity(
                &format!("nusa1u{}", i),
                "registry",
                &format!("op-{}", i),
                1_700_000_000,
            )
            .await
            .unwrap();
        }
        poor.add_balance(UBI_POOL_ACCOUNT, NUSA_UNIT).await.unwrap();
        assert!(poor
            .ubi_claim("nusa1u0", None, None, day0, 1)
            .await
            .is_err());
        assert_eq!(poor.get_balance(UBI_POOL_ACCOUNT).await, Some(NUSA_UNIT));
        assert_eq!(poor.load_ubi_state().await.unwrap().daily_epoch, None);
    }

    /// Batch 23: a deploy fee refunded after a failed deploy
    /// returns both cuts and un-books total_ubi_funded.
    #[tokio::test]
    async fn batch23_deploy_fee_refund_restores_balances_and_bookkeeping() {
        let state = WorldState::new_in_memory();
        state
            .create_account("nusa1deployer".to_string(), 100 * NUSA_UNIT)
            .await;
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        state.create_account(TREASURY_ACCOUNT.to_string(), 0).await;
        let (ubi_cut, treasury_cut) = state
            .apply_contract_deploy_fee("nusa1deployer", 100 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(state.get_balance("nusa1deployer").await, Some(0));
        state
            .refund_contract_deploy_fee("nusa1deployer", ubi_cut, treasury_cut)
            .await
            .unwrap();
        assert_eq!(
            state.get_balance("nusa1deployer").await,
            Some(100 * NUSA_UNIT)
        );
        assert_eq!(state.get_balance(UBI_POOL_ACCOUNT).await, Some(0));
        assert_eq!(state.get_balance(TREASURY_ACCOUNT).await, Some(0));
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_ubi_funded, 0);
    }

    /// Batch 7: account read cache never serves stale balances —
    /// direct mutations, ambient commit, and ambient rollback all
    /// invalidate; reads inside an ambient transaction see
    /// uncommitted effects (cache bypass).
    #[tokio::test]
    async fn account_cache_never_serves_stale_reads() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1cache".to_string(), 1_000).await;
        assert_eq!(state.get_balance("nusa1cache").await, Some(1_000));
        // Second read is a cache hit.
        assert_eq!(state.get_balance("nusa1cache").await, Some(1_000));
        let (hits, _, _, _) = state.account_cache_stats();
        assert!(
            hits >= 1,
            "expected cache hit, stats {:?}",
            state.account_cache_stats()
        );

        // Direct mutation invalidates.
        state.add_balance("nusa1cache", 500).await.unwrap();
        assert_eq!(state.get_balance("nusa1cache").await, Some(1_500));
        state.set_balance("nusa1cache", 42).await;
        assert_eq!(state.get_balance("nusa1cache").await, Some(42));

        // Inside ambient tx: read sees uncommitted write.
        state.begin_ambient_tx().await.unwrap();
        state.add_balance("nusa1cache", 8).await.unwrap();
        assert_eq!(state.get_balance("nusa1cache").await, Some(50));
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1cache").await, Some(42));

        // Commit path: post-commit read reflects the block effect.
        state.begin_ambient_tx().await.unwrap();
        state
            .apply_nusa_tx("nusa1cache", "nusa1other", 0, 10, 1)
            .await
            .unwrap();
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1cache").await, Some(31));
        assert_eq!(state.get_sequence("nusa1cache").await, Some(1));
        assert_eq!(state.get_balance("nusa1other").await, Some(10));
    }
}

/// Gate 4 adversarial supply-invariant tests: every native mint path
/// counted exactly once under MAX_SUPPLY, fail-closed at the cap.
#[cfg(test)]
mod gate4_supply_tests {
    use super::*;

    #[test]
    fn hard_cap_decision_is_exactly_19m_nusa_in_base_units() {
        // Zahran, 21 Dec 2026: cap stays 19,000,000 ZRAX (not 5M).
        assert_eq!(NUSA_UNIT, 10u128.pow(12));
        assert_eq!(MAX_SUPPLY, 19_000_000 * NUSA_UNIT);
        assert_eq!(MAX_SUPPLY, 19_000_000_000_000_000_000u128);
        // Dev-fund genesis is inside the cap, not on top of it.
        assert!(DEV_FUND_GENESIS_ALLOCATION < MAX_SUPPLY);
        // No reward at/above the cap; partial reward exactly to it.
        assert_eq!(capped_block_reward(1, MAX_SUPPLY), 0);
        assert_eq!(capped_block_reward(1, MAX_SUPPLY + 1), 0);
        assert_eq!(capped_block_reward(1, MAX_SUPPLY - 1), 1);
    }

    #[tokio::test]
    async fn genesis_record_guard_refuses_mismatch_or_missing_without_rewriting() {
        let state = WorldState::new_in_memory();
        let expected = genesis_block_hash();
        assert!(state.ensure_genesis_block().await.is_ok());
        assert!(state
            .verify_stored_genesis_record("unrelated-id")
            .await
            .is_err());
        assert_eq!(
            state.try_get_block(0).await.unwrap().unwrap().hash,
            expected
        );
        state
            .insert_block(1, "scratch-tip", &expected, 1, 0)
            .await
            .unwrap();
        // Corruption is injected only into this in-memory disposable fixture.
        let clean = state.try_get_block(0).await.unwrap().unwrap();
        let persisted_tip = state.try_get_block(1).await.unwrap().unwrap();
        for alteration in 0..4 {
            let mut bad = clean.clone();
            match alteration {
                0 => bad.hash = "other-id".into(),
                1 => bad.prev_hash = "other-parent".into(),
                2 => bad.ts = 1,
                _ => bad.tx_count = 1,
            }
            state
                .mem()
                .unwrap()
                .lock()
                .unwrap()
                .blocks
                .replace_all(vec![bad.clone(), persisted_tip.clone()]);
            assert!(state.ensure_genesis_block().await.is_err());
            let retained = state.try_get_block(0).await.unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(retained).unwrap(),
                serde_json::to_value(bad).unwrap()
            );
            assert_eq!(state.try_latest_block().await.unwrap().unwrap().height, 1);
        }
        state
            .mem()
            .unwrap()
            .lock()
            .unwrap()
            .blocks
            .replace_all(vec![persisted_tip]);
        assert!(state
            .ensure_genesis_block()
            .await
            .unwrap_err()
            .contains("missing height-zero"));
        assert!(state.try_get_block(0).await.unwrap().is_none());
        assert_eq!(state.try_latest_block().await.unwrap().unwrap().height, 1);
    }

    #[tokio::test]
    async fn snapshot_pruning_preserves_existing_genesis_identity_anchor() {
        let src = WorldState::new_in_memory();
        src.initialize_genesis_system_accounts().await.unwrap();
        let expected = genesis_block_hash();
        src.insert_block(1, "scratch-checkpoint", &expected, 1, 0)
            .await
            .unwrap();
        let snap = src.export_state_snapshot(Vec::new()).await.unwrap();
        let dst = WorldState::new_in_memory();
        let before = dst.try_get_block(0).await.unwrap().unwrap();
        dst.import_state_snapshot(&snap).await.unwrap();
        let after = dst.try_get_block(0).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(after).unwrap()
        );
        assert_eq!(dst.try_latest_block().await.unwrap().unwrap().height, 1);
        assert_eq!(
            dst.module_state_hash().await.unwrap(),
            snap.module_state_hash_post
        );
        assert!(dst.ensure_genesis_block().await.is_ok());
        assert!(dst
            .verify_stored_genesis_record("unrelated-id")
            .await
            .is_err());
        // A legacy pruned store has no genesis anchor; refuse rather than
        // creating a new row from an unverified configuration.
        let tip = dst.try_latest_block().await.unwrap().unwrap();
        dst.mem()
            .unwrap()
            .lock()
            .unwrap()
            .blocks
            .replace_all(vec![tip]);
        assert!(dst.ensure_genesis_block().await.is_err());
        assert!(dst.import_state_snapshot(&snap).await.is_err());
        assert!(dst.try_get_block(0).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn genesis_system_accounts_restart_never_restore_spent_balances() {
        let state = WorldState::new_in_memory();
        state.initialize_genesis_system_accounts().await.unwrap();
        assert_eq!(
            state.total_account_balances().await.unwrap(),
            GENESIS_ALLOCATION_TOTAL
        );
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            GENESIS_ALLOCATION_TOTAL
        );
        assert_eq!(
            state.try_get_balance("system:ubi-pool").await.unwrap(),
            Some(0)
        );
        state.set_balance(DEV_FUND_ACCOUNT, 0).await;
        let tip = state.try_latest_block().await.unwrap().unwrap();
        state
            .insert_block(1, "test-block-1", &tip.hash, 1, 0)
            .await
            .unwrap();
        state.initialize_genesis_system_accounts().await.unwrap();
        assert_eq!(
            state.try_get_balance(DEV_FUND_ACCOUNT).await.unwrap(),
            Some(0)
        );
        assert_eq!(
            state
                .try_get_balance(FOUNDER_VESTING_ACCOUNT)
                .await
                .unwrap(),
            Some(FOUNDER_GENESIS_ALLOCATION)
        );
    }

    #[tokio::test]
    async fn genesis_system_accounts_missing_after_genesis_refuse_recredit() {
        let state = WorldState::new_in_memory();
        state.initialize_genesis_system_accounts().await.unwrap();
        let tip = state.try_latest_block().await.unwrap().unwrap();
        state
            .insert_block(1, "test-block-1", &tip.hash, 1, 0)
            .await
            .unwrap();
        state
            .mem()
            .unwrap()
            .lock()
            .unwrap()
            .accounts
            .remove(FOUNDER_VESTING_ACCOUNT);
        state.invalidate_account_cache();
        let before = state.total_account_balances().await.unwrap();
        let err = state
            .initialize_genesis_system_accounts()
            .await
            .unwrap_err();
        assert!(err.contains("refusing re-credit"));
        assert!(!state.ambient_tx_active());
        assert_eq!(
            state
                .try_get_balance(FOUNDER_VESTING_ACCOUNT)
                .await
                .unwrap(),
            None
        );
        assert_eq!(state.total_account_balances().await.unwrap(), before);
    }

    #[tokio::test]
    async fn faucet_mint_with_cap_counted_and_rejected_at_cap() {
        let state = WorldState::new_in_memory();
        state
            .mint_with_cap("nusa1faucet", 100, "faucet")
            .await
            .unwrap();
        assert_eq!(state.get_balance("nusa1faucet").await, Some(100));
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, GENESIS_ALLOCATION_TOTAL + 100);

        // Near cap: over-cap mint credits and counts NOTHING.
        let mut tok = tok;
        tok.total_minted = MAX_SUPPLY - 50;
        state.save_tokenomics_state(&tok).await.unwrap();
        let err = state
            .mint_with_cap("nusa1faucet", 51, "faucet")
            .await
            .unwrap_err();
        assert!(err.contains("supply cap"), "unexpected: {}", err);
        assert_eq!(state.get_balance("nusa1faucet").await, Some(100));
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            MAX_SUPPLY - 50
        );

        // Exactly to cap succeeds; one more unit fails closed.
        state
            .mint_with_cap("nusa1faucet", 50, "faucet")
            .await
            .unwrap();
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            MAX_SUPPLY
        );
        assert!(state
            .mint_with_cap("nusa1faucet", 1, "faucet")
            .await
            .is_err());
        assert_eq!(state.get_balance("nusa1faucet").await, Some(150));
    }

    #[tokio::test]
    async fn genesis_over_cap_rejected_restart_no_double_count_legacy_backfilled() {
        let state = WorldState::new_in_memory();
        // Over cap (dev fund already counted): nothing credited/counted.
        let over = MAX_SUPPLY - GENESIS_ALLOCATION_TOTAL + 1;
        assert!(state
            .apply_genesis_allocation("nusa1gen", over)
            .await
            .is_err());
        assert_eq!(state.get_balance("nusa1gen").await, None);
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            GENESIS_ALLOCATION_TOTAL
        );
        // System accounts cannot be genesis-allocated (double-count guard).
        assert!(state
            .apply_genesis_allocation(DEV_FUND_ACCOUNT, 1)
            .await
            .is_err());

        // Normal allocation credited + counted exactly once.
        assert_eq!(
            state
                .apply_genesis_allocation("nusa1gen", 1_000)
                .await
                .unwrap(),
            "credited"
        );
        assert_eq!(state.get_balance("nusa1gen").await, Some(1_000));
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            GENESIS_ALLOCATION_TOTAL + 1_000
        );
        // Restart re-application: no re-credit, no double-count.
        assert_eq!(
            state
                .apply_genesis_allocation("nusa1gen", 1_000)
                .await
                .unwrap(),
            "already-counted"
        );
        assert_eq!(state.get_balance("nusa1gen").await, Some(1_000));
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            GENESIS_ALLOCATION_TOTAL + 1_000
        );
        // Changed spec for a counted address fails closed.
        assert!(state
            .apply_genesis_allocation("nusa1gen", 2_000)
            .await
            .is_err());
        assert_eq!(state.get_balance("nusa1gen").await, Some(1_000));

        // Legacy chain: balance credited unaccounted before gate 4.
        // Backfill counts it once WITHOUT re-crediting.
        state.create_account("nusa1legacy".to_string(), 777).await;
        assert_eq!(
            state
                .apply_genesis_allocation("nusa1legacy", 777)
                .await
                .unwrap(),
            "backfilled"
        );
        assert_eq!(state.get_balance("nusa1legacy").await, Some(777));
        assert_eq!(
            state.load_tokenomics_state().await.unwrap().total_minted,
            GENESIS_ALLOCATION_TOTAL + 1_000 + 777
        );
        assert_eq!(
            state
                .apply_genesis_allocation("nusa1legacy", 777)
                .await
                .unwrap(),
            "already-counted"
        );
    }

    #[tokio::test]
    async fn burn_reduces_supply_and_balances_sum_to_minted_minus_burned() {
        let state = WorldState::new_in_memory();
        state
            .create_account(DEV_FUND_ACCOUNT.to_string(), DEV_FUND_GENESIS_ALLOCATION)
            .await;
        state
            .create_account(
                FOUNDER_VESTING_ACCOUNT.to_string(),
                FOUNDER_GENESIS_ALLOCATION,
            )
            .await;
        state
            .create_account(
                COMMUNITY_AIRDROP_ACCOUNT.to_string(),
                COMMUNITY_AIRDROP_ALLOCATION,
            )
            .await;
        state.create_account(UBI_POOL_ACCOUNT.to_string(), 0).await;
        // Genesis up to exactly the 50% deflation threshold.
        let genesis = DEFLATION_THRESHOLD_SUPPLY - GENESIS_ALLOCATION_TOTAL;
        state
            .apply_genesis_allocation("nusa1alice", genesis)
            .await
            .unwrap();
        // Faucet mint counted too.
        state
            .mint_with_cap("nusa1bob", 5 * NUSA_UNIT, "faucet")
            .await
            .unwrap();

        // Alice pays a 10 ZRAX fee (debited, credited nowhere yet).
        state
            .apply_nusa_tx("nusa1alice", "nusa1bob", 0, 0, 10 * NUSA_UNIT)
            .await
            .unwrap();
        // Block economics: +50 reward minted; fee split 20/30/50 burn.
        let r = state
            .apply_block_economics(1, 1_700_000_000, "nusa1val", 10 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(r.burned_fees, 5 * NUSA_UNIT);
        // Same height again: no double reward, no double burn.
        let r2 = state
            .apply_block_economics(1, 1_700_000_001, "nusa1val", 10 * NUSA_UNIT)
            .await
            .unwrap();
        assert_eq!(r2.block_reward, 0);
        assert_eq!(r2.burned_fees, 0);

        // UBI claim is a pool debit, not a mint: top pool up via an
        // accounted mint, claim, minted must not move on the claim.
        state
            .mint_with_cap(UBI_POOL_ACCOUNT, 5 * NUSA_UNIT, "faucet")
            .await
            .unwrap();
        let minted_before_claim = state.load_tokenomics_state().await.unwrap().total_minted;
        state
            .ubi_verify_identity("nusa1alice", "worldid", "wid-gate4-001", 1_700_000_100)
            .await
            .unwrap();
        state
            .ubi_claim("nusa1alice", None, None, 1_700_000_200, 2)
            .await
            .unwrap();
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(
            tok.total_minted, minted_before_claim,
            "UBI claim must not mint"
        );
        assert!(tok.total_minted <= MAX_SUPPLY);

        // Full equality (no active stake in this scenario):
        // sum(balances) + burned == minted.
        let sum = state.total_account_balances().await.unwrap();
        assert_eq!(sum + tok.total_burned, tok.total_minted);
        let summary = state.supply_summary(1_700_000_300).await.unwrap();
        assert_eq!(summary["supply_invariant_ok"], serde_json::json!(true));
        assert_eq!(
            summary["total_supply"],
            serde_json::json!((tok.total_minted - tok.total_burned).to_string())
        );
    }

    #[tokio::test]
    async fn batch66_vesting_release_cliff_replay_and_no_mint() {
        let state = WorldState::new_in_memory();
        state
            .create_account(DEV_FUND_ACCOUNT.to_string(), DEV_FUND_GENESIS_ALLOCATION)
            .await;
        state
            .create_account(
                FOUNDER_VESTING_ACCOUNT.to_string(),
                FOUNDER_GENESIS_ALLOCATION,
            )
            .await;
        state
            .create_account(
                COMMUNITY_AIRDROP_ACCOUNT.to_string(),
                COMMUNITY_AIRDROP_ALLOCATION,
            )
            .await;
        let g = 1_700_000_000i64;
        let mut tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, GENESIS_ALLOCATION_TOTAL);
        tok.genesis_timestamp = g;
        state.save_tokenomics_state(&tok).await.unwrap();

        // Cliff: nothing releasable through month 6.
        assert!(state
            .release_vested_allocation(
                "dev",
                "r-cliff",
                "nusa1payee",
                1,
                g + 6 * VESTING_MONTH_SECS
            )
            .await
            .is_err());
        // Month 7: exactly 1/24 of dev bucket releasable.
        let first = DEV_FUND_GENESIS_ALLOCATION / 24;
        assert!(state
            .release_vested_allocation(
                "dev",
                "r-over",
                "nusa1payee",
                first + 1,
                g + 7 * VESTING_MONTH_SECS
            )
            .await
            .is_err());
        let receipt = state
            .release_vested_allocation(
                "dev",
                "r-1",
                "nusa1payee",
                first,
                g + 7 * VESTING_MONTH_SECS,
            )
            .await
            .unwrap();
        assert_eq!(receipt["amount"], serde_json::json!(first.to_string()));
        assert_eq!(state.get_balance("nusa1payee").await, Some(first));
        // Replay of the same release_id rejects even later.
        assert!(state
            .release_vested_allocation("dev", "r-1", "nusa1payee", 1, g + 30 * VESTING_MONTH_SECS)
            .await
            .is_err());
        // System recipient / unknown bucket reject.
        assert!(state
            .release_vested_allocation(
                "dev",
                "r-2",
                "system:treasury",
                1,
                g + 30 * VESTING_MONTH_SECS
            )
            .await
            .is_err());
        assert!(state
            .release_vested_allocation(
                "treasury",
                "r-3",
                "nusa1payee",
                1,
                g + 30 * VESTING_MONTH_SECS
            )
            .await
            .is_err());
        // Month 30: remainder of dev + all Founder releasable;
        // total_minted never moves (transfer, not mint).
        state
            .release_vested_allocation(
                "dev",
                "r-4",
                "nusa1payee",
                DEV_FUND_GENESIS_ALLOCATION - first,
                g + 30 * VESTING_MONTH_SECS,
            )
            .await
            .unwrap();
        state
            .release_vested_allocation(
                "founder",
                "r-5",
                "nusa1founder",
                FOUNDER_GENESIS_ALLOCATION,
                g + 30 * VESTING_MONTH_SECS,
            )
            .await
            .unwrap();
        // Batch 79 community airdrop bucket: cliff applies,
        // month-30 full release is a transfer, not a mint.
        assert!(state
            .release_vested_allocation(
                "community",
                "r-c0",
                "nusa1payee",
                1,
                g + 6 * VESTING_MONTH_SECS
            )
            .await
            .is_err());
        state
            .release_vested_allocation(
                "community",
                "r-c1",
                "nusa1payee",
                COMMUNITY_AIRDROP_ALLOCATION,
                g + 30 * VESTING_MONTH_SECS,
            )
            .await
            .unwrap();
        let tok = state.load_tokenomics_state().await.unwrap();
        assert_eq!(tok.total_minted, GENESIS_ALLOCATION_TOTAL);
        assert_eq!(tok.community_released, COMMUNITY_AIRDROP_ALLOCATION);
        assert_eq!(state.get_balance(COMMUNITY_AIRDROP_ACCOUNT).await, Some(0));
        assert_eq!(tok.dev_fund_released, DEV_FUND_GENESIS_ALLOCATION);
        assert_eq!(tok.founder_released, FOUNDER_GENESIS_ALLOCATION);
        assert_eq!(state.get_balance(DEV_FUND_ACCOUNT).await, Some(0));
        assert_eq!(state.get_balance(FOUNDER_VESTING_ACCOUNT).await, Some(0));
        // Pre-batch-66 snapshot (950k minted) fails closed on load.
        let mut v = TokenomicsState::default().to_json();
        v["total_minted"] = serde_json::json!((950_000 * NUSA_UNIT).to_string());
        assert!(TokenomicsState::from_json(&v).is_err());
        // Released above allocation fails closed.
        let mut v = TokenomicsState::default().to_json();
        v["dev_fund_released"] = serde_json::json!((DEV_FUND_GENESIS_ALLOCATION + 1).to_string());
        assert!(TokenomicsState::from_json(&v).is_err());
    }

    #[test]
    fn tokenomics_from_json_rejects_invariant_violations() {
        let mut v = TokenomicsState::default().to_json();
        v["total_minted"] = serde_json::json!((MAX_SUPPLY + 1).to_string());
        assert!(TokenomicsState::from_json(&v).is_err());

        let mut v = TokenomicsState::default().to_json();
        v["total_burned"] = serde_json::json!((GENESIS_ALLOCATION_TOTAL + 1).to_string());
        assert!(TokenomicsState::from_json(&v).is_err());

        // Genesis markers exceeding minted (tampered snapshot).
        let mut v = TokenomicsState::default().to_json();
        v["genesis_allocations"] = serde_json::json!({
            "nusa1x": (GENESIS_ALLOCATION_TOTAL + 1).to_string()
        });
        assert!(TokenomicsState::from_json(&v).is_err());

        // Legacy persisted state without the marker field still loads.
        let mut v = TokenomicsState::default().to_json();
        v.as_object_mut().unwrap().remove("genesis_allocations");
        let loaded = TokenomicsState::from_json(&v).unwrap();
        assert!(loaded.genesis_allocations.is_empty());
        assert_eq!(loaded.total_minted, GENESIS_ALLOCATION_TOTAL);
    }
    #[tokio::test]
    async fn module_state_hash_excludes_local_only_wasm_rows() {
        // Batch 16/19: /v1/wasm host storage is node-local and
        // must not move the replicated state hash; the /wasm
        // registry row is replicated since batch 19 and MUST
        // move it (checked below), like any module row.
        let state = WorldState::new_in_memory();
        let hash_before = state.module_state_hash().await.unwrap();
        for key in LOCAL_ONLY_MODULE_STATE_KEYS {
            state
                .save_module_state(key, &serde_json::json!({"v": 1, "contracts": {}}))
                .await
                .unwrap();
        }
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        state
            .save_module_state(
                WASM_RPC_REGISTRY_STATE_KEY,
                &serde_json::json!({"v": 1, "contracts": []}),
            )
            .await
            .unwrap();
        assert_ne!(
            state.module_state_hash().await.unwrap(),
            hash_before,
            "replicated wasm registry must be bound into the state hash"
        );
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);
    }
}

#[cfg(test)]
mod batch27_kv_tests {
    use super::*;

    /// Batch 35 tests: module-op fixture (same shape as the
    /// phase5 helper, which lives in another test module).
    fn op(nonce: u64) -> crate::core::module_log::ModuleOp {
        crate::core::module_log::ModuleOp {
            path: "/token/create".to_string(),
            query: String::new(),
            body: "{}".to_string(),
            signer: "nusa1alice".to_string(),
            pubkey: "0x00".to_string(),
            nonce,
            timestamp: 100,
            signature: "0x00".to_string(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        }
    }

    fn temp_kv_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "nusa-batch27-{}-{}-{}.redb",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn storage_selection_rules() {
        // Explicit selections.
        assert_eq!(
            resolve_storage_selection(Some("postgres"), None).unwrap(),
            StorageSelection::Postgres
        );
        for alias in ["rocksdb", "kv", "redb", "embedded", " RocksDB "] {
            assert_eq!(
                resolve_storage_selection(Some(alias), Some("postgres://x")).unwrap(),
                StorageSelection::EmbeddedKv,
                "alias {}",
                alias
            );
        }
        // Unset: existing PG node (DATABASE_URL) stays PG; fresh
        // node defaults to embedded KV.
        assert_eq!(
            resolve_storage_selection(None, Some("postgres://x")).unwrap(),
            StorageSelection::Postgres
        );
        assert_eq!(
            resolve_storage_selection(None, None).unwrap(),
            StorageSelection::EmbeddedKv
        );
        assert_eq!(
            resolve_storage_selection(Some(""), Some("")).unwrap(),
            StorageSelection::EmbeddedKv
        );
        // Unknown fails closed.
        assert!(resolve_storage_selection(Some("sqlite"), None).is_err());
    }

    #[tokio::test]
    async fn kv_persists_across_reopen() {
        let path = temp_kv_path("reopen");
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            assert_eq!(state.storage_backend_name(), "redb (embedded KV)");
            state.create_account("nusa1alice".to_string(), 1_000).await;
            state.create_account("nusa1bob".to_string(), 0).await;
            state
                .save_module_state("token", &serde_json::json!({"v": 1, "supply": "42"}))
                .await
                .unwrap();
            assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
            state.persist_kv().await.unwrap();
        }
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            assert_eq!(state.get_balance("nusa1alice").await, Some(1_000));
            assert_eq!(
                state.load_module_state("token").await.unwrap(),
                Some(serde_json::json!({"v": 1, "supply": "42"}))
            );
            assert!(state.auth_nonce_claimed("nusa1alice", 7).await.unwrap());
            assert!(state.latest_block().await.is_some(), "genesis survives");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_ambient_commit_persists_rollback_does_not() {
        let path = temp_kv_path("ambient");
        let state = WorldState::new_kv(&path).await.unwrap();
        state.create_account("nusa1alice".to_string(), 100).await;
        state.persist_kv().await.unwrap();

        // Rollback: balance change inside the block tx is undone
        // in memory and never reaches disk.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1alice", 999).await;
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));

        // Commit: one atomic batch; survives reopen.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1alice", 555).await;
        state.commit_ambient_tx().await.unwrap();
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(555));
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_crash_mid_ambient_leaves_last_commit() {
        // Simulate kill -9 mid-block: open the ambient tx, mutate,
        // then drop the whole state without commit/rollback (the
        // guard-less path). Disk must still hold the last commit.
        let path = temp_kv_path("crash");
        let path = {
            let state = WorldState::new_kv(&path).await.unwrap();
            state.create_account("nusa1alice".to_string(), 100).await;
            state.persist_kv().await.unwrap();
            state.begin_ambient_tx().await.unwrap();
            state.set_balance("nusa1alice", 999_999).await;
            // No commit. Give the background flusher several
            // ticks: the persist gate must stop it from writing
            // the uncommitted balance.
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            // "Crash": copy the on-disk file exactly as a kill -9
            // would leave it (redb locks the live file, so the
            // copy is the crash image), then abandon the state
            // without commit/rollback.
            let crash_image = path.with_extension("crash.redb");
            std::fs::copy(&path, &crash_image).unwrap();
            std::mem::forget(state);
            crash_image
        };
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(
            state.get_balance("nusa1alice").await,
            Some(100),
            "uncommitted block state must never reach disk"
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_op_savepoint_rollback_and_release() {
        let path = temp_kv_path("savepoint");
        let state = WorldState::new_kv(&path).await.unwrap();
        state.create_account("nusa1alice".to_string(), 100).await;
        state.persist_kv().await.unwrap();

        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 1).await;
        state.rollback_op_savepoint(sp).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));

        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 200).await;
        state.release_op_savepoint(sp).await.unwrap();
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(200));
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_local_nonce_is_durable_without_block_commit() {
        let path = temp_kv_path("local_nonce_replay");
        let state = WorldState::new_kv(&path).await.unwrap();
        let root = state.module_state_hash().await.unwrap();
        assert!(state
            .claim_local_auth_nonce("nusa1local", 77)
            .await
            .unwrap());
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert!(!state
            .claim_local_auth_nonce("nusa1local", 77)
            .await
            .unwrap());
        assert!(!state.auth_nonce_claimed("nusa1local", 77).await.unwrap());
        assert_eq!(state.module_state_hash().await.unwrap(), root);
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_snapshot_checkpoint_reopens_with_preserved_genesis() {
        let src = WorldState::new_in_memory();
        src.initialize_genesis_system_accounts().await.unwrap();
        src.insert_block(1, "fixture-checkpoint", &genesis_block_hash(), 1, 0)
            .await
            .unwrap();
        let snap = src.export_state_snapshot(Vec::new()).await.unwrap();
        let path = temp_kv_path("genesis-checkpoint");
        {
            let dst = WorldState::new_kv(&path).await.unwrap();
            dst.import_state_snapshot(&snap).await.unwrap();
            assert!(dst.ensure_genesis_block().await.is_ok());
        }
        let dst = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(
            dst.try_get_block(0).await.unwrap().unwrap().hash,
            genesis_block_hash()
        );
        assert_eq!(dst.try_latest_block().await.unwrap().unwrap().height, 1);
        assert_eq!(
            dst.module_state_hash().await.unwrap(),
            snap.module_state_hash_post
        );
        drop(dst);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_snapshot_import_equivalence() {
        // Migration equivalence: build replicated state on the
        // in-memory backend (same semantics as Postgres), export
        // the state snapshot, import into a fresh KV backend,
        // and require identical state hash, balances, nonces and
        // module registry. This is the exact path the
        // migrate-storage tool uses for Postgres -> KV.
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 12_345).await;
        src.create_account("nusa1bob".to_string(), 678).await;
        src.set_balance("nusa1alice", 12_000).await;
        src.save_module_state(
            WASM_RPC_REGISTRY_STATE_KEY,
            &serde_json::json!({"v": 1, "contracts": [{"id": "c1", "hash": "ab"}]}),
        )
        .await
        .unwrap();
        src.save_module_state("token", &serde_json::json!({"v": 1, "supply": "999"}))
            .await
            .unwrap();
        assert!(src.claim_auth_nonce("nusa1alice", 3).await.unwrap());
        let src_hash = src.module_state_hash().await.unwrap();
        let snap = src.export_state_snapshot(Vec::new()).await.unwrap();
        assert_eq!(snap.module_state_hash_post, src_hash);

        let path = temp_kv_path("equiv");
        let dst = WorldState::new_kv(&path).await.unwrap();
        let imported_hash = dst.import_state_snapshot(&snap).await.unwrap();
        assert_eq!(imported_hash, src_hash);
        assert_eq!(dst.module_state_hash().await.unwrap(), src_hash);
        assert_eq!(dst.get_balance("nusa1alice").await, Some(12_000));
        assert_eq!(dst.get_balance("nusa1bob").await, Some(678));
        assert_eq!(
            dst.get_nonce("nusa1alice").await,
            src.get_nonce("nusa1alice").await
        );
        assert_eq!(
            dst.load_module_state(WASM_RPC_REGISTRY_STATE_KEY)
                .await
                .unwrap(),
            src.load_module_state(WASM_RPC_REGISTRY_STATE_KEY)
                .await
                .unwrap(),
            "module registry identical after migration"
        );
        assert!(dst.auth_nonce_claimed("nusa1alice", 3).await.unwrap());
        drop(dst);
        // And it is durable: reopen keeps the migrated state.
        let dst = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(dst.module_state_hash().await.unwrap(), src_hash);
        drop(dst);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_corrupt_record_fails_closed() {
        let path = temp_kv_path("corrupt");
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            state.create_account("nusa1alice".to_string(), 100).await;
            state.persist_kv().await.unwrap();
        }
        // Tamper with one account record directly in the KV store.
        {
            let store = crate::core::kv_store::open_kv_store(&path).unwrap();
            let blob = store.get(b"rec/accounts/nusa1alice").unwrap().unwrap();
            let mut bad = blob.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0xFF;
            store
                .write_batch(&vec![(b"rec/accounts/nusa1alice".to_vec(), Some(bad))])
                .unwrap();
        }
        let err = WorldState::new_kv(&path).await.err().unwrap();
        assert!(err.contains("checksum"), "unexpected error: {}", err);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_per_record_write_amplification_and_deletion() {
        // Batch 28: changing ONE account among many writes ONE
        // record, not the whole accounts collection; deleting
        // state removes its record in the same batch.
        let path = temp_kv_path("perrecord");
        let state = WorldState::new_kv(&path).await.unwrap();
        for i in 0..200 {
            state
                .create_account(format!("nusa1user{:04}", i), 1000 + i as u128)
                .await;
        }
        state.persist_kv().await.unwrap();
        let Backend::Kv(kv) = &state.backend else {
            panic!("kv backend")
        };
        // No change -> no writes.
        assert_eq!(kv.persist_locked().unwrap(), 0);
        state.set_balance("nusa1user0042", 777).await;
        assert_eq!(
            kv.persist_locked().unwrap(),
            1,
            "one changed account = one record write"
        );
        // Auth nonce claim + module state = 2 records.
        assert!(state.claim_auth_nonce("nusa1user0042", 9).await.unwrap());
        state
            .save_module_state("token", &serde_json::json!({"v": 1}))
            .await
            .unwrap();
        assert_eq!(kv.persist_locked().unwrap(), 2);
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1user0042").await, Some(777));
        assert!(state.auth_nonce_claimed("nusa1user0042", 9).await.unwrap());
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_dirty_persist_encodes_only_changed_records() {
        // Batch 35: persist CPU is O(changed), not O(state).
        // 200 accounts on disk; touching one encodes one record.
        let path = temp_kv_path("dirtyencode");
        let state = WorldState::new_kv(&path).await.unwrap();
        for i in 0..200 {
            state
                .create_account(format!("nusa1user{:04}", i), 1000 + i as u128)
                .await;
        }
        state.persist_kv().await.unwrap();
        let Backend::Kv(kv) = &state.backend else {
            panic!("kv backend")
        };
        // Hold the gate so the background flusher cannot race
        // the measured persists.
        let _gate = kv.gate.clone().lock_owned().await;
        assert_eq!(kv.persist_locked().unwrap(), 0, "no change = no writes");
        assert_eq!(kv.last_encode_count(), 0, "no change = no encodes");
        state.set_balance("nusa1user0042", 777).await;
        assert_eq!(kv.persist_locked().unwrap(), 1, "one account = one write");
        assert_eq!(
            kv.last_encode_count(),
            1,
            "one changed account among 200 encodes exactly one record"
        );
        // Over-approximate mark (entry/get_mut with no actual
        // change) encodes the touched record but writes nothing.
        state.set_balance("nusa1user0042", 777).await;
        assert_eq!(kv.persist_locked().unwrap(), 0);
        assert_eq!(kv.last_encode_count(), 1);
        drop(_gate);
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1user0042").await, Some(777));
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_dirty_path_equivalent_to_full_scan() {
        // Batch 35 equivalence oracle: after a varied mutation
        // mix persisted through the dirty path, forcing the
        // full encode+diff path must find nothing to write, the
        // on-disk records must equal kv_encode_records exactly,
        // and a reopen must reproduce the state hash.
        let path = temp_kv_path("dirtyequiv");
        let state = WorldState::new_kv(&path).await.unwrap();
        state
            .create_account("nusa1alice".to_string(), 100_000)
            .await;
        state.create_account("nusa1bob".to_string(), 500).await;
        state.persist_kv().await.unwrap();
        state
            .transfer_balance("nusa1alice", "nusa1bob", 1_234)
            .await
            .unwrap();
        state
            .save_module_state("token", &serde_json::json!({"v": 7}))
            .await
            .unwrap();
        assert!(state.claim_auth_nonce("nusa1alice", 11).await.unwrap());
        let o = op(3);
        assert!(state.persist_pending_op(&o).await.unwrap());
        let receipt = crate::core::module_log::ModuleReceipt {
            op_id: o.id(),
            height: 4,
            index: 0,
            success: true,
            http_status: 200,
            response: serde_json::json!({"ok": true}),
        };
        state
            .persist_receipts(std::slice::from_ref(&o), &[receipt])
            .await
            .unwrap();
        state
            .save_consensus_wal("node-1", 4, 0, &serde_json::json!({"vote": 1}))
            .await
            .unwrap();
        let proposal = state
            .governance_insert_proposal("t", "d", "nusa1alice", 10, None, 1, 100)
            .await
            .unwrap();
        state
            .governance_record_vote(proposal.id, "nusa1bob", true, 2)
            .await
            .unwrap();
        state
            .validator_stake_apply("nusa1alice", 5_000, 1)
            .await
            .unwrap();
        state
            .validator_unstake_apply("nusa1alice", 2_000, 2, 10)
            .await
            .unwrap();
        // Unbonding matures: vec shrinks via drain/replace_all,
        // tail records must be deleted by the dirty path.
        let released = state.process_unbonding(1_000).await.unwrap();
        assert_eq!(released.len(), 1);
        state.persist_kv().await.unwrap();
        let hash = state.module_state_hash().await.unwrap();
        let Backend::Kv(kv) = &state.backend else {
            panic!("kv backend")
        };
        let _gate = kv.gate.clone().lock_owned().await;
        // On-disk records == full encode of RAM, byte for byte.
        {
            let db = kv.db.lock().unwrap();
            let expected = kv_encode_records(&db).unwrap();
            let rows = kv.store.scan_prefix(b"rec/").unwrap();
            let on_disk: BTreeMap<String, Vec<u8>> = rows
                .into_iter()
                .map(|(k, v)| (String::from_utf8(k).unwrap(), v))
                .collect();
            assert_eq!(on_disk, expected, "dirty path wrote != full encode");
        }
        // Forcing the full path now writes nothing.
        kv.db.lock().unwrap().full_dirty = true;
        assert_eq!(
            kv.persist_locked().unwrap(),
            0,
            "full scan after dirty persist must be a no-op"
        );
        assert!(kv.last_encode_count() > 5, "full path really encoded all");
        drop(_gate);
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.module_state_hash().await.unwrap(), hash);
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        assert!(state.load_receipt(&o.id()).await.unwrap().is_some());
        assert_eq!(
            state.load_consensus_wal("node-1").await.unwrap(),
            Some(serde_json::json!({"vote": 1}))
        );
        assert_eq!(state.governance_proposals(None).await.unwrap().len(), 1);
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_rollback_savepoint_and_wal_pending_survival() {
        // Batch 35: dirty sets roll back with the snapshot clone;
        // WAL + newly admitted pending ops mirror into the KV
        // ambient snapshot (was missing) and survive rollback
        // durably.
        let path = temp_kv_path("dirtyrollback");
        let state = WorldState::new_kv(&path).await.unwrap();
        state.create_account("nusa1alice".to_string(), 1_000).await;
        state.persist_kv().await.unwrap();
        // Ambient tx: balance change rolls back, WAL + pending
        // op admitted inside survive.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1alice", 5).await;
        state
            .save_consensus_wal("node-1", 9, 1, &serde_json::json!({"v": 9}))
            .await
            .unwrap();
        let o = op(5);
        assert!(state.persist_pending_op(&o).await.unwrap());
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(1_000));
        state.persist_kv().await.unwrap();
        // Op savepoint rollback: mutation + dirty mark revert.
        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 7).await;
        state.rollback_op_savepoint(sp).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(1_000));
        // Op savepoint release persists.
        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 1_500).await;
        state.release_op_savepoint(sp).await.unwrap();
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(1_500));
        assert_eq!(
            state.load_consensus_wal("node-1").await.unwrap(),
            Some(serde_json::json!({"v": 9})),
            "WAL survived KV ambient rollback + restart"
        );
        let pending = state.load_pending_ops().await.unwrap();
        assert_eq!(pending.len(), 1, "pending op survived rollback + restart");
        assert_eq!(pending[0].id(), o.id());
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_restore_and_import_delete_stale_records() {
        // Batch 35 fail-closed paths: snapshot restore (full
        // scan) and snapshot import (replace_all tombstones)
        // must delete records absent from the incoming state,
        // not resurrect them on reopen.
        let path = temp_kv_path("dirtystale");
        let state = WorldState::new_kv(&path).await.unwrap();
        state.create_account("nusa1alice".to_string(), 1_000).await;
        state.persist_kv().await.unwrap();
        let snap = state.snapshot_state().await.unwrap();
        let hash_before = state.module_state_hash().await.unwrap();
        state
            .create_account("nusa1mallory".to_string(), 9_999)
            .await;
        state
            .save_module_state("evil", &serde_json::json!({"x": 1}))
            .await
            .unwrap();
        state.persist_kv().await.unwrap();
        state.restore_state(&snap).await.unwrap();
        assert_eq!(state.get_balance("nusa1mallory").await, None);
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(
            state.get_balance("nusa1mallory").await,
            None,
            "restored-away account must not resurrect from disk"
        );
        assert_eq!(state.load_module_state("evil").await.unwrap(), None);
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        drop(state);
        let _ = std::fs::remove_file(&path);

        // Import onto a non-empty KV state.
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 12_000).await;
        let exported = src.export_state_snapshot(Vec::new()).await.unwrap();
        let path = temp_kv_path("dirtyimport");
        let dst = WorldState::new_kv(&path).await.unwrap();
        dst.create_account("nusa1mallory".to_string(), 9_999).await;
        dst.persist_kv().await.unwrap();
        dst.import_state_snapshot(&exported).await.unwrap();
        assert_eq!(dst.get_balance("nusa1mallory").await, None);
        drop(dst);
        let dst = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(
            dst.get_balance("nusa1mallory").await,
            None,
            "imported-over account must not resurrect from disk"
        );
        assert_eq!(dst.get_balance("nusa1alice").await, Some(12_000));
        drop(dst);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn kv_persist_error_keeps_dirty_for_retry() {
        // Batch 35: a failed batch write must not clear dirty
        // marks or advance last_persisted; the retry writes
        // exactly the same diff.
        use crate::core::kv_store::KvStore as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        struct FlakyStore {
            inner: Arc<dyn crate::core::kv_store::KvStore>,
            fail: AtomicBool,
        }
        impl crate::core::kv_store::KvStore for FlakyStore {
            fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
                self.inner.get(key)
            }
            fn write_batch(&self, batch: &crate::core::kv_store::KvBatch) -> Result<(), String> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err("injected write failure".to_string());
                }
                self.inner.write_batch(batch)
            }
            fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
                self.inner.scan_prefix(prefix)
            }
            fn backend_name(&self) -> &'static str {
                "flaky-test"
            }
        }
        let path = temp_kv_path("dirtyretry");
        let store = Arc::new(FlakyStore {
            inner: crate::core::kv_store::open_kv_store(&path).unwrap(),
            fail: AtomicBool::new(true),
        });
        let mut db = MemoryDb::default();
        db.accounts.insert(
            "nusa1alice".to_string(),
            MemAccount {
                balance: 42,
                nonce: 0,
                sequence: 0,
            },
        );
        let kv = KvBackend {
            db: Arc::new(Mutex::new(db)),
            store: store.clone(),
            last_persisted: Mutex::new(HashMap::new()),
            legacy_col_keys: Mutex::new(Vec::new()),
            gate: Arc::new(tokio::sync::Mutex::new(())),
            last_encode_count: std::sync::atomic::AtomicUsize::new(0),
        };
        assert!(kv.persist_locked().is_err());
        store.fail.store(false, Ordering::SeqCst);
        assert_eq!(
            kv.persist_locked().unwrap(),
            1,
            "retry after write failure writes the retained dirty record"
        );
        assert_eq!(kv.persist_locked().unwrap(), 0, "then clean");
        let rows = store.scan_prefix(b"rec/accounts/").unwrap();
        assert_eq!(rows.len(), 1);
        drop(kv);
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_legacy_col_format_migrates_atomically() {
        // A batch-27 store (col/<name> v1 blobs) loads, then the
        // first persist rewrites it as rec/... and deletes every
        // col/ key in the same atomic batch.
        let path = temp_kv_path("legacy");
        {
            let store = crate::core::kv_store::open_kv_store(&path).unwrap();
            let mut accounts: HashMap<String, MemAccount> = HashMap::new();
            accounts.insert(
                "nusa1legacy".to_string(),
                MemAccount {
                    balance: 4242,
                    nonce: 3,
                    sequence: 5,
                },
            );
            let blob = kv_blob(KV_CODEC_VERSION, "accounts", &accounts).unwrap();
            store
                .write_batch(&vec![(b"col/accounts".to_vec(), Some(blob))])
                .unwrap();
        }
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1legacy").await, Some(4242));
        drop(state);
        // After open+persist: no col/ keys remain, rec/ exists.
        {
            let store = crate::core::kv_store::open_kv_store(&path).unwrap();
            assert!(store.scan_prefix(b"col/").unwrap().is_empty());
            assert!(!store.scan_prefix(b"rec/").unwrap().is_empty());
        }
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1legacy").await, Some(4242));
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_mixed_formats_and_unknown_collection_fail_closed() {
        let path = temp_kv_path("mixed");
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            state.create_account("nusa1alice".to_string(), 1).await;
            state.persist_kv().await.unwrap();
        }
        {
            let store = crate::core::kv_store::open_kv_store(&path).unwrap();
            let blob = kv_blob(
                KV_CODEC_VERSION,
                "accounts",
                &HashMap::<String, MemAccount>::new(),
            )
            .unwrap();
            store
                .write_batch(&vec![(b"col/accounts".to_vec(), Some(blob))])
                .unwrap();
        }
        let err = WorldState::new_kv(&path).await.err().unwrap();
        assert!(err.contains("both rec/"), "unexpected: {}", err);
        let _ = std::fs::remove_file(&path);

        // Unknown record collection must not be silently skipped.
        let path = temp_kv_path("unknowncol");
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            state.persist_kv().await.unwrap();
        }
        {
            let store = crate::core::kv_store::open_kv_store(&path).unwrap();
            let blob = kv_blob(KV_RECORD_VERSION, "evil", &123u64).unwrap();
            store
                .write_batch(&vec![(b"rec/evil/x".to_vec(), Some(blob))])
                .unwrap();
        }
        let err = WorldState::new_kv(&path).await.err().unwrap();
        assert!(
            err.contains("unknown record collection"),
            "unexpected: {}",
            err
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn kv_adversarial_keys_round_trip() {
        // Keys containing '/', '%', spaces, unicode must not
        // collide with or escape into other collections.
        let path = temp_kv_path("advkeys");
        let state = WorldState::new_kv(&path).await.unwrap();
        state.create_account("nusa1a/b%c d".to_string(), 11).await;
        state.create_account("nusa1a".to_string(), 22).await;
        assert!(state.claim_auth_nonce("nusa1x/y%z", 7).await.unwrap());
        state
            .save_module_state("mod/ule%1", &serde_json::json!({"ok": true}))
            .await
            .unwrap();
        state.persist_kv().await.unwrap();
        drop(state);
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1a/b%c d").await, Some(11));
        assert_eq!(state.get_balance("nusa1a").await, Some(22));
        assert!(state.auth_nonce_claimed("nusa1x/y%z", 7).await.unwrap());
        assert_eq!(
            state.load_module_state("mod/ule%1").await.unwrap(),
            Some(serde_json::json!({"ok": true}))
        );
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn state_merkle_root_deterministic_and_proof_verifies() {
        let a = WorldState::new_in_memory();
        let b = WorldState::new_in_memory();
        for s in [&a, &b] {
            s.create_account("nusa1alice".to_string(), 500).await;
            s.create_account("nusa1bob".to_string(), 700).await;
            s.save_module_state("token", &serde_json::json!({"supply": "1200"}))
                .await
                .unwrap();
        }
        let root_a = a.state_merkle_root().await.unwrap();
        assert_eq!(root_a, b.state_merkle_root().await.unwrap());
        let proof = a
            .state_merkle_proof("account/nusa1alice")
            .await
            .unwrap()
            .unwrap();
        let root_bytes: [u8; 32] = hex::decode(root_a.strip_prefix("0x").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        // Canonical account leaf value: balance|nonce|sequence.
        let nonce = a.get_nonce("nusa1alice").await.unwrap_or(0);
        let value = format!("500|{}|0", nonce);
        assert!(crate::core::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            value.as_bytes(),
            &proof
        ));
        assert!(!crate::core::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            b"999999|0|0",
            &proof
        ));
        assert!(a
            .state_merkle_proof("account/nusa1nobody")
            .await
            .unwrap()
            .is_none());
        // Balance change moves the root.
        a.set_balance("nusa1alice", 501).await;
        assert_ne!(a.state_merkle_root().await.unwrap(), root_a);
    }

    #[tokio::test]
    async fn batch34_committed_hash_is_merkle_root_with_scheme_binding() {
        let s = WorldState::new_in_memory();
        s.create_account("nusa1alice".to_string(), 500).await;
        s.save_module_state("token", &serde_json::json!({"supply": "500"}))
            .await
            .unwrap();
        // Committed hash == Merkle root, 0x-prefixed.
        let committed = s.module_state_hash().await.unwrap();
        assert_eq!(committed, s.state_merkle_root().await.unwrap());
        assert!(committed.starts_with("0x") && committed.len() == 66);
        // Inclusion proof verifies against the COMMITTED hash.
        let proof = s.state_merkle_proof("module/token").await.unwrap().unwrap();
        let root_bytes: [u8; 32] = hex::decode(committed.strip_prefix("0x").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let value = crate::core::module_log::canonical_json(&serde_json::json!({"supply": "500"}));
        assert!(crate::core::merkle::verify_proof(
            &root_bytes,
            "module/token",
            value.as_bytes(),
            &proof
        ));
        // Scheme leaf is present and bound to chain/genesis.
        let scheme_proof = s.state_merkle_proof("scheme").await.unwrap().unwrap();
        let scheme_value = format!(
            "{}|chain_id={}|genesis={}",
            STATE_HASH_SCHEME,
            crate::core::nusa_tx::active_chain_id(),
            genesis_block_hash()
        );
        assert!(crate::core::merkle::verify_proof(
            &root_bytes,
            "scheme",
            scheme_value.as_bytes(),
            &scheme_proof
        ));
        // A different scheme string cannot verify (old-scheme
        // root over the same contents would differ).
        assert!(!crate::core::merkle::verify_proof(
            &root_bytes,
            "scheme",
            b"full-scan-v1|chain_id=1|genesis=0x0",
            &scheme_proof
        ));
    }

    #[tokio::test]
    async fn snapshot_v1_v2_rejected_v3_round_trips() {
        let src = WorldState::new_in_memory();
        src.create_account("nusa1alice".to_string(), 500).await;
        // Export needs a tip block.
        src.insert_block(1, "0xblock1", &genesis_block_hash(), 1_700_000_000, 0)
            .await
            .unwrap();
        let snap = src.export_state_snapshot(Vec::new()).await.unwrap();
        assert_eq!(snap.version, STATE_SNAPSHOT_VERSION);
        assert_eq!(
            snap.module_state_hash_post,
            src.module_state_hash().await.unwrap()
        );
        // v1 (pre-34 full-scan hash) rejected explicitly.
        let mut old = snap.clone();
        old.version = 1;
        let dst = WorldState::new_in_memory();
        let err = dst.import_state_snapshot(&old).await.unwrap_err();
        assert!(
            err.contains("version 3") && err.contains(STATE_HASH_SCHEME),
            "{}",
            err
        );
        old.version = 2;
        assert!(dst.import_state_snapshot(&old).await.is_err());
        // v3 imports and reproduces the committed Merkle root.
        let hash = dst.import_state_snapshot(&snap).await.unwrap();
        assert_eq!(hash, snap.module_state_hash_post);
        assert_eq!(dst.module_state_hash().await.unwrap(), hash);
    }
}

#[cfg(test)]
mod batch36_tests {
    use super::*;

    fn op(nonce: u64) -> crate::core::module_log::ModuleOp {
        crate::core::module_log::ModuleOp {
            path: "/token/create".to_string(),
            query: String::new(),
            body: "{}".to_string(),
            signer: "nusa1alice".to_string(),
            pubkey: "0x00".to_string(),
            nonce,
            timestamp: 100,
            signature: "0x00".to_string(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        }
    }

    fn temp_kv_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "nusa-batch36-{}-{}-{}.redb",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[tokio::test]
    async fn op_savepoint_mirror_memory_admission_survives_rollback() {
        // Batch 36: admission during a NON-ambient op savepoint
        // (memory backend) survives the op rollback, exactly
        // like a Postgres pool write; handler effects do not.
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 100).await;
        let pruned = op(1);
        assert!(state.persist_pending_op(&pruned).await.unwrap());

        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 1).await;
        let admitted = op(2);
        assert!(state.persist_pending_op(&admitted).await.unwrap());
        state
            .delete_pending_ops(std::slice::from_ref(&pruned.id()))
            .await
            .unwrap();
        state
            .save_consensus_wal("node1", 7, 0, &serde_json::json!({"locked": "0xabc"}))
            .await
            .unwrap();
        state.rollback_op_savepoint(sp).await.unwrap();

        assert_eq!(state.get_balance("nusa1alice").await, Some(100));
        let pending = state.load_pending_ops().await.unwrap();
        assert_eq!(pending.len(), 1, "admitted survives, pruned stays pruned");
        assert_eq!(pending[0].id(), admitted.id());
        assert_eq!(
            state.load_consensus_wal("node1").await.unwrap(),
            Some(serde_json::json!({"locked": "0xabc"}))
        );
    }

    #[tokio::test]
    async fn op_savepoint_mirror_kv_survives_rollback_and_restart() {
        let path = temp_kv_path("opmirror");
        let admitted = op(2);
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            state.create_account("nusa1alice".to_string(), 100).await;
            let pruned = op(1);
            assert!(state.persist_pending_op(&pruned).await.unwrap());
            state.persist_kv().await.unwrap();

            let sp = state.begin_op_savepoint().await.unwrap();
            state.set_balance("nusa1alice", 1).await;
            assert!(state.persist_pending_op(&admitted).await.unwrap());
            state
                .delete_pending_ops(std::slice::from_ref(&pruned.id()))
                .await
                .unwrap();
            state
                .save_consensus_wal("node1", 7, 0, &serde_json::json!({"locked": "0xabc"}))
                .await
                .unwrap();
            state.rollback_op_savepoint(sp).await.unwrap();
            assert_eq!(state.get_balance("nusa1alice").await, Some(100));
            state.persist_kv().await.unwrap();
        }
        let state = WorldState::new_kv(&path).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));
        let pending = state.load_pending_ops().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id(), admitted.id());
        assert!(state.load_consensus_wal("node1").await.unwrap().is_some());
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn op_savepoint_nested_mirror_and_drop_restore() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 100).await;

        // Nested savepoints: admission inside the inner one is
        // mirrored into BOTH snapshots, so rolling back inner
        // then outer cannot lose it.
        let outer = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 50).await;
        let inner = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 1).await;
        let admitted = op(3);
        assert!(state.persist_pending_op(&admitted).await.unwrap());
        state.rollback_op_savepoint(inner).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(50));
        state.rollback_op_savepoint(outer).await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));
        let pending = state.load_pending_ops().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id(), admitted.id());

        // Dropping an armed savepoint (panic/cancel path)
        // restores the pre-op snapshot instead of leaving
        // partial handler effects live.
        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1alice", 7).await;
        drop(sp);
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));
    }

    #[tokio::test]
    async fn kv_ambient_delete_pending_not_resurrected_by_rollback() {
        // Batch 36 fix: delete_pending_ops mirrored only into
        // the memory ambient snapshot; a KV ambient rollback
        // resurrected pruned ops.
        let path = temp_kv_path("ambientdelete");
        {
            let state = WorldState::new_kv(&path).await.unwrap();
            let pruned = op(1);
            assert!(state.persist_pending_op(&pruned).await.unwrap());
            state.persist_kv().await.unwrap();
            state.begin_ambient_tx().await.unwrap();
            state
                .delete_pending_ops(std::slice::from_ref(&pruned.id()))
                .await
                .unwrap();
            state.rollback_ambient_tx().await.unwrap();
            assert!(
                state.load_pending_ops().await.unwrap().is_empty(),
                "pruned op must not resurrect on KV ambient rollback"
            );
            state.persist_kv().await.unwrap();
        }
        let state = WorldState::new_kv(&path).await.unwrap();
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        drop(state);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn proof_with_value_verifies_against_committed_root() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 12_345).await;
        state.create_account("nusa1bob".to_string(), 678).await;

        let (root, found) = state
            .state_merkle_proof_with_value("account/nusa1alice")
            .await
            .unwrap();
        assert_eq!(root, state.module_state_hash().await.unwrap());
        let (value, proof) = found.expect("account present");
        assert_eq!(String::from_utf8(value.clone()).unwrap(), "12345|0|0");
        let root_bytes: [u8; 32] = hex::decode(root.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        assert!(super::super::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            &value,
            &proof
        ));
        // Tampered value fails against the same root/proof.
        assert!(!super::super::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            b"99999|0|0",
            &proof
        ));
        // Absent key: root still returned, no pair.
        let (root2, absent) = state
            .state_merkle_proof_with_value("account/nusa1nobody")
            .await
            .unwrap();
        assert_eq!(root2, root);
        assert!(absent.is_none());
    }
}

#[cfg(test)]
mod batch37_tests {
    use super::*;

    fn op(nonce: u64) -> crate::core::module_log::ModuleOp {
        crate::core::module_log::ModuleOp {
            path: "/token/create".to_string(),
            query: String::new(),
            body: "{}".to_string(),
            signer: "nusa1alice".to_string(),
            pubkey: "0x00".to_string(),
            nonce,
            timestamp: 100,
            signature: "0x00".to_string(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        }
    }

    #[tokio::test]
    async fn proof_cache_serves_committed_root_after_state_moves() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 12_345).await;
        // Hash computation (as at block commit) populates cache.
        let committed = state.module_state_hash().await.unwrap();
        assert_eq!(state.merkle_proof_cache_stats().0, 1);

        // Local state moves past the committed root.
        state.set_balance("nusa1alice", 999).await;
        assert_ne!(state.module_state_hash().await.unwrap(), committed);

        // Proof for the committed root still served, from
        // cache, with the COMMITTED value, verifying against
        // the committed root.
        let (value, proof) = state
            .state_merkle_proof_for_root(&committed, "account/nusa1alice")
            .await
            .unwrap()
            .expect("present at committed root");
        assert_eq!(String::from_utf8(value.clone()).unwrap(), "12345|0|0");
        let root_bytes: [u8; 32] = hex::decode(committed.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        assert!(super::super::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            &value,
            &proof
        ));
        let (_, hits, _) = state.merkle_proof_cache_stats();
        assert!(hits >= 1, "served from cache, hits={}", hits);

        // Absent key at cached root: None, not an error.
        assert!(state
            .state_merkle_proof_for_root(&committed, "account/nusa1nobody")
            .await
            .unwrap()
            .is_none());

        // Unknown root + state elsewhere: fail-closed Diverged.
        let bogus = format!("0x{}", "ab".repeat(32));
        match state
            .state_merkle_proof_for_root(&bogus, "account/nusa1alice")
            .await
        {
            Err(ProofForRootError::Diverged { current }) => {
                assert_eq!(current, state.module_state_hash().await.unwrap());
            }
            other => panic!("expected Diverged, got {:?}", other.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn proof_cache_evicts_oldest_root_beyond_cap() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 0).await;
        let mut roots = Vec::new();
        for i in 1..=(MERKLE_CACHE_MAX_ENTRIES as u128 + 2) {
            state.set_balance("nusa1alice", i).await;
            roots.push(state.module_state_hash().await.unwrap());
        }
        assert_eq!(state.merkle_proof_cache_stats().0, MERKLE_CACHE_MAX_ENTRIES);
        // Oldest root evicted and state has moved on: Diverged,
        // never a proof against the wrong root.
        match state
            .state_merkle_proof_for_root(&roots[0], "account/nusa1alice")
            .await
        {
            Err(ProofForRootError::Diverged { .. }) => {}
            other => panic!("expected Diverged, got {:?}", other.map(|_| ())),
        }
        // Newest root still cached and servable.
        assert!(state
            .state_merkle_proof_for_root(roots.last().unwrap(), "account/nusa1alice")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn ambient_mirror_applies_while_inner_lock_held() {
        // Batch 36 hole: mirror try_lock(inner) skipped when
        // the ambient lock was held (with_db_unit body, begin/
        // commit section). Batch 37: snapshot in std-mutex
        // slot, mirror always applies.
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 100).await;
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1alice", 1).await;
        let admitted = op(1);
        {
            // Hold the tokio ambient lock across the admission,
            // exactly the contention that used to skip mirror.
            let _held = state.tx_ctx.inner.lock().await;
            assert!(state.persist_pending_op(&admitted).await.unwrap());
            state
                .save_consensus_wal("node1", 7, 0, &serde_json::json!({"locked": "0xabc"}))
                .await
                .unwrap();
        }
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1alice").await, Some(100));
        let pending = state.load_pending_ops().await.unwrap();
        assert_eq!(pending.len(), 1, "admitted op survives ambient rollback");
        assert_eq!(pending[0].id(), admitted.id());
        assert!(state.load_consensus_wal("node1").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn admission_racing_ambient_rollback_is_never_lost() {
        // Admission (live + mirror) is atomic against
        // rollback-restore: whichever side of the restore an
        // admission lands, an acknowledged op is present after.
        for round in 0..30u64 {
            let state = WorldState::new_in_memory();
            state.create_account("nusa1alice".to_string(), 100).await;
            state.begin_ambient_tx().await.unwrap();
            state.set_balance("nusa1alice", 1).await;
            let admitted = op(round + 1);
            let admit_state = state.clone();
            let admit_op = admitted.clone();
            let admit =
                tokio::spawn(
                    async move { admit_state.persist_pending_op(&admit_op).await.unwrap() },
                );
            state.rollback_ambient_tx().await.unwrap();
            assert!(admit.await.unwrap());
            let pending = state.load_pending_ops().await.unwrap();
            assert_eq!(pending.len(), 1, "round {} lost admitted op", round);
            assert_eq!(pending[0].id(), admitted.id());
        }
    }

    #[tokio::test]
    async fn admission_racing_op_savepoint_rollback_is_never_lost() {
        for round in 0..30u64 {
            let state = WorldState::new_in_memory();
            state.create_account("nusa1alice".to_string(), 100).await;
            let sp = state.begin_op_savepoint().await.unwrap();
            state.set_balance("nusa1alice", 1).await;
            let admitted = op(round + 1);
            let admit_state = state.clone();
            let admit_op = admitted.clone();
            let admit =
                tokio::spawn(
                    async move { admit_state.persist_pending_op(&admit_op).await.unwrap() },
                );
            state.rollback_op_savepoint(sp).await.unwrap();
            assert!(admit.await.unwrap());
            let pending = state.load_pending_ops().await.unwrap();
            assert_eq!(pending.len(), 1, "round {} lost admitted op", round);
            assert_eq!(pending[0].id(), admitted.id());
        }
    }

    #[tokio::test]
    async fn ambient_guard_drop_restores_while_inner_lock_held() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1alice".to_string(), 100).await;
        let guard = state.begin_ambient_tx_guard().await.unwrap();
        state.set_balance("nusa1alice", 1).await;
        {
            let _held = state.tx_ctx.inner.lock().await;
            drop(guard);
            // Restored synchronously from the std-mutex slot,
            // without winning the contended tokio lock.
            assert_eq!(state.get_balance("nusa1alice").await, Some(100));
        }
        // Marker cleanup (spawned rollback) eventually lands;
        // a fresh ambient transaction can then begin.
        for _ in 0..100 {
            if state.begin_ambient_tx().await.is_ok() {
                state.rollback_ambient_tx().await.unwrap();
                break;
            }
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod batch38_tests {
    use super::*;

    /// Full-build root over the canonical entry scan — the
    /// pre-batch-38 computation, kept as the equivalence
    /// oracle for the incremental path.
    async fn full_root(state: &WorldState) -> String {
        let entries = state.state_merkle_entries().await.unwrap();
        format!(
            "0x{}",
            super::super::merkle::MerkleTree::build(&entries).root_hex()
        )
    }

    async fn assert_root_equivalent(state: &WorldState) -> String {
        let incremental = state.state_merkle_root().await.unwrap();
        assert_eq!(incremental, full_root(state).await);
        incremental
    }

    #[tokio::test]
    async fn incremental_root_equivalent_over_mixed_mutations() {
        let state = WorldState::new_in_memory();
        for i in 0..200 {
            state
                .create_account(format!("nusa1acct{:04}", i), 1_000 + i as u128)
                .await;
        }
        state
            .save_module_state("token", &serde_json::json!({"supply": "200"}))
            .await
            .unwrap();
        let root0 = assert_root_equivalent(&state).await;
        let (full, incr, _, _) = state.merkle_root_stats();
        assert_eq!((full, incr), (1, 0), "first root full-builds once");

        // Value-only changes: balances + module snapshot.
        state.set_balance("nusa1acct0001", 42).await;
        state.set_balance("nusa1acct0199", 43).await;
        state
            .save_module_state("token", &serde_json::json!({"supply": "201"}))
            .await
            .unwrap();
        let root1 = assert_root_equivalent(&state).await;
        assert_ne!(root1, root0);
        let (full, incr, leaves, nodes) = state.merkle_root_stats();
        assert_eq!(full, 1, "no second full build");
        assert_eq!(incr, 1);
        assert_eq!(leaves, 3, "exactly the dirty leaves");
        assert!(nodes <= 3 * 9, "O(dirty log n) nodes, got {nodes}");

        // Local-only module row must not move the root.
        state
            .save_module_state(WASM_STORAGE_STATE_KEY, &serde_json::json!({"local": true}))
            .await
            .unwrap();
        assert_eq!(assert_root_equivalent(&state).await, root1);

        // Key-set changes: new account + new module.
        state.create_account("nusa1newcomer".to_string(), 7).await;
        state
            .save_module_state("dex", &serde_json::json!({"pairs": []}))
            .await
            .unwrap();
        assert_root_equivalent(&state).await;

        // Validator stake + unstake (validators leaf +
        // account leaf + unbonding).
        state
            .validator_stake_apply("nusa1acct0002", 500, 10)
            .await
            .unwrap();
        assert_root_equivalent(&state).await;
        state
            .validator_unstake_apply("nusa1acct0002", 200, 11, 100)
            .await
            .unwrap();
        assert_root_equivalent(&state).await;

        // Governance: proposal insert, vote (tally iter_mut
        // marks proposals from 0 -> category diff), status
        // transition, second proposal + vote.
        let p = state
            .governance_insert_proposal("t", "d", "nusa1acct0003", 100, None, 1_000, 2_000)
            .await
            .unwrap();
        assert_root_equivalent(&state).await;
        state
            .governance_record_vote(p.id, "nusa1acct0004", true, 1_500)
            .await
            .unwrap();
        assert_root_equivalent(&state).await;
        assert!(state
            .governance_transition_status(p.id, "active", "passed")
            .await
            .unwrap());
        assert_root_equivalent(&state).await;
        let p2 = state
            .governance_insert_proposal("t2", "d2", "nusa1acct0005", 50, None, 1_000, 2_000)
            .await
            .unwrap();
        state
            .governance_record_vote(p2.id, "nusa1acct0004", false, 1_500)
            .await
            .unwrap();
        assert_root_equivalent(&state).await;

        // No-change root: incremental, zero leaves/nodes.
        let (_, _, leaves_before, nodes_before) = state.merkle_root_stats();
        assert_root_equivalent(&state).await;
        let (full, _, leaves, nodes) = state.merkle_root_stats();
        assert_eq!(full, 1);
        assert_eq!(leaves, leaves_before);
        assert_eq!(nodes, nodes_before);
    }

    #[tokio::test]
    async fn incremental_root_survives_ambient_and_op_rollback() {
        let state = WorldState::new_in_memory();
        for i in 0..50 {
            state
                .create_account(format!("nusa1acct{:04}", i), 500)
                .await;
        }
        let committed = assert_root_equivalent(&state).await;

        // Speculative ambient tx: mutate + compute root
        // inside, then roll back. The restored db carries
        // the pre-tx tree + dirty sets, so the next root is
        // the committed root again — incrementally.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1acct0001", 1).await;
        state
            .create_account("nusa1speculative".to_string(), 9)
            .await;
        let speculative = state.state_merkle_root().await.unwrap();
        assert_ne!(speculative, committed);
        assert_eq!(speculative, full_root(&state).await);
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(assert_root_equivalent(&state).await, committed);

        // Commit path: same mutations, committed.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1acct0001", 1).await;
        state
            .create_account("nusa1speculative".to_string(), 9)
            .await;
        assert_eq!(state.state_merkle_root().await.unwrap(), speculative);
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(assert_root_equivalent(&state).await, speculative);

        // Op savepoint rollback restores tree+dirty pair too.
        let sp = state.begin_op_savepoint().await.unwrap();
        state.set_balance("nusa1acct0002", 2).await;
        assert_ne!(state.state_merkle_root().await.unwrap(), speculative);
        state.rollback_op_savepoint(sp).await.unwrap();
        assert_eq!(assert_root_equivalent(&state).await, speculative);
        let (full, _, _, _) = state.merkle_root_stats();
        assert_eq!(full, 1, "rollbacks never force a full rebuild");
    }

    #[tokio::test]
    async fn incremental_root_after_snapshot_import_and_kv_restart() {
        // Source with governance + validators + modules.
        let src = WorldState::new_in_memory();
        for i in 0..30 {
            src.create_account(format!("nusa1acct{:04}", i), 900).await;
        }
        src.save_module_state("token", &serde_json::json!({"s": 1}))
            .await
            .unwrap();
        src.validator_stake_apply("nusa1acct0001", 300, 5)
            .await
            .unwrap();
        let p = src
            .governance_insert_proposal("t", "d", "nusa1acct0002", 10, None, 100, 200)
            .await
            .unwrap();
        src.governance_record_vote(p.id, "nusa1acct0003", true, 150)
            .await
            .unwrap();
        src.insert_block(1, "0xblock1", &genesis_block_hash(), 1_700_000_000, 0)
            .await
            .unwrap();
        let src_root = assert_root_equivalent(&src).await;
        let snap = src.export_state_snapshot(Vec::new()).await.unwrap();

        // Import into a state that already has a DIFFERENT
        // incremental tree built: replace_all tombstones +
        // category diffs must delete every stale leaf.
        let dst = WorldState::new_in_memory();
        dst.create_account("nusa1stale".to_string(), 1).await;
        dst.save_module_state("stalemod", &serde_json::json!({"x": 1}))
            .await
            .unwrap();
        let stale_p = dst
            .governance_insert_proposal("stale", "d", "nusa1stale", 1, None, 100, 200)
            .await
            .unwrap();
        dst.governance_record_vote(stale_p.id, "nusa1stale", true, 150)
            .await
            .unwrap();
        assert_root_equivalent(&dst).await;
        let imported = dst.import_state_snapshot(&snap).await.unwrap();
        assert_eq!(imported, src_root);
        assert_eq!(assert_root_equivalent(&dst).await, src_root);
        // Stale leaves are gone from proofs too.
        assert!(dst
            .state_merkle_proof("account/nusa1stale")
            .await
            .unwrap()
            .is_none());
        assert!(dst
            .state_merkle_proof("module/stalemod")
            .await
            .unwrap()
            .is_none());

        // KV restart: tree is not persisted; first root
        // after reopen full-builds to the identical root,
        // then incremental resumes.
        let mut path = std::env::temp_dir();
        path.push(format!(
            "nusa-batch38-{}-{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let kv = WorldState::new_kv(&path).await.unwrap();
            kv.create_account("nusa1alice".to_string(), 100).await;
            kv.create_account("nusa1bob".to_string(), 200).await;
            assert_root_equivalent(&kv).await;
            kv.persist_kv().await.unwrap();
        }
        let kv = WorldState::new_kv(&path).await.unwrap();
        let reopened = assert_root_equivalent(&kv).await;
        let (full, _, _, _) = kv.merkle_root_stats();
        assert_eq!(full, 1, "one full build after restart");
        kv.set_balance("nusa1alice", 101).await;
        assert_ne!(assert_root_equivalent(&kv).await, reopened);
        let (full, incr, leaves, _) = kv.merkle_root_stats();
        assert_eq!((full, incr, leaves), (1, 1, 1));
        drop(kv);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn incremental_proof_paths_match_full_build() {
        let state = WorldState::new_in_memory();
        for i in 0..64 {
            state
                .create_account(format!("nusa1acct{:04}", i), 100 + i as u128)
                .await;
        }
        let committed = assert_root_equivalent(&state).await;
        // Proof with value from the incremental tree.
        let (root, found) = state
            .state_merkle_proof_with_value("account/nusa1acct0007")
            .await
            .unwrap();
        assert_eq!(root, committed);
        let (value, proof) = found.unwrap();
        let root_bytes: [u8; 32] = hex::decode(committed.strip_prefix("0x").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(super::super::merkle::verify_proof(
            &root_bytes,
            "account/nusa1acct0007",
            &value,
            &proof
        ));
        // Move state past the committed root; proof for the
        // committed root still serves the committed value
        // from the cached tree (batch-37 semantics).
        state.set_balance("nusa1acct0007", 999).await;
        let (value2, proof2) = state
            .state_merkle_proof_for_root(&committed, "account/nusa1acct0007")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(value2, value);
        assert!(super::super::merkle::verify_proof(
            &root_bytes,
            "account/nusa1acct0007",
            &value2,
            &proof2
        ));
        // New root reflects the change and equals full build.
        assert_ne!(assert_root_equivalent(&state).await, committed);
    }

    /// Batch 39: MemoryDb clone (ambient snapshot / op
    /// savepoint) is Arc bumps, not O(state) deep clone;
    /// mutating the live copy unshares only the touched
    /// shard/chunk and the snapshot is untouched (exact
    /// old deep-clone isolation semantics).
    #[test]
    fn cow_clone_shares_shards_mutation_unshares_one() {
        let mut db = MemoryDb::default();
        for i in 0..20_000 {
            db.accounts.insert(
                format!("nusa1acct{:06}", i),
                MemAccount {
                    balance: i as u128,
                    nonce: 0,
                    sequence: 0,
                },
            );
        }
        for h in 0..2_000u128 {
            db.blocks.push(BlockInfo {
                height: h,
                hash: format!("0x{:064x}", h),
                prev_hash: String::new(),
                ts: 0,
                tx_count: 0,
            });
        }
        db.clear_dirty();
        let shards = db.accounts.shard_count();
        assert!(shards >= 16, "20k accounts should shard, got {}", shards);
        let chunks = db.blocks.chunk_count();
        assert_eq!(chunks, 4);

        let mut snapshot = db.clone();
        assert_eq!(db.accounts.shared_shards(), shards);
        assert_eq!(db.blocks.shared_chunks(), chunks);

        // Mutate one account in the snapshot copy: exactly
        // one shard unshares, live value unchanged.
        snapshot
            .accounts
            .get_mut("nusa1acct001234")
            .unwrap()
            .balance = 999_999;
        assert_eq!(snapshot.accounts.shared_shards(), shards - 1);
        assert_eq!(db.accounts.get("nusa1acct001234").unwrap().balance, 1234);
        // Insert a new account: at most one more shard.
        snapshot.accounts.insert(
            "nusa1newacct".to_string(),
            MemAccount {
                balance: 1,
                nonce: 0,
                sequence: 0,
            },
        );
        assert!(snapshot.accounts.shared_shards() >= shards - 2);
        assert!(!db.accounts.contains_key("nusa1newacct"));
        assert_eq!(db.accounts.len(), 20_000);
        assert_eq!(snapshot.accounts.len(), 20_001);
        // Removing an absent key tombstones dirty but must
        // not clone a shard.
        let shared_before = snapshot.accounts.shared_shards();
        assert!(snapshot.accounts.remove("nusa1absent").is_none());
        assert_eq!(snapshot.accounts.shared_shards(), shared_before);
        assert!(snapshot.accounts.dirty_keys().contains("nusa1absent"));
        // Entry on existing + vacant.
        snapshot
            .accounts
            .entry("nusa1acct000001".to_string())
            .or_default()
            .balance += 5;
        assert_eq!(db.accounts.get("nusa1acct000001").unwrap().balance, 1);
        snapshot
            .accounts
            .entry("nusa1vacant".to_string())
            .or_default()
            .balance = 7;
        assert_eq!(snapshot.accounts.len(), 20_002);
        assert!(!db.accounts.contains_key("nusa1vacant"));

        // Push a block: only the tail chunk unshares.
        snapshot.blocks.push(BlockInfo {
            height: 2_000,
            hash: "0xnew".to_string(),
            prev_hash: String::new(),
            ts: 0,
            tx_count: 0,
        });
        assert_eq!(snapshot.blocks.shared_chunks(), chunks - 1);
        assert_eq!(db.blocks.len(), 2_000);
        assert_eq!(snapshot.blocks.len(), 2_001);
        assert_eq!(snapshot.blocks[2_000].hash, "0xnew");
        assert_eq!(db.blocks[1_999].height, 1_999);
    }

    /// Batch 39: growth splits shards amortized and every
    /// key stays findable (deterministic shard routing).
    #[test]
    fn cow_map_growth_split_keeps_all_keys() {
        let mut db = MemoryDb::default();
        for i in 0..30_000u64 {
            db.validator_epochs.insert(
                i,
                ValidatorEpochRecord {
                    epoch: i,
                    ..Default::default()
                },
            );
        }
        assert_eq!(db.validator_epochs.len(), 30_000);
        assert!(db.validator_epochs.shard_count() >= 64);
        for i in [0u64, 1, 255, 256, 4_096, 29_999] {
            assert_eq!(db.validator_epochs.get(&i).unwrap().epoch, i);
        }
        assert!(db.validator_epochs.get(&30_000).is_none());
        // Growth via entry() shards too (create_account path).
        let mut db2 = MemoryDb::default();
        for i in 0..5_000 {
            db2.accounts
                .entry(format!("nusa1entry{:06}", i))
                .or_default()
                .balance = i as u128;
        }
        assert_eq!(db2.accounts.len(), 5_000);
        assert!(db2.accounts.shard_count() >= 16);
        assert_eq!(db2.accounts.get("nusa1entry004999").unwrap().balance, 4_999);
        // Serialize/deserialize round-trip preserves content
        // and marks full (fail-closed persist).
        let json = serde_json::to_string(&db.validator_epochs).unwrap();
        let back: TrackedMap<u64, ValidatorEpochRecord> = serde_json::from_str(&json).unwrap();
        assert_eq!(back.len(), 30_000);
        assert!(back.is_full());
        assert_eq!(back.get(&29_999).unwrap().epoch, 29_999);
    }

    /// Batch 39: PG numeric parsers reject corrupt values
    /// instead of zeroing them.
    #[test]
    fn pg_numeric_parsers_fail_closed() {
        assert_eq!(pg_u128_str("x", "42").unwrap(), 42);
        assert_eq!(pg_u128_str("x", " 42 ").unwrap(), 42);
        for bad in ["-1", "1.5", "", "abc", "1e6"] {
            assert!(pg_u128_str("x", bad).is_err(), "{:?}", bad);
        }
        assert!(pg_u128_str("x", &format!("{}", u128::MAX)).is_ok());
        assert!(pg_u128_str("x", &format!("{}0", u128::MAX)).is_err());
        let dec = |s: &str| s.parse::<BigDecimal>().unwrap();
        assert_eq!(pg_u128_dec("x", &dec("42")).unwrap(), 42);
        assert_eq!(pg_u128_dec("x", &dec("42.0")).unwrap(), 42);
        for bad in ["-1", "1.5", "0.1"] {
            assert!(pg_u128_dec("x", &dec(bad)).is_err(), "{}", bad);
        }
        assert_eq!(pg_u64_nonneg("x", 7).unwrap(), 7);
        assert!(pg_u64_nonneg("x", -1).is_err());
        assert_eq!(pg_opt_u64_nonneg("x", None).unwrap(), None);
        assert!(pg_opt_u64_nonneg("x", Some(-5)).is_err());
    }

    /// Batch 40: read-path row conversion rejects corrupt
    /// PG rows instead of clamping them to genesis/0, and
    /// height binds cannot wrap negative.
    #[test]
    fn pg_read_rows_fail_closed() {
        let block = |height: i64, tx_count: i32| BlockRow {
            height,
            hash: "h".to_string(),
            prev_hash: "p".to_string(),
            ts: 1,
            tx_count,
        };
        assert_eq!(pg_block_info(block(7, 3)).unwrap().height, 7);
        assert!(pg_block_info(block(-1, 0)).is_err());
        assert!(pg_block_info(block(7, -2)).is_err());
        let tx = |height: i64, amount: &str, sequence: i64| TxRow {
            hash: "t".to_string(),
            height,
            from_addr: "a".to_string(),
            to_addr: "b".to_string(),
            amount: amount.parse().unwrap(),
            fee: "1".parse().unwrap(),
            sequence,
            status: "success".to_string(),
            ts: 1,
        };
        assert_eq!(pg_tx_info(tx(7, "42.0", 3)).unwrap().amount, "42");
        assert!(pg_tx_info(tx(-1, "42", 3)).is_err());
        assert!(pg_tx_info(tx(7, "-42", 3)).is_err());
        assert!(pg_tx_info(tx(7, "4.2", 3)).is_err());
        assert!(pg_tx_info(tx(7, "42", -1)).is_err());
        assert_eq!(pg_height_i64("x", 7).unwrap(), 7);
        assert_eq!(pg_height_i64("x", i64::MAX as u128).unwrap(), i64::MAX);
        assert!(pg_height_i64("x", i64::MAX as u128 + 1).is_err());
        assert!(pg_height_i64("x", u128::MAX).is_err());
        // Legacy wrapper: corrupt -> None (never a fake
        // value), absent stays None, present passes through.
        assert_eq!(read_fail_closed::<u64>("t", Err("corrupt".into())), None);
        assert_eq!(read_fail_closed::<u64>("t", Ok(None)), None);
        assert_eq!(read_fail_closed::<u64>("t", Ok(Some(9))), Some(9));
    }

    /// Batch 40: try_* reads distinguish absent from
    /// present on the memory/KV backend (PG corrupt-row
    /// behaviour is covered by pg_read_rows_fail_closed;
    /// no PG server in this harness).
    #[tokio::test]
    async fn try_reads_distinguish_absent() {
        let state = WorldState::new_in_memory();
        assert_eq!(state.try_get_balance("nusa1none").await.unwrap(), None);
        assert_eq!(state.try_get_sequence("nusa1none").await.unwrap(), None);
        assert_eq!(state.try_get_nonce("nusa1none").await.unwrap(), None);
        assert!(state.try_get_block(99).await.unwrap().is_none());
        assert!(state.try_get_block_by_hash("nope").await.unwrap().is_none());
        assert!(state.try_get_tx("nope").await.unwrap().is_none());
        assert_eq!(state.try_get_chain_metrics().await.unwrap(), (0, 0));
        state.create_account("nusa1a".to_string(), 500).await;
        assert_eq!(state.try_get_balance("nusa1a").await.unwrap(), Some(500));
        assert_eq!(
            state.try_get_balance_and_sequence("nusa1a").await.unwrap(),
            Some((500, 0))
        );
        // Legacy wrappers keep their signatures/semantics.
        assert_eq!(state.get_balance("nusa1a").await, Some(500));
        assert_eq!(
            state.get_balance_and_sequence("nusa1a").await,
            Some((Some(500), 0))
        );
        assert_eq!(state.get_chain_metrics().await, (0, 0));
        assert_eq!(state.latest_block().await.unwrap().height, 0);
    }

    /// Batch 39: corrupt epoch weights/suspended error;
    /// legacy empty/bare forms still load.
    #[test]
    fn epoch_weights_corrupt_entries_fail_closed() {
        let (w, s) = parse_epoch_weights_json(&serde_json::json!({})).unwrap();
        assert!(w.is_empty() && s.is_empty());
        let (w, _) = parse_epoch_weights_json(&serde_json::json!({"nusa1a": "60"})).unwrap();
        assert_eq!(w["nusa1a"], 60);
        // Corrupt weight in v1 form: was silently dropped.
        assert!(parse_epoch_weights_json(&serde_json::json!({
            "v": 1, "weights": {"nusa1a": "60", "nusa1b": "abc"},
            "suspended": []
        }))
        .is_err());
        // Corrupt suspended: was silently emptied, which
        // re-included a slashed validator.
        assert!(parse_epoch_weights_json(&serde_json::json!({
            "v": 1, "weights": {"nusa1a": "60"}, "suspended": [42]
        }))
        .is_err());
        // Corrupt bare-map weight + non-object top level.
        assert!(parse_epoch_weights_json(&serde_json::json!({"nusa1a": "-5"})).is_err());
        assert!(parse_epoch_weights_json(&serde_json::json!("junk")).is_err());
        assert!(parse_epoch_weights_json(&serde_json::json!({
            "v": 1, "weights": "junk"
        }))
        .is_err());
    }

    /// Batch 39: tokenomics/UBI present-but-corrupt fields
    /// error instead of resetting to 0 (re-mint / cooldown
    /// bypass / proof reuse); absent fields keep defaults.
    #[test]
    fn tokenomics_ubi_corrupt_fields_fail_closed() {
        let ok = TokenomicsState::from_json(&serde_json::json!({})).unwrap();
        assert_eq!(ok.last_reward_height, 0);
        assert!(TokenomicsState::from_json(&serde_json::json!({
            "last_reward_height": "12"
        }))
        .is_err());
        assert!(TokenomicsState::from_json(&serde_json::json!({
            "genesis_timestamp": "now"
        }))
        .is_err());
        let ok = UbiState::from_json(&serde_json::json!({})).unwrap();
        assert!(ok.verified_identities.is_empty());
        // Corrupt last_claim_ts: was None -> cooldown bypass.
        assert!(UbiState::from_json(&serde_json::json!({
            "verified_identities": {"nusa1a": {"last_claim_ts": "yesterday"}}
        }))
        .is_err());
        assert!(UbiState::from_json(&serde_json::json!({
            "verified_identities": {"nusa1a": {"total_claimed": "lots"}}
        }))
        .is_err());
        // Non-string proof entry: was dropped -> proof reuse.
        assert!(UbiState::from_json(&serde_json::json!({
            "used_proof_ids": {"proof-1": 42}
        }))
        .is_err());
        assert!(UbiState::from_json(&serde_json::json!({
            "total_distributed": "-5"
        }))
        .is_err());
        // Valid round-trip still loads (batch 69: the used
        // proof must belong to an existing identity whose
        // provider:proof_id key binds back to it).
        let mut ubi = UbiState::default();
        ubi.used_proof_ids
            .insert("registry:proof-1".to_string(), "nusa1a".to_string());
        ubi.verified_identities.insert(
            "nusa1a".to_string(),
            UbiIdentityRecord {
                provider: "registry".to_string(),
                proof_id: "proof-1".to_string(),
                verified_at: 100,
                last_claim_ts: None,
                last_claim_height: None,
                total_claimed: 0,
                claim_count: 0,
            },
        );
        let back = UbiState::from_json(&ubi.to_json()).unwrap();
        assert_eq!(back.used_proof_ids.len(), 1);
    }

    /// Batch 39 honest measurement (ignored; run with
    /// `--release -- --ignored --nocapture`): ambient/op
    /// snapshot clone + first-write cost at 50k accounts
    /// with COW shards vs the old O(state) deep clone.
    /// Prints timings; asserts only isolation.
    #[tokio::test]
    #[ignore]
    async fn bench_cow_snapshot_clone_50k_accounts() {
        let state = WorldState::new_in_memory();
        for i in 0..50_000 {
            state
                .create_account(format!("nusa1acct{:06}", i), 1_000_000)
                .await;
        }
        let db_arc = state.mem().unwrap().clone();
        // Committed state: persist/boot leaves dirty sets
        // empty; without this the bench would measure
        // cloning a 50k-entry dirty set on first mark.
        db_arc.lock().unwrap().clear_dirty();
        let t = std::time::Instant::now();
        let mut clones = Vec::new();
        for _ in 0..100 {
            clones.push(db_arc.lock().unwrap().clone());
        }
        println!("100 snapshot clones / 50k accounts: {:?}", t.elapsed());
        drop(clones);
        // Ambient begin (snapshot) + 10 transfers + rollback.
        let t = std::time::Instant::now();
        for _ in 0..100 {
            state.begin_ambient_tx().await.unwrap();
            for i in 0..10 {
                state
                    .transfer_balance(&format!("nusa1acct{:06}", i * 4999), "nusa1acct000001", 1)
                    .await
                    .unwrap();
            }
            state.rollback_ambient_tx().await.unwrap();
        }
        println!(
            "100 ambient begin+10 transfers+rollback / 50k: {:?}",
            t.elapsed()
        );
        assert_eq!(state.get_balance("nusa1acct000001").await, Some(1_000_000));
    }

    /// Batch 38 honest measurement (ignored; run with
    /// `--release -- --ignored --nocapture`): full root
    /// build vs incremental dirty-leaf update at 50k
    /// accounts. Prints timings; asserts only equivalence.
    #[tokio::test]
    #[ignore]
    async fn bench_incremental_root_50k_accounts() {
        let state = WorldState::new_in_memory();
        for i in 0..50_000 {
            state
                .create_account(format!("nusa1acct{:06}", i), 1_000_000)
                .await;
        }
        state
            .save_module_state(
                "token",
                &serde_json::json!({"supply": "50000000000", "holders": 50000}),
            )
            .await
            .unwrap();
        let t = std::time::Instant::now();
        let root = state.state_merkle_root().await.unwrap();
        println!("full build 50k accounts: {:?}", t.elapsed());
        assert_eq!(root, full_root(&state).await);
        // 10 dirty accounts (value-only).
        for i in 0..10 {
            state
                .set_balance(&format!("nusa1acct{:06}", i * 4999), 42)
                .await;
        }
        let t = std::time::Instant::now();
        let root2 = state.state_merkle_root().await.unwrap();
        println!("incremental 10 dirty / 50k: {:?}", t.elapsed());
        assert_eq!(root2, full_root(&state).await);
        println!("stats: {:?}", state.merkle_root_stats());
        // 1 new account (key-set change, suffix rebuild).
        state.create_account("nusa1zzzznew".to_string(), 1).await;
        let t = std::time::Instant::now();
        let root3 = state.state_merkle_root().await.unwrap();
        println!("incremental 1 insert / 50k: {:?}", t.elapsed());
        assert_eq!(root3, full_root(&state).await);
        println!("stats: {:?}", state.merkle_root_stats());
    }
}

#[cfg(test)]
mod batch60_tests {
    use super::*;

    #[test]
    fn batch60_dirty_key_parse_validation() {
        assert_eq!(
            parse_pg_dirty_key("account/nusa1abc"),
            Some(PgDirtyKey::Account("nusa1abc".into()))
        );
        // Addresses/module names may contain slashes: the
        // remainder after the prefix is the raw name.
        assert_eq!(
            parse_pg_dirty_key("module/dex/v2"),
            Some(PgDirtyKey::Module("dex/v2".into()))
        );
        assert_eq!(
            parse_pg_dirty_key("proposal/42"),
            Some(PgDirtyKey::Proposal(42))
        );
        // Voter is raw (unescaped) and may contain slashes.
        assert_eq!(
            parse_pg_dirty_key("vote/7/nusa1a/b"),
            Some(PgDirtyKey::Vote(7, "nusa1a/b".into()))
        );
        assert_eq!(
            parse_pg_dirty_key("validators"),
            Some(PgDirtyKey::Validators)
        );
        assert_eq!(
            parse_pg_dirty_key(PG_MERKLE_FULL_REBUILD_KEY),
            Some(PgDirtyKey::FullRebuild)
        );
        // Corrupt/foreign rows must not parse: caller
        // full-scans (fail-closed), never guesses.
        for bad in [
            "",
            "account/",
            "module/",
            "proposal/",
            "proposal/abc",
            "proposal/1.5",
            "vote/",
            "vote/1",
            "vote/1/",
            "vote/x/nusa1a",
            "validators/extra",
            "unknown/thing",
            "__full_rebuild__/x",
        ] {
            assert_eq!(parse_pg_dirty_key(bad), None, "key {:?}", bad);
        }
    }

    #[test]
    fn batch60_dirty_ddl_covers_every_leaf_table() {
        let ddl = PG_MERKLE_DIRTY_DDL.join("\n");
        // Additive/idempotent migration on a pre-60 DB.
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS merkle_dirty"));
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS merkle_dirty_meta"));
        assert!(ddl.contains("CREATE SEQUENCE IF NOT EXISTS"));
        // Revision bump on conflict: the race-safety core.
        assert!(ddl.contains("ON CONFLICT (dirty_key) DO UPDATE"));
        assert!(ddl.contains("nextval('merkle_dirty_revision_seq')"));
        // Row + TRUNCATE triggers on every table feeding a
        // Merkle leaf; a missing one would silently stale
        // the incremental root.
        for table in [
            "accounts",
            "module_state",
            "governance_proposals",
            "governance_votes",
            "validator_stakes",
            "validator_unbonding",
            "slashed_evidence",
        ] {
            assert!(
                ddl.contains(&format!("AFTER INSERT OR UPDATE OR DELETE ON {}", table)),
                "row trigger missing for {}",
                table
            );
            assert!(
                ddl.contains(&format!("AFTER TRUNCATE ON {}", table)),
                "truncate trigger missing for {}",
                table
            );
        }
        // PK renames record the old key too (leaf delete).
        for old in [
            "OLD.address",
            "OLD.module",
            "OLD.id::text",
            "OLD.proposal_id",
            "OLD.voter",
        ] {
            assert!(ddl.contains(old), "rename handling missing {}", old);
        }
    }

    /// Simulated Postgres state: canonical entries in a
    /// map + a dirty-key set, re-derived exactly the way
    /// `pg_merkle_dirty_updates` derives from SQL rows
    /// (present row = upsert via shared constructor,
    /// absent row = leaf delete, local-only module = no
    /// update). Proves the dirty->apply_updates composition
    /// is byte-identical to the full-scan build over mixed
    /// mutations, including renames and deletes. The SQL
    /// half is covered by the ignored PG test below.
    #[test]
    fn batch60_dirty_incremental_root_matches_full_build() {
        use std::collections::{BTreeMap, BTreeSet};
        // Model rows.
        let mut accounts: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
        let mut modules: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        let mut proposals: BTreeMap<i64, serde_json::Value> = BTreeMap::new();
        let mut votes: BTreeMap<(i64, String), bool> = BTreeMap::new();
        let mut validators = serde_json::json!({"stakes": []});

        let full_entries = |accounts: &BTreeMap<String, (String, String, i64)>,
                            modules: &BTreeMap<String, serde_json::Value>,
                            proposals: &BTreeMap<i64, serde_json::Value>,
                            votes: &BTreeMap<(i64, String), bool>,
                            validators: &serde_json::Value|
         -> Vec<(String, Vec<u8>)> {
            let mut entries = vec![merkle_scheme_entry()];
            for (addr, (bal, nonce, seq)) in accounts {
                entries.push(merkle_account_entry(addr, bal, nonce, *seq));
            }
            for (k, v) in modules {
                if LOCAL_ONLY_MODULE_STATE_KEYS.contains(&k.as_str()) {
                    continue;
                }
                entries.push(merkle_module_entry(k, v));
            }
            entries.push(merkle_validators_entry(validators));
            for p in proposals.values() {
                entries.push(merkle_proposal_entry(p));
            }
            for ((id, voter), vote_for) in votes {
                entries.push(merkle_vote_entry(*id, voter, *vote_for));
            }
            entries
        };

        // Seed + first full build (the boot root).
        for i in 0..40 {
            accounts.insert(
                format!("nusa1acct{:03}", i),
                (format!("{}", 1000 + i), "0".into(), 0),
            );
        }
        modules.insert("token".into(), serde_json::json!({"supply": "5"}));
        proposals.insert(
            1,
            serde_json::json!({"id": 1, "title": "t", "votes_for": 0}),
        );
        votes.insert((1, "nusa1acct000".into()), true);
        let entries = full_entries(&accounts, &modules, &proposals, &votes, &validators);
        let mut tree = super::super::merkle::IncrementalTree::build(&entries);

        // Deterministic pseudo-random mutation rounds; each
        // round records dirty keys the way the triggers do.
        let mut rng: u64 = 0x60_60_60_60;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for round in 0..60 {
            let mut dirty: BTreeSet<String> = BTreeSet::new();
            for _ in 0..12 {
                match next() % 9 {
                    0 => {
                        // Balance change / new account.
                        let addr = format!("nusa1acct{:03}", next() % 48);
                        accounts
                            .insert(addr.clone(), (format!("{}", next() % 99999), "1".into(), 3));
                        dirty.insert(format!("account/{}", addr));
                    }
                    1 => {
                        // Account delete.
                        let addr = format!("nusa1acct{:03}", next() % 48);
                        accounts.remove(&addr);
                        dirty.insert(format!("account/{}", addr));
                    }
                    2 => {
                        // Account rename: old + new dirty.
                        let old = format!("nusa1acct{:03}", next() % 48);
                        let new = format!("nusa1renamed{:03}", next() % 8);
                        if let Some(row) = accounts.remove(&old) {
                            accounts.insert(new.clone(), row);
                        }
                        dirty.insert(format!("account/{}", old));
                        dirty.insert(format!("account/{}", new));
                    }
                    3 => {
                        let module = ["token", "dex", "lending"][(next() % 3) as usize];
                        modules.insert(
                            module.into(),
                            serde_json::json!({"round": round, "v": next() % 100}),
                        );
                        dirty.insert(format!("module/{}", module));
                    }
                    4 => {
                        // Local-only module write: dirty row
                        // exists, leaf must never appear.
                        let local = LOCAL_ONLY_MODULE_STATE_KEYS[0];
                        modules.insert(local.into(), serde_json::json!({"local": round}));
                        dirty.insert(format!("module/{}", local));
                    }
                    5 => {
                        let id = (next() % 5) as i64 + 1;
                        proposals.insert(
                            id,
                            serde_json::json!({
                                "id": id, "title": "t",
                                "votes_for": next() % 10,
                            }),
                        );
                        dirty.insert(format!("proposal/{}", id));
                    }
                    6 => {
                        let id = (next() % 5) as i64 + 1;
                        let voter = format!("nusa1voter/{:02}", next() % 6);
                        if next() % 4 == 0 {
                            votes.remove(&(id, voter.clone()));
                        } else {
                            votes.insert((id, voter.clone()), next() % 2 == 0);
                        }
                        dirty.insert(format!("vote/{}/{}", id, voter));
                    }
                    7 => {
                        validators = serde_json::json!({
                            "stakes": [{"validator": "nusa1val",
                                        "stake": format!("{}", next() % 5000)}]
                        });
                        dirty.insert("validators".into());
                    }
                    _ => {
                        // Module delete.
                        let module = ["token", "dex", "lending"][(next() % 3) as usize];
                        modules.remove(module);
                        dirty.insert(format!("module/{}", module));
                    }
                }
            }
            // Re-derive updates from dirty keys (mirror of
            // pg_merkle_dirty_updates semantics).
            let mut updates: Vec<(String, Option<Vec<u8>>)> = Vec::new();
            for key in &dirty {
                match parse_pg_dirty_key(key).expect("simulated dirty key") {
                    PgDirtyKey::Account(addr) => match accounts.get(&addr) {
                        Some((bal, nonce, seq)) => {
                            let (k, v) = merkle_account_entry(&addr, bal, nonce, *seq);
                            updates.push((k, Some(v)));
                        }
                        None => updates.push((format!("account/{}", addr), None)),
                    },
                    PgDirtyKey::Module(module) => {
                        if LOCAL_ONLY_MODULE_STATE_KEYS.contains(&module.as_str()) {
                            continue;
                        }
                        match modules.get(&module) {
                            Some(value) => {
                                let (k, v) = merkle_module_entry(&module, value);
                                updates.push((k, Some(v)));
                            }
                            None => updates.push((format!("module/{}", module), None)),
                        }
                    }
                    PgDirtyKey::Proposal(id) => match proposals.get(&id) {
                        Some(p) => {
                            let (k, v) = merkle_proposal_entry(p);
                            updates.push((k, Some(v)));
                        }
                        None => updates.push((format!("governance/proposal/{}", id), None)),
                    },
                    PgDirtyKey::Vote(id, voter) => {
                        let (k, v) = merkle_vote_entry(
                            id,
                            &voter,
                            votes.get(&(id, voter.clone())).copied().unwrap_or(false),
                        );
                        let value = votes.contains_key(&(id, voter)).then_some(v);
                        updates.push((k, value));
                    }
                    PgDirtyKey::Validators => {
                        let (k, v) = merkle_validators_entry(&validators);
                        updates.push((k, Some(v)));
                    }
                    PgDirtyKey::AuthNonce(_, _) => panic!("auth nonce not simulated here"),
                    PgDirtyKey::FullRebuild => {
                        panic!("sentinel not simulated here")
                    }
                }
            }
            tree.apply_updates(updates);
            let entries = full_entries(&accounts, &modules, &proposals, &votes, &validators);
            let full = super::super::merkle::IncrementalTree::build(&entries);
            assert_eq!(
                tree.root_hex(),
                full.root_hex(),
                "round {}: dirty-incremental root != full-scan root",
                round
            );
            assert_eq!(tree.leaf_count(), full.leaf_count());
        }
    }

    /// Postgres dirty-tracking integration test. Ignored by
    /// default; run against a scratch DB:
    ///   NUSA_TEST_DATABASE_URL=postgres://... \
    ///     cargo test pg_merkle_dirty -- --ignored --nocapture
    /// Proves: incremental root == full-scan root after
    /// API + raw-SQL writes, dirty rows are consumed,
    /// ambient rollback restores dirty + root, a corrupt
    /// dirty row and a TRUNCATE both fall back to a
    /// correct full-scan root, and an owner steal forces
    /// a full scan instead of trusting a stale base.
    #[tokio::test]
    #[ignore]
    async fn pg_merkle_dirty_tracking_root_equivalence() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        std::env::set_var("NUSA_STORAGE", "postgres");
        let state = WorldState::new_postgres().await;
        let pool = state.pool().expect("postgres pool");
        let full_root = |state: &WorldState| {
            let state = state.clone();
            async move {
                let entries = state.state_merkle_entries().await.unwrap();
                format!(
                    "0x{}",
                    super::super::merkle::IncrementalTree::build(&entries).root_hex()
                )
            }
        };
        let dirty_count = |pool: &PgPool| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM merkle_dirty")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };

        state.create_account("nusa1dirtya".to_string(), 1000).await;
        state.create_account("nusa1dirtyb".to_string(), 2000).await;
        // First root: full scan (boot), consumes capture.
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            full_root(&state).await
        );
        assert_eq!(dirty_count(&pool).await, 0);

        // API write + raw-SQL write (trigger must catch
        // both), then incremental root == full scan.
        state.set_balance("nusa1dirtya", 777).await;
        sqlx::query(
            "INSERT INTO accounts (address, balance, nonce, sequence) \
             VALUES ('nusa1rawsql', 42, 0, 0) \
             ON CONFLICT (address) DO UPDATE SET balance = 42",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("DELETE FROM accounts WHERE address = 'nusa1dirtyb'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(dirty_count(&pool).await > 0);
        let (full_before, incr_before, _, _) = state.merkle_root_stats();
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            full_root(&state).await
        );
        let (full_after, incr_after, _, _) = state.merkle_root_stats();
        assert_eq!(full_after, full_before, "must not full-build");
        assert_eq!(incr_after, incr_before + 1, "must go incremental");
        assert_eq!(dirty_count(&pool).await, 0);

        // Ambient rollback: speculative root inside the tx,
        // then rollback restores dirty rows and the root.
        // Batch 80 regression: the dirty set is EMPTY here
        // (consumed by the root above), which is exactly
        // the consensus shape — prev-hash root, speculative
        // execution, post-hash root, rollback. The old code
        // advanced the in-memory cached tree to the
        // speculative tree and consumed the speculative
        // dirty rows inside the tx; rollback restored the
        // balance but deleted those dirty rows with the
        // tx, so the next root returned the speculative
        // root as the committed root (module-state
        // divergence / livelock at 400/600 tx per block).
        let root_committed = state.state_merkle_root().await.unwrap();
        assert_eq!(dirty_count(&pool).await, 0);
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1dirtya", 1).await;
        let speculative = state.state_merkle_root().await.unwrap();
        assert_ne!(speculative, root_committed);
        assert_eq!(speculative, full_root(&state).await);
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            root_committed,
            "root after speculative rollback must be the committed root"
        );
        assert_eq!(dirty_count(&pool).await, 0);

        // A second, different speculation after the first
        // rollback must not compound the poisoning: each
        // validator speculates on competing proposals with
        // different post roots before one finalizes.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1dirtya", 2).await;
        let speculative2 = state.state_merkle_root().await.unwrap();
        assert_ne!(speculative2, root_committed);
        assert_ne!(speculative2, speculative);
        state.rollback_ambient_tx().await.unwrap();
        assert_eq!(state.state_merkle_root().await.unwrap(), root_committed);
        assert_eq!(dirty_count(&pool).await, 0);

        // Commit path: root inside the tx, then commit —
        // the first root after commit re-derives the dirty
        // keys the in-tx root deliberately did not consume
        // and must land on exactly the in-tx root.
        state.begin_ambient_tx().await.unwrap();
        state.set_balance("nusa1dirtya", 4242).await;
        let in_tx_root = state.state_merkle_root().await.unwrap();
        assert_ne!(in_tx_root, root_committed);
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.state_merkle_root().await.unwrap(), in_tx_root);
        assert_eq!(in_tx_root, full_root(&state).await);
        assert_eq!(dirty_count(&pool).await, 0);

        // Corrupt dirty row: explicit full-scan fallback,
        // correct root, row consumed.
        sqlx::query(
            "INSERT INTO merkle_dirty (dirty_key, revision) \
             VALUES ('bogus/key', 999999) \
             ON CONFLICT (dirty_key) DO UPDATE SET revision = 999999",
        )
        .execute(&pool)
        .await
        .unwrap();
        state.set_balance("nusa1dirtya", 555).await;
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            full_root(&state).await
        );
        assert_eq!(dirty_count(&pool).await, 0);

        // TRUNCATE sentinel: full rebuild, correct root.
        sqlx::query("TRUNCATE governance_votes")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            full_root(&state).await
        );
        assert_eq!(dirty_count(&pool).await, 0);

        // Owner steal (another process claimed the DB and
        // may have consumed dirty rows): next root must
        // full-scan + re-claim, never trust the stale base.
        sqlx::query(
            "UPDATE merkle_dirty_meta SET owner = 'other-process' \
             WHERE id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE accounts SET balance = 31337 \
             WHERE address = 'nusa1dirtya'",
        )
        .execute(&pool)
        .await
        .unwrap();
        // Simulate the other process consuming the dirty
        // row this process never saw.
        sqlx::query("DELETE FROM merkle_dirty")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            state.state_merkle_root().await.unwrap(),
            full_root(&state).await
        );
    }
}
