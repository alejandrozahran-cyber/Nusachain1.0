#![allow(dead_code)]

//! Phase 3: real P2P networking + minimal BFT quorum consensus.
//!
//! Wire protocol: newline-delimited JSON over TCP (one JSON object per
//! line, `type` tag). Messages: hello, status, tx, proposal, vote,
//! get_blocks, blocks. Peers handshake with node id + genesis hash +
//! height/tip; a mismatched genesis hash is rejected and the connection
//! closed. Pending txs and proposals/votes are gossiped; a node behind
//! its peers requests missing blocks and applies them after validating
//! sequential height, prev_hash linkage, block hash recomputation and
//! (in validator mode) a 2f+1 precommit quorum.
//!
//! Consensus (honest naming): this is a *minimal BFT quorum* protocol —
//! deterministic round-robin proposer per (height, round), prevote then
//! precommit, block finalized only with floor(2n/3)+1 distinct validator
//! precommit signatures, round timeout = view change to the next
//! proposer. It is NOT TurboBFT (the orphaned Go turbobft.go simulation
//! is not used). Epoch 0 uses the static configured validator set;
//! subsequent epochs use the locally committed stake-derived set.
//!
//! Env config:
//! - VALIDATORS="nusa1...,nusa1...,nusa1..." ordered validator set.
//!   Non-empty enables consensus mode (old single producer disabled).
//! - VALIDATOR_PRIVKEY=<hex32> this node's validator key (omit for a
//!   sync-only / non-validator node).
//! - P2P_LISTEN=127.0.0.1:30301, P2P_PEERS=127.0.0.1:30302,...
//! - NODE_ID=<name> (default: validator address or "node").
//! - CONSENSUS_ROUND_TIMEOUT_MS (default 3000).
//!
//! Phase 5: proposals (v3) commit to the post-execution module
//! state hash; validators speculatively execute txs+ops and only
//! prevote on an exact hash match (mismatch = no vote, round
//! timeout/view-change to the next proposer). Phase 6: speculative
//! execution and block apply run in one ambient Postgres
//! transaction (always rolled back for speculation; commit-or-
//! nothing for apply, crash-safe). Pending module ops/receipts
//! persist in Postgres and recovered ops are re-gossiped. Validator
//! set = static VALIDATORS merged with staked >= MIN_VALIDATOR_STAKE
//! (batch 22 default 1000 ZRAX = 1_000_000_000_000_000 units;
//! static set is only replaced once >= 4 stakers and at least as
//! many stakers as static validators qualify), suspended excluded,
//! taking effect at EPOCH_BLOCKS boundaries (default 100).
//! Phase 6: quorum is stake-weighted (`bft::vote_tally`, threshold
//! floor(2*total/3)+1) using weights + suspended set snapshotted
//! into `validator_epochs` at each epoch boundary — never live
//! stakes mid-epoch. Missing or invalid later epoch records stop
//! consensus instead of choosing a substitute set. Epoch 0 and
//! all-equal weights use the strict floor(2n/3)+1 count quorum.
//! `GET /p2p/status`
//! exposes `validator_weights`, `suspended_validators`,
//! `weighted_quorum`, `total_weight`, `quorum_threshold_weight`,
//! plus batch-22 `config_hash` / `min_block_time_secs`.
//! Batch 22: consensus minimum block time (env
//! `NUSA_MIN_BLOCK_TIME_SECS`, default 12s, production floor 6s)
//! bounds emission; the hello handshake carries a config hash
//! over consensus parameters and mismatched peers are rejected.
//! Test-only: NUSA_TAMPER_POST_STATE_HASH=1 makes this node propose
//! a wrong post-state hash; NUSA_FAIL_APPLY_AT injects apply
//! failures; NUSA_CRASH_APPLY_AT / NUSA_PAUSE_APPLY_AT inject
//! mid-apply crash (see module_log::crash_point).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, Semaphore};

use super::local_timings::{measure, Stage};
use crate::consensus::bft::{
    check_equivocation, has_round_skip_quorum, proposer_for_weighted,
    sign_proposal_with_commit_and_weights, sign_vote_with_state_hash, verify_polka_votes,
    vote_tally, vote_tally_certified, weights_from_stakes, weights_hash, BftLockState,
    EvidenceMessage, Proposal, ValidatorWeights, Vote, VotePhase, VoteRecordOutcome, VoteTracker,
};
#[cfg(test)]
use crate::consensus::bft::{sign_proposal_v3, sign_vote};
use crate::core::auth;
use crate::core::module_log::{
    crash_point, execute_block_effects_with_context_and_hook, execution_guard, fail_point,
    is_validator_path, post_state_hash_matches, speculative_execute_with_context,
    verify_module_ops_parallel, with_block_tx, AdmitOutcome, ModuleDispatch, ModuleMempool,
    ModuleOp, ModuleRestoreHook, TxKind,
};
use crate::core::state::{genesis_block_hash, ExportedStateSnapshot, ValidatorStake};
use crate::core::{Block, Mempool, NusaTxV1, TransactionExecutor, WorldState};

pub const MAX_P2P_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const P2P_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const P2P_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_P2P_PEERS: usize = 128;
pub const MAX_P2P_PEERS_PER_IP: usize = 4;
/// Per-authenticated-connection gossip admission budget. These are
/// local anti-spam policies, not consensus validation limits. Allow
/// two full block byte budgets and up to a block's combined tx+op
/// count within each 12-second window; consensus/sync messages do
/// not consume the gossip budget.
const GOSSIP_WINDOW: Duration = Duration::from_secs(12);
const MAX_GOSSIP_MESSAGES: usize = 5_000;
const MAX_GOSSIP_BYTES: usize = 8 * 1024 * 1024;

struct GossipBudget {
    start: Instant,
    messages: usize,
    bytes: usize,
}

impl GossipBudget {
    fn new(now: Instant) -> Self {
        Self {
            start: now,
            messages: 0,
            bytes: 0,
        }
    }

    fn admit(&mut self, now: Instant, bytes: usize) -> bool {
        if now.saturating_duration_since(self.start) >= GOSSIP_WINDOW {
            *self = Self::new(now);
        }
        let Some(total) = self.bytes.checked_add(bytes) else {
            return false;
        };
        if self.messages >= MAX_GOSSIP_MESSAGES || total > MAX_GOSSIP_BYTES {
            return false;
        }
        self.messages += 1;
        self.bytes = total;
        true
    }
}

// Local transport bounds only; not part of replicated block validation.
// A queued/in-flight response owns one global slot until socket drain or
// disconnect. Per connection, permit at most one such response and one
// database read attempt per second (status retries normally arrive every 2s).
const MAX_OUTBOUND_SYNC_RESPONSES: usize = 4;
const SYNC_REQUEST_COOLDOWN: Duration = Duration::from_secs(1);

#[derive(Default)]
struct SyncResponseBudget {
    last_attempt: Option<Instant>,
    in_flight: Option<Weak<OwnedSemaphorePermit>>,
}

impl SyncResponseBudget {
    fn try_admit(
        &mut self,
        now: Instant,
        slots: &Arc<Semaphore>,
    ) -> Option<Arc<OwnedSemaphorePermit>> {
        if self.in_flight.as_ref().and_then(Weak::upgrade).is_some()
            || self
                .last_attempt
                .is_some_and(|last| now.saturating_duration_since(last) < SYNC_REQUEST_COOLDOWN)
        {
            return None;
        }
        self.last_attempt = Some(now);
        let permit = Arc::new(slots.clone().try_acquire_owned().ok()?);
        self.in_flight = Some(Arc::downgrade(&permit));
        Some(permit)
    }
}

pub const MAX_TXS_PER_BLOCK: usize = 2_500;
pub const MAX_OPS_PER_BLOCK: usize = 2_500;
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SYNC_BLOCKS_PER_MSG: usize = 100;
pub const MAX_ROUND_SKIP_LOOKAHEAD: u64 = 16;
pub const MAX_PROPOSAL_TIME_DRIFT_SECS: i64 = 60;
pub const DEFAULT_MAX_ACTIVE_VALIDATORS: usize = 50;
/// Batch 43 caps: BFT vote traffic is O(n^2) in the active set
/// and a round timeout of 0 view-changes in a busy storm while
/// a huge one stalls liveness; both were env-unbounded.
pub const MAX_ACTIVE_VALIDATORS_CAP: usize = 128;
pub const MAX_ROUND_TIMEOUT_MS: u64 = 60_000;
pub const MIN_ROUND_TIMEOUT_MS: u64 = 250;
pub const MAX_PEX_PEERS_PER_RESPONSE: usize = 32;
pub const PEX_COOLDOWN_SECS: u64 = 30;
pub const PEER_BAN_SCORE_THRESHOLD: i32 = -100;
pub const PEER_INVALID_FRAME_PENALTY: i32 = -25;
pub const PEER_PEX_ABUSE_PENALTY: i32 = -15;
pub const MAX_KNOWN_PEERS: usize = 512;
pub const SNAPSHOT_CHUNK_BYTES: usize = 512 * 1024;
pub const MAX_SNAPSHOT_CHUNKS: usize = 64;
pub const MAX_SNAPSHOT_WIRE_BYTES: usize = SNAPSHOT_CHUNK_BYTES * MAX_SNAPSHOT_CHUNKS;
const MAX_INBOUND_SNAPSHOT_TRANSFERS: usize = 4;
pub(crate) const MAX_OUTBOUND_SNAPSHOT_TRANSFERS: usize = 2;
const SNAPSHOT_REQUEST_TTL: Duration = Duration::from_secs(60);
const MAX_SNAPSHOT_METADATA_BYTES: usize = 128;
pub const FAST_SYNC_LAG_THRESHOLD: u64 = 50;
/// Batch 71: canonical block time LOCKED by Founder Zahran
/// at 12s with the option-A emission retune (5 ZRAX reward,
/// halving every 1,400,000 blocks; era = 222.2 days). Bounds
/// emission to <= 7,200 blocks/day (<= 36,000 ZRAX/day in
/// era 0) while keeping per-block capacity (2,500 txs) far
/// above the measured ~149 finalized TPS.
pub const DEFAULT_MIN_BLOCK_TIME_SECS: i64 = crate::core::state::BLOCK_TIME_SECS;
/// Batch 71: production/mainnet/testnet fail-closed floor
/// for `NUSA_MIN_BLOCK_TIME_SECS` is the canonical 12s
/// itself: env values below it are clamped up, never
/// honoured, so production emission rate cannot be doubled
/// by a stale env file. Dev (no production network markers)
/// may override lower, including in tests. Raising it in
/// production is a config-hash change (all peers agree).
pub const PRODUCTION_MIN_BLOCK_TIME_FLOOR_SECS: i64 = 12;
/// Batch 22: default minimum validator stake, 1000 ZRAX in base
/// units (matches validator-kit). Env `MIN_VALIDATOR_STAKE`
/// overrides in dev; production clamps below-default values up.
pub const DEFAULT_MIN_VALIDATOR_STAKE: u128 = 1_000_000_000_000_000;
/// Batch 22: minimum number of eligible stakers before the
/// stake-derived set may replace the static VALIDATORS set (and
/// it must also be at least the static set size). Below that,
/// static + stakers are merged, so 1 staker cannot take over.
pub const MIN_STAKERS_TO_REPLACE_STATIC: usize = 4;

/// Production-like network markers for batch-22 parameter floors:
/// `NUSA_NETWORK=mainnet|testnet` or `NUSA_PRODUCTION=true|1`.
/// (Non-empty VALIDATORS alone is not production here, so a local
/// dev BFT network can still override parameters; the config
/// hash handshake keeps every peer on identical values.)
pub fn production_network(get: &impl Fn(&str) -> Option<String>) -> bool {
    get("NUSA_NETWORK")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
        })
        .unwrap_or(false)
        || get("NUSA_PRODUCTION")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false)
}

/// Resolve `NUSA_MIN_BLOCK_TIME_SECS`: default 12s;
/// production clamps to the canonical 12s floor
/// (fail-closed, batch 71); dev may go lower (>= 0,
/// timestamps must still strictly increase).
pub fn resolve_min_block_time_secs(raw: Option<&str>, production: bool) -> i64 {
    // Batch 43: upper safety bound only (1h); the actual block
    // time remains the Founder's open decision.
    let v = raw
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(DEFAULT_MIN_BLOCK_TIME_SECS)
        .clamp(0, 3_600);
    if production {
        v.max(PRODUCTION_MIN_BLOCK_TIME_FLOOR_SECS)
    } else {
        v
    }
}

/// Resolve `MIN_VALIDATOR_STAKE`: default 1000 ZRAX; production
/// clamps below-default values up to the default.
pub fn resolve_min_validator_stake(raw: Option<&str>, production: bool) -> u128 {
    let v = raw
        .and_then(|v| v.trim().parse::<u128>().ok())
        .unwrap_or(DEFAULT_MIN_VALIDATOR_STAKE);
    if production {
        v.max(DEFAULT_MIN_VALIDATOR_STAKE)
    } else {
        v
    }
}

/// Batch 42: env usize clamped to [1, cap]; absent/invalid/0
/// falls back to cap (the previous default for peer limits).
pub fn resolve_capped_usize(raw: Option<&str>, cap: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(cap))
        .unwrap_or(cap)
}

/// Batch 43: `MAX_ACTIVE_VALIDATORS` resolver shared by p2p
/// config and the producer's epoch derivation.
pub fn resolve_max_active_validators(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(MAX_ACTIVE_VALIDATORS_CAP))
        .unwrap_or(DEFAULT_MAX_ACTIVE_VALIDATORS)
}

/// Batch 43: `CONSENSUS_ROUND_TIMEOUT_MS` clamped to
/// [250, 60_000] ms; absent/invalid/0 keeps the 3s default.
pub fn resolve_round_timeout_ms(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.clamp(MIN_ROUND_TIMEOUT_MS, MAX_ROUND_TIMEOUT_MS))
        .unwrap_or(3_000)
}

/// Batch 85: BFT round timeout grows with the round
/// (Tendermint-style). A fixed 3s timeout livelocked 800-tx
/// blocks: speculative validation of a large block takes
/// longer than one round on shared hardware, every view
/// change discarded the proposal being validated, and the
/// next proposer restarted validation from zero forever.
/// Later rounds get proportionally more time (capped), so a
/// large-but-valid block eventually gets a round long
/// enough to prevote in.
pub fn round_timeout_for_round(base: Duration, round: u64) -> Duration {
    let factor = round.saturating_add(1).min(20);
    let scaled = base.saturating_mul(factor as u32);
    scaled.min(Duration::from_millis(MAX_ROUND_TIMEOUT_MS))
}

pub fn max_txs_per_block() -> usize {
    std::env::var("MAX_TXS_PER_BLOCK")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, MAX_TXS_PER_BLOCK))
        .unwrap_or(MAX_TXS_PER_BLOCK)
}

pub fn max_ops_per_block() -> usize {
    std::env::var("MAX_OPS_PER_BLOCK")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, MAX_OPS_PER_BLOCK))
        .unwrap_or(MAX_OPS_PER_BLOCK)
}

pub fn max_block_bytes() -> usize {
    std::env::var("MAX_BLOCK_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1024, MAX_BLOCK_BYTES))
        .unwrap_or(MAX_BLOCK_BYTES)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockPayload {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp: i64,
    pub proposer: String,
    #[serde(default)]
    pub block_proposer: Option<String>,
    pub round: u64,
    /// Raw signed txs, 0x hex.
    pub txs: Vec<String>,
    /// Precommit votes that finalized this block (empty in single-node
    /// producer/miner mode).
    pub precommits: Vec<Vote>,
    /// Phase 4: signed module ops executed in this block, in order
    /// (after native txs). Default empty for pre-phase-4 payloads.
    #[serde(default)]
    pub module_ops: Vec<ModuleOp>,
    /// Phase 4: module state hash at the parent tip (committed in
    /// the proposal signature).
    #[serde(default)]
    pub module_state_hash_prev: String,
    /// Phase 4: module state hash after executing this block,
    /// computed locally by the applying node. A syncing node compares
    /// its own computed hash against the payload's and logs divergence.
    #[serde(default)]
    pub module_state_hash: String,
    /// Phase 5: post-execution hash committed in the proposal
    /// signature (v3) and verified by speculative execution before
    /// prevote; apply re-checks it and rolls back on mismatch.
    /// Empty for pre-phase-5 payloads.
    #[serde(default)]
    pub module_state_hash_post: String,
    /// Deterministic sorted unique precommit signers from `height - 1`.
    #[serde(default)]
    pub last_commit_signers: Vec<String>,
    /// Batch 20: signed prev-block precommits backing
    /// `last_commit_signers` (see Proposal::last_commit_votes).
    #[serde(default)]
    pub last_commit_votes: Vec<Vote>,
}

/// Batch 37: parse stored sync payloads into the contiguous
/// prefix a syncing peer can actually apply. A corrupt stored
/// payload used to be silently skipped (`filter_map(.ok())`),
/// handing the peer a non-contiguous batch whose apply then
/// failed on the gap with no trace on the serving node.
/// Now: stop at the first corrupt (or height-mismatched)
/// payload, return the prefix plus `(height, error)` so the
/// caller logs it loudly; the peer syncs what is intact and
/// the operator sees the corruption.
fn parse_sync_payloads(
    rows: Vec<(u128, serde_json::Value)>,
) -> (Vec<BlockPayload>, Option<(u128, String)>) {
    let mut blocks = Vec::with_capacity(rows.len());
    for (height, value) in rows {
        match serde_json::from_value::<BlockPayload>(value) {
            Ok(payload) if payload.height as u128 == height => blocks.push(payload),
            Ok(payload) => {
                return (
                    blocks,
                    Some((
                        height,
                        format!(
                            "stored payload height {} != row height {}",
                            payload.height, height
                        ),
                    )),
                );
            }
            Err(e) => return (blocks, Some((height, e.to_string()))),
        }
    }
    (blocks, None)
}

/// Incrementally encode the same Blocks JSON as serde's enum encoding,
/// subject to the receiver's existing byte and count limits. The terminating
/// newline is not counted by read_bounded_line. Serialize at most one next
/// row under the remaining byte budget, not a full oversized response.
struct SyncFrameBuilder {
    bytes: Vec<u8>,
    cap: usize,
    count: usize,
}

struct BoundedSyncRow {
    bytes: Vec<u8>,
    remaining: usize,
}

impl std::io::Write for BoundedSyncRow {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.remaining {
            return Err(std::io::Error::other(
                "sync row exceeds remaining frame budget",
            ));
        }
        self.bytes.extend_from_slice(data);
        self.remaining -= data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SyncFrameBuilder {
    const PREFIX: &'static [u8] = b"{\"type\":\"blocks\",\"blocks\":[";
    const SUFFIX: &'static [u8] = b"]}";

    fn new(cap: usize) -> Result<Self, String> {
        if cap < Self::PREFIX.len() + Self::SUFFIX.len() {
            return Err("sync frame cap cannot contain envelope".into());
        }
        Ok(Self {
            bytes: Self::PREFIX.to_vec(),
            cap,
            count: 0,
        })
    }

    /// Ok(false) is an ordinary full prefix, not a corrupt row. If even
    /// the first row cannot fit, report it instead of emitting an empty
    /// response or silently skipping it.
    fn push(&mut self, block: &BlockPayload) -> Result<bool, String> {
        if self.count >= MAX_SYNC_BLOCKS_PER_MSG {
            return Ok(false);
        }
        let comma = usize::from(self.count != 0);
        let remaining = self
            .cap
            .saturating_sub(self.bytes.len() + comma + Self::SUFFIX.len());
        let mut row = BoundedSyncRow {
            bytes: Vec::new(),
            remaining,
        };
        if let Err(e) = serde_json::to_writer(&mut row, block) {
            if self.count == 0 || !e.is_io() {
                return Err(e.to_string());
            }
            return Ok(false);
        }
        if comma != 0 {
            self.bytes.push(b',');
        }
        self.bytes.extend_from_slice(&row.bytes);
        self.count += 1;
        Ok(true)
    }

    fn finish(mut self) -> Result<Option<String>, String> {
        if self.count == 0 {
            return Ok(None);
        }
        self.bytes.extend_from_slice(Self::SUFFIX);
        String::from_utf8(self.bytes)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

/// Read exact contiguous heights one at a time. This bounds retained DB rows
/// to one plus the wire-sized prefix, avoids cloning up to 100 large payloads,
/// and never advances past a missing/corrupt/non-fitting block. Catch-up uses
/// the existing periodic GetBlocks with the receiver's next height.
async fn build_sync_frame(
    state: &WorldState,
    from_height: u64,
    cap: usize,
) -> (Option<String>, Option<(u128, String)>) {
    let mut builder = match SyncFrameBuilder::new(cap) {
        Ok(value) => value,
        Err(e) => return (None, Some((from_height as u128, e))),
    };
    let mut issue = None;
    let mut height = from_height;
    while builder.count < MAX_SYNC_BLOCKS_PER_MSG {
        let value = match state.load_block_payload(height as u128).await {
            Ok(Some(value)) => value,
            Ok(None) => break,
            Err(e) => {
                issue = Some((height as u128, e));
                break;
            }
        };
        let (mut blocks, corrupt) = parse_sync_payloads(vec![(height as u128, value)]);
        if let Some(e) = corrupt {
            issue = Some(e);
            break;
        }
        let Some(block) = blocks.pop() else {
            break;
        };
        match builder.push(&block) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                issue = Some((height as u128, e));
                break;
            }
        }
        let Some(next) = height.checked_add(1) else {
            break;
        };
        height = next;
    }
    match builder.finish() {
        Ok(frame) => (frame, issue),
        Err(e) => (None, Some((height as u128, e))),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum P2pMessage {
    Hello {
        node_id: String,
        genesis_hash: String,
        height: u64,
        tip_hash: String,
        validator: Option<String>,
        #[serde(default)]
        pubkey: String,
        #[serde(default)]
        challenge: String,
        #[serde(default)]
        listen_addr: Option<String>,
        /// Batch 22: consensus config hash (see
        /// `ConsensusConfig::config_hash`). Empty = pre-batch-22
        /// peer; rejected like a mismatch (fail-closed).
        #[serde(default)]
        config_hash: String,
    },
    HelloAuth {
        challenge: String,
        signature: String,
    },
    Status {
        node_id: String,
        height: u64,
        tip_hash: String,
    },
    GetPeers,
    Peers {
        addrs: Vec<String>,
    },
    Tx {
        raw: String,
    },
    /// Phase 4: gossip of a signed module op awaiting inclusion.
    ModuleOp {
        op: ModuleOp,
    },
    Proposal {
        proposal: Proposal,
    },
    Vote {
        vote: Vote,
    },
    GetBlocks {
        from_height: u64,
    },
    Blocks {
        blocks: Vec<BlockPayload>,
    },
    GetSnapshot {
        height: Option<u64>,
    },
    SnapshotChunk {
        height: u64,
        block_hash: String,
        module_state_hash_post: String,
        chunk_index: u32,
        total_chunks: u32,
        total_hash: String,
        data_hex: String,
    },
}

#[derive(Clone)]
pub struct ConsensusConfig {
    pub validators: Vec<String>,
    pub signing_key: Option<SigningKey>,
    pub listen: Option<SocketAddr>,
    pub peers: Vec<SocketAddr>,
    pub seed_peers: Vec<SocketAddr>,
    pub private_peers: Vec<SocketAddr>,
    pub sentry_mode: bool,
    pub private_peers_only: bool,
    pub advertise_addr: Option<SocketAddr>,
    pub max_active_validators: usize,
    pub node_id: String,
    pub round_timeout: Duration,
    /// Freshness window for signed module ops at admission/gossip.
    pub auth_window_secs: i64,
    /// Phase 5: blocks per epoch; validator-set changes take effect
    /// at epoch boundaries. Env EPOCH_BLOCKS, default 100.
    pub epoch_blocks: u64,
    /// Phase 5: minimum locked stake (base units) to join the
    /// active set at an epoch boundary. Env MIN_VALIDATOR_STAKE,
    /// batch-22 default 1000 ZRAX (production floor = default).
    pub min_validator_stake: u128,
    /// Batch 22: consensus minimum block time in seconds. A
    /// proposal/block timestamp must be >= parent + this, and an
    /// honest proposer waits until wall-clock reaches that bound.
    /// Env NUSA_MIN_BLOCK_TIME_SECS, default 12, production
    /// floor 6 (see resolve_min_block_time_secs).
    pub min_block_time_secs: i64,
    /// Phase 5 test-only: propose a wrong post-state hash.
    pub tamper_post_state_hash: bool,
    /// Maximum total inbound P2P connections.
    pub max_peers: usize,
    /// Maximum concurrent inbound P2P connections from a single IP.
    pub max_peers_per_ip: usize,
}

/// Production BFT requires at least four distinct canonical genesis validators.
pub const MIN_PRODUCTION_GENESIS_VALIDATORS: usize = 4;

fn validate_production_genesis_validators(
    validators: &[String],
    max_active_validators: usize,
    production: bool,
) -> Result<(), String> {
    if !production {
        return Ok(());
    }
    if validators.len() < MIN_PRODUCTION_GENESIS_VALIDATORS {
        return Err(format!(
            "production requires at least {MIN_PRODUCTION_GENESIS_VALIDATORS} genesis validators"
        ));
    }
    if max_active_validators < validators.len() {
        return Err("MAX_ACTIVE_VALIDATORS must cover the complete genesis validator set".into());
    }
    let mut seen = HashSet::new();
    for address in validators {
        let raw = NusaTxV1::address_to_bytes(address)
            .map_err(|_| "VALIDATORS contains an invalid account address".to_string())?;
        if NusaTxV1::address_from_account_bytes(&raw).as_str() != address.as_str() {
            return Err("VALIDATORS must use canonical nusa1 addresses".into());
        }
        if !seen.insert(raw) {
            return Err("VALIDATORS contains a duplicate account address".into());
        }
    }
    Ok(())
}

// DNS is resolved once at startup only for operator-configured public
// endpoints, never for unauthenticated peer messages or private allowlists.
// The wire protocol and consensus configuration still use SocketAddr.
const MAX_DNS_ADDRESSES_PER_HOST: usize = 8;

fn resolve_configured_endpoint(
    value: &str,
    allow_dns: bool,
    resolver: &mut impl FnMut(&str) -> Result<Vec<SocketAddr>, String>,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err("peer port must be nonzero".into());
        }
        return Ok(vec![addr]);
    }
    if !allow_dns {
        return Err("private peer must be a numeric IP:port".into());
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| "expected hostname:port or IP:port".to_string())?;
    let port: u16 = port.parse().map_err(|_| "invalid peer port".to_string())?;
    let name = host.strip_suffix('.').unwrap_or(host);
    if port == 0
        || name.is_empty()
        || name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // Malformed numeric IPv4 literals must not fall through to DNS.
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err("invalid peer hostname or port".into());
    }
    let mut addresses = resolver(value)?;
    addresses.retain(|addr| {
        addr.port() == port && !addr.ip().is_unspecified() && !addr.ip().is_multicast()
    });
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.is_empty() {
        return Err("DNS returned no usable peer addresses".into());
    }
    if addresses.len() > MAX_DNS_ADDRESSES_PER_HOST {
        return Err(format!("DNS returned more than {MAX_DNS_ADDRESSES_PER_HOST} addresses; use a dedicated endpoint"));
    }
    Ok(addresses)
}

fn parse_configured_endpoints(
    raw: &str,
    allow_dns: bool,
    resolver: &mut impl FnMut(&str) -> Result<Vec<SocketAddr>, String>,
) -> Result<Vec<SocketAddr>, String> {
    let mut peers = Vec::new();
    let mut seen = HashSet::new();
    for value in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        for addr in resolve_configured_endpoint(value, allow_dns, resolver)
            .map_err(|err| format!("{value}: {err}"))?
        {
            if seen.insert(addr) {
                if peers.len() >= MAX_P2P_PEERS {
                    return Err(format!(
                        "too many configured peer addresses (maximum {MAX_P2P_PEERS})"
                    ));
                }
                peers.push(addr);
            }
        }
    }
    Ok(peers)
}

fn resolve_system_endpoint(value: &str) -> Result<Vec<SocketAddr>, String> {
    value
        .to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|err| format!("DNS lookup failed: {err}"))
}

fn choose_advertise_endpoint(
    addresses: &[SocketAddr],
    listen: Option<SocketAddr>,
) -> Result<SocketAddr, String> {
    if let Some(addr) = listen {
        addresses
            .iter()
            .copied()
            .find(|candidate| candidate.is_ipv4() == addr.is_ipv4())
            .ok_or_else(|| "advertise address has no matching listen IP family".into())
    } else {
        addresses
            .first()
            .copied()
            .ok_or_else(|| "advertise address missing".into())
    }
}

impl ConsensusConfig {
    /// Fail before opening or mutating persistent state. Observers can boot
    /// with the same validator set without possessing a validator private key.
    pub fn validate_production_boot(&self, production: bool) -> Result<(), String> {
        validate_production_genesis_validators(
            &self.validators,
            self.max_active_validators,
            production,
        )
    }

    fn parse_socket_addrs(env_name: &str, allow_dns: bool) -> Result<Vec<SocketAddr>, String> {
        parse_configured_endpoints(
            &std::env::var(env_name).unwrap_or_default(),
            allow_dns,
            &mut resolve_system_endpoint,
        )
        .map_err(|err| format!("{env_name}: {err}"))
    }

    pub fn from_env() -> Result<Self, String> {
        let validators: Vec<String> = std::env::var("VALIDATORS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let signing_key = std::env::var("VALIDATOR_PRIVKEY").ok().and_then(|h| {
            let bytes = hex::decode(h.trim().trim_start_matches("0x")).ok()?;
            if bytes.len() != 32 {
                eprintln!("⚠️ VALIDATOR_PRIVKEY must be 32 bytes hex; ignoring");
                return None;
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(SigningKey::from_bytes(&arr))
        });
        let listen = std::env::var("P2P_LISTEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.trim()
                    .parse::<SocketAddr>()
                    .map_err(|_| "P2P_LISTEN must be a numeric IP:port".to_string())
            })
            .transpose()?;
        let peers = Self::parse_socket_addrs("P2P_PEERS", true)?;
        let seed_peers = Self::parse_socket_addrs("SEED_PEERS", true)?;
        let private_peers = Self::parse_socket_addrs("PRIVATE_PEERS", false)?;
        let sentry_mode = std::env::var("SENTRY_MODE")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let private_peers_only = std::env::var("PRIVATE_PEERS_ONLY")
            .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let advertise_addr = match std::env::var("P2P_ADVERTISE_ADDR")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            Some(value) => {
                let addresses =
                    resolve_configured_endpoint(value.trim(), true, &mut resolve_system_endpoint)
                        .map_err(|err| format!("P2P_ADVERTISE_ADDR: {err}"))?;
                Some(
                    choose_advertise_endpoint(&addresses, listen)
                        .map_err(|err| format!("P2P_ADVERTISE_ADDR: {err}"))?,
                )
            }
            None => listen,
        };
        let max_active_validators =
            resolve_max_active_validators(std::env::var("MAX_ACTIVE_VALIDATORS").ok().as_deref());
        let my_address = signing_key
            .as_ref()
            .map(|k| NusaTxV1::address_from_pubkey(&k.verifying_key().to_bytes()));
        let node_id = std::env::var("NODE_ID")
            .unwrap_or_else(|_| my_address.clone().unwrap_or_else(|| "node".to_string()));
        let round_timeout = Duration::from_millis(resolve_round_timeout_ms(
            std::env::var("CONSENSUS_ROUND_TIMEOUT_MS").ok().as_deref(),
        ));
        Ok(Self {
            validators,
            signing_key,
            listen,
            peers,
            seed_peers,
            private_peers,
            sentry_mode,
            private_peers_only,
            advertise_addr,
            max_active_validators,
            node_id,
            round_timeout,
            auth_window_secs: auth::resolve_auth_window_secs(
                std::env::var("AUTH_WINDOW_SECS").ok().as_deref(),
            ),
            epoch_blocks: crate::core::module_log::resolve_epoch_blocks(
                std::env::var("EPOCH_BLOCKS").ok().as_deref(),
            ),
            min_validator_stake: resolve_min_validator_stake(
                std::env::var("MIN_VALIDATOR_STAKE").ok().as_deref(),
                production_network(&|k| std::env::var(k).ok()),
            ),
            min_block_time_secs: resolve_min_block_time_secs(
                std::env::var("NUSA_MIN_BLOCK_TIME_SECS").ok().as_deref(),
                production_network(&|k| std::env::var(k).ok()),
            ),
            tamper_post_state_hash: std::env::var("NUSA_TAMPER_POST_STATE_HASH")
                .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            // Batch 42: clamp to the named MAX caps like block
            // limits already are; an env typo must not silently
            // disable the peer DoS bound.
            max_peers: resolve_capped_usize(
                std::env::var("P2P_MAX_PEERS").ok().as_deref(),
                MAX_P2P_PEERS,
            ),
            max_peers_per_ip: resolve_capped_usize(
                std::env::var("P2P_MAX_PEERS_PER_IP").ok().as_deref(),
                MAX_P2P_PEERS_PER_IP,
            ),
        })
    }

    pub fn enabled(&self) -> bool {
        !self.validators.is_empty()
    }

    pub fn my_address(&self) -> Option<String> {
        self.signing_key
            .as_ref()
            .map(|k| NusaTxV1::address_from_pubkey(&k.verifying_key().to_bytes()))
    }

    pub fn is_validator(&self) -> bool {
        match self.my_address() {
            Some(addr) => self.validators.contains(&addr),
            None => false,
        }
    }

    /// Batch 22: canonical hash binding every consensus-relevant
    /// parameter that used to live only in env: chain id, genesis
    /// hash, static validator set (ordered), epoch length, min
    /// validator stake, max active validators, min block time,
    /// auth window, block limits (txs/ops/bytes), governance
    /// quorum, executor mode and UBI operator-verify flag.
    /// Exchanged in the hello handshake and exposed in
    /// `/p2p/status`; a peer whose hash differs (or is empty,
    /// pre-batch-22) is rejected before authentication completes,
    /// so parameter divergence is detected at connect time
    /// instead of as a later state-hash halt. Env-derived values
    /// are normalized exactly as their consumers parse them.
    pub fn config_hash(&self) -> String {
        self.config_hash_with(&|k| std::env::var(k).ok())
    }

    pub fn config_hash_with(&self, get: &impl Fn(&str) -> Option<String>) -> String {
        // Batch 30: governance params resolved exactly as the
        // governance handler resolves them (production floors
        // included), so divergence is caught at handshake.
        let governance_production = production_network(get);
        let governance_quorum = crate::rpc::governance::resolve_quorum(
            get("GOVERNANCE_QUORUM").as_deref(),
            governance_production,
        )
        .unwrap_or(-1);
        let governance_min_voter_balance = crate::rpc::governance::resolve_min_voter_balance(
            get("GOVERNANCE_MIN_VOTER_BALANCE").as_deref(),
            governance_production,
        )
        .unwrap_or(u128::MAX);
        let governance_zero_period_allowed = crate::rpc::governance::resolve_zero_period_allowed(
            get("GOVERNANCE_ALLOW_ZERO_PERIOD").as_deref(),
            governance_production,
        );
        // Canonical executor mode, mirroring ExecutorMode::parse
        // + as_str (aliases hash identically; unknown = sequential).
        let executor_raw = get("NUSA_EXECUTOR_MODE").map(|v| v.trim().to_ascii_lowercase());
        let executor_mode = match executor_raw.as_deref() {
            Some("block-stm" | "block_stm" | "blockstm") => "block-stm",
            Some("block-stm-optimized" | "block_stm_optimized") => "block-stm-optimized",
            Some(m @ ("parallel" | "batched" | "fast" | "mega" | "extreme")) => m,
            _ => "sequential",
        };
        // Batch 23: mirrors state.rs ubi_claim — operator verify
        // required by default, explicit "false" opts out only
        // outside production (production clamps to true).
        let production = get("NUSA_NETWORK")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
            })
            .unwrap_or(false)
            || get("NUSA_PRODUCTION")
                .map(|v| {
                    let v = v.trim();
                    v.eq_ignore_ascii_case("true") || v == "1"
                })
                .unwrap_or(false);
        let ubi_require_operator_verify = crate::core::state::resolve_ubi_require_operator_verify(
            get("UBI_REQUIRE_OPERATOR_VERIFY").as_deref(),
            production,
        );
        // Batch 25: oracle quorum + effective oracle set + staleness
        // + deviation bound. The effective set already encodes the
        // production fail-closed rule (empty ORACLE_ADDRESSES in
        // production = nobody, operator is not auto-oracle), so two
        // nodes disagreeing on who may set prices diverge here at
        // handshake instead of at liquidation time.
        let oracle_min_submitters = crate::rpc::oracle::resolve_min_submitters(
            get("ORACLE_MIN_SUBMITTERS").as_deref(),
            production,
        );
        let mut oracle_addresses = auth::resolve_oracle_addresses(
            auth::parse_address_list(get("ORACLE_ADDRESSES").as_deref()),
            auth::parse_address_list(get("OPERATOR_ADDRESSES").as_deref()),
            production,
        );
        oracle_addresses.sort();
        // Batch 43: same capped resolvers the oracle handler
        // uses, so hash and execution can never disagree.
        let oracle_stale_secs =
            crate::rpc::oracle::resolve_stale_window_secs(get("ORACLE_STALE_SECS").as_deref());
        let oracle_max_deviation_pct = crate::rpc::oracle::resolve_max_deviation_pct(
            get("ORACLE_MAX_DEVIATION_PCT").as_deref(),
        );
        let mut material = String::from("nusa-consensus-config:v1\n");
        // Reject peers accepting the previous ceil(2n/3) count certificates.
        material.push_str("quorum_policy=gt-two-thirds-v1\n");
        material.push_str("epoch_trust_policy=committed-only-v1\n");
        material.push_str("snapshot_epoch_policy=local-history-only-v1\n");
        material.push_str(&format!(
            "chain_id={}\n",
            crate::core::nusa_tx::active_chain_id()
        ));
        material.push_str(&format!("genesis_hash={}\n", genesis_block_hash()));
        // Batch 34: committed state-hash scheme. A pre-34 node
        // (full-scan hash) computes a different config_hash and
        // is rejected at handshake, fail-closed, instead of
        // voting on state hashes it cannot reproduce.
        material.push_str(&format!(
            "state_hash_scheme={}\n",
            crate::core::state::STATE_HASH_SCHEME
        ));
        material.push_str(&format!("validators={}\n", self.validators.join(",")));
        material.push_str(&format!("epoch_blocks={}\n", self.epoch_blocks));
        material.push_str(&format!(
            "min_validator_stake={}\n",
            self.min_validator_stake
        ));
        material.push_str(&format!(
            "max_active_validators={}\n",
            self.max_active_validators
        ));
        material.push_str(&format!(
            "min_block_time_secs={}\n",
            self.min_block_time_secs
        ));
        material.push_str(&format!("auth_window_secs={}\n", self.auth_window_secs));
        material.push_str(&format!("max_txs_per_block={}\n", max_txs_per_block()));
        material.push_str(&format!("max_ops_per_block={}\n", max_ops_per_block()));
        material.push_str(&format!("max_block_bytes={}\n", max_block_bytes()));
        material.push_str(&format!(
            "evm_declared_block_gas_limit={}\n",
            crate::core::nusa_tx::MAX_EVM_BLOCK_GAS_LIMIT
        ));
        material.push_str(&format!("governance_quorum={}\n", governance_quorum));
        material.push_str(&format!(
            "governance_min_voter_balance={}\n",
            governance_min_voter_balance
        ));
        material.push_str(&format!(
            "governance_zero_period_allowed={}\n",
            governance_zero_period_allowed
        ));
        material.push_str(&format!("executor_mode={}\n", executor_mode));
        material.push_str(&format!(
            "ubi_require_operator_verify={}\n",
            ubi_require_operator_verify
        ));
        // Batch 72: dynamic UBI scheme bound into the hash; a
        // pre-72 node (fixed 5 ZRAX claim) is rejected at
        // handshake instead of paying a different amount.
        material.push_str(&format!("ubi_scheme={}\n", crate::core::state::UBI_SCHEME));
        material.push_str(&format!(
            "oracle_min_submitters={}\n",
            oracle_min_submitters
        ));
        material.push_str(&format!(
            "oracle_addresses={}\n",
            oracle_addresses.join(",")
        ));
        material.push_str(&format!("oracle_stale_secs={}\n", oracle_stale_secs));
        material.push_str(&format!(
            "oracle_max_deviation_pct_bits={:016x}\n",
            oracle_max_deviation_pct.to_bits()
        ));
        // Batch 48: bind replicated env parameters previously
        // env-only (staking/liveness/bridge/governance/oracle/
        // operator/PQ/privacy) via the exact capped resolvers
        // consumers use; divergence fails handshake, not state.
        let mut operator_addresses = auth::parse_address_list(get("OPERATOR_ADDRESSES").as_deref());
        operator_addresses.sort();
        material.push_str(&format!(
            "operator_addresses={}\n",
            operator_addresses.join(",")
        ));
        material.push_str(&format!(
            "require_pq={}\n",
            crate::core::nusa_tx::resolve_require_pq(get("NUSA_REQUIRE_PQ").as_deref())
        ));
        // An optimized verifier with different malformed-signature behavior
        // must not mix with the portable backend in a consensus network.
        // This changes the handshake fingerprint, not the signature wire format.
        material.push_str("pq_signature_scheme=mldsa44-fips204-v4\n");
        // Patched signature implementations must validate the same wire formats.
        // Mixed old/new verifier versions must not silently share a network.
        material.push_str("classical_signature_runtime=ed25519-dalek-3.0.0-k256-0.14.0-v1\n");
        material.push_str(&format!(
            "experimental_zk={}\n",
            crate::rpc::privacy::resolve_experimental_zk(
                get("NUSA_ENABLE_EXPERIMENTAL_ZK").as_deref()
            )
        ));
        material.push_str(&format!(
            "shielded_denomination={}\n",
            crate::rpc::privacy::resolve_denomination(
                get("SHIELDED_DENOMINATION_BASE_UNITS").as_deref()
            )
        ));
        material.push_str(&format!(
            "unjail_cooldown_blocks={}\n",
            crate::core::module_log::resolve_unjail_cooldown_blocks(
                get("UNJAIL_COOLDOWN_BLOCKS").as_deref(),
                production
            )
        ));
        material.push_str(&format!(
            "unbonding_blocks={}\n",
            crate::core::module_log::resolve_unbonding_blocks(
                get("UNBONDING_BLOCKS").as_deref(),
                self.epoch_blocks
            )
        ));
        material.push_str(&format!(
            "slash_percent={}\n",
            crate::core::module_log::resolve_slash_percent(get("SLASH_PERCENT").as_deref())
        ));
        material.push_str(&format!(
            "unsuspend_cooldown_blocks={}\n",
            crate::core::module_log::resolve_unsuspend_cooldown_blocks(
                get("UNSUSPEND_COOLDOWN_BLOCKS").as_deref(),
                production
            )
        ));
        material.push_str(&format!(
            "liveness_window_blocks={}\n",
            crate::core::state::resolve_liveness_window_blocks(
                get("LIVENESS_WINDOW_BLOCKS").as_deref()
            )
        ));
        material.push_str(&format!(
            "liveness_max_missed_pct={}\n",
            crate::core::state::resolve_liveness_max_missed_pct(
                get("LIVENESS_MAX_MISSED_PCT").as_deref()
            )
        ));
        material.push_str(&format!(
            "bridge_threshold={}\n",
            auth::resolve_bridge_threshold(get("BRIDGE_THRESHOLD").as_deref(), production)
        ));
        material.push_str(&format!(
            "bridge_max_daily_outflow={}\n",
            crate::rpc::bridge::resolve_max_daily_bridge_outflow(
                get("MAX_DAILY_BRIDGE_OUTFLOW").as_deref()
            )
        ));
        material.push_str(&format!(
            "governance_min_proposer_balance={}\n",
            crate::rpc::governance::resolve_min_proposer_balance(
                get("GOVERNANCE_MIN_PROPOSER_BALANCE").as_deref(),
                production
            )
        ));
        material.push_str(&format!(
            "oracle_deviation_min_observations={}\n",
            crate::rpc::oracle::resolve_deviation_min_observations(
                get("ORACLE_DEVIATION_MIN_OBSERVATIONS").as_deref()
            )
        ));
        material.push_str(&format!(
            "oracle_crash_band_pct_bits={:016x}\n",
            crate::rpc::oracle::resolve_crash_band_pct(
                get("ORACLE_CRASH_BAND_PCT").as_deref(),
                oracle_max_deviation_pct
            )
            .to_bits()
        ));
        // Batch 63: rollup history retention prunes replicated
        // module state (state-hash input), so the resolved values
        // are bound here via the exact resolvers the rollup
        // service uses; a validator pruning differently fails the
        // handshake instead of diverging state. Defaults (off)
        // normalize identically whether unset, invalid or "0".
        material.push_str(&format!(
            "rollup_history_retention_secs={}\n",
            crate::rpc::rollups::resolve_rollup_history_retention_secs(
                get("ROLLUP_HISTORY_RETENTION_SECS").as_deref()
            )
        ));
        material.push_str(&format!(
            "rollup_history_max_retained_batches={}\n",
            crate::rpc::rollups::resolve_rollup_history_max_retained_batches(
                get("ROLLUP_HISTORY_MAX_RETAINED_BATCHES").as_deref()
            )
        ));
        // Batch 66: locked genesis allocation + vesting schedule
        // + multisig configuration are consensus identity: a
        // peer with different buckets, cliff/releases, signer
        // sets, thresholds or Founder address would execute
        // vesting releases differently, so it fails the
        // handshake instead of diverging. Resolved via the exact
        // auth resolvers execution uses (production floors in).
        material.push_str(&format!(
            "allocation_cap={} dev={} founder={} community={} public_emission={} vesting_cliff_months={} vesting_release_months={}\n",
            crate::core::state::MAX_SUPPLY,
            crate::core::state::DEV_FUND_GENESIS_ALLOCATION,
            crate::core::state::FOUNDER_GENESIS_ALLOCATION,
            crate::core::state::COMMUNITY_AIRDROP_ALLOCATION,
            crate::core::state::PUBLIC_EMISSION_ALLOCATION,
            crate::core::state::VESTING_CLIFF_MONTHS,
            crate::core::state::VESTING_RELEASE_MONTHS,
        ));
        // Batch 71: emission scheme is consensus identity —
        // initial reward, halving interval, era count/final
        // sweep, reward/fee UBI splits and the disabled PoW
        // miner. A pre-batch-71 peer (50 ZRAX / 190k era /
        // miner mint path) computes a different hash and is
        // rejected at handshake instead of diverging supply.
        material.push_str(&format!(
            "emission_scheme={} initial_block_reward={} halving_interval_blocks={} emission_eras={} last_emission_height={} final_sweep_units={} block_reward_ubi_pct={} tx_fee_ubi_pct={} tx_fee_burn_pct={} deflation_threshold={} pow_mining_enabled={}\n",
            crate::core::state::EMISSION_SCHEME,
            crate::core::state::INITIAL_BLOCK_REWARD,
            crate::core::state::HALVING_INTERVAL_BLOCKS,
            crate::core::state::EMISSION_ERAS,
            crate::core::state::LAST_EMISSION_HEIGHT,
            crate::core::state::FINAL_EMISSION_SWEEP_UNITS,
            crate::core::state::BLOCK_REWARD_UBI_PCT,
            crate::core::state::TX_FEE_UBI_PCT,
            crate::core::state::TX_FEE_BURN_PCT_DEFLATION,
            crate::core::state::DEFLATION_THRESHOLD_SUPPLY,
            crate::core::state::POW_MINING_ENABLED,
        ));
        // Batch 74: EVM execution scheme is consensus
        // identity (pairing/BLAKE2f execution, Cancun gas,
        // SSTORE refunds, KZG/BLS fail-closed). A pre-74 peer
        // is rejected at handshake instead of diverging
        // receipts/state on EVM transactions.
        material.push_str(&format!("evm_scheme={}\n", crate::core::state::EVM_SCHEME));
        // VM validation and fuel behavior can differ between releases.
        // Reject mixed runtime peers before executing replicated WASM.
        material.push_str("wasm_runtime=wasmtime-36.0.25-cranelift-runtime-std-v1\n");
        // Batch 76: module-state storage format + delegation
        // scheme are consensus identity. A pre-76 peer (no
        // EIP-2930 access lists, no delegation reward split)
        // computes a different hash and is rejected at
        // handshake instead of diverging on those transactions;
        // a future per-account-rows format change bumps
        // MODULE_STATE_FORMAT and separates old nodes the
        // same way.
        material.push_str(&format!(
            "module_state_format={}\n",
            crate::core::state::MODULE_STATE_FORMAT
        ));
        material.push_str(&format!(
            "delegation_scheme={}\n",
            crate::core::state::DELEGATION_SCHEME
        ));
        for bucket in ["dev", "founder", "community"] {
            let cfg = crate::core::auth::resolve_vesting_multisig(bucket, get, production)
                .unwrap_or(crate::core::auth::VestingMultisigConfig {
                    signers: Vec::new(),
                    threshold: 0,
                    founder_address: None,
                });
            let mut signers = cfg.signers.clone();
            signers.sort();
            material.push_str(&format!(
                "vesting_{}_signers={} threshold={} founder_address={}\n",
                bucket,
                signers.join(","),
                cfg.threshold,
                cfg.founder_address.as_deref().unwrap_or("")
            ));
        }
        use sha2::{Digest, Sha256};
        format!("0x{:x}", Sha256::digest(material.as_bytes()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsensusWalState {
    pub height: u64,
    pub round: u64,
    pub lock_state: BftLockState,
    pub valid_proposal: Option<Proposal>,
    pub polka_votes: Vec<Vote>,
    pub sent_prevote_for: Option<String>,
    pub sent_precommit_for: Option<String>,
    pub proposed_in: Option<(u64, u64)>,
}

#[derive(Default)]
struct ConsensusState {
    /// Next height being worked on (tip + 1).
    height: u64,
    round: u64,
    round_started: Option<Instant>,
    proposal: Option<Proposal>,
    prevotes: Vec<Vote>,
    precommits: Vec<Vote>,
    sent_prevote_for: Option<String>,
    sent_precommit_for: Option<String>,
    finalized: HashSet<u64>,
    /// Phase 5: (height, round) we already proposed in, so a
    /// self-rejected proposal (e.g. tamper test) is not re-proposed
    /// every tick; the round timeout view-changes instead.
    proposed_in: Option<(u64, u64)>,
    /// Tendermint-style locking state per height (persists across rounds).
    lock_state: BftLockState,
    /// Full locked/valid proposal carried across round timeouts for re-proposal.
    valid_proposal: Option<Proposal>,
    /// Verified +2/3 prevote quorum (polka) supporting `valid_proposal`.
    polka_votes: Vec<Vote>,
    /// Buffered valid votes for near future rounds (C1-4 round-skip proof).
    future_votes: HashMap<u64, Vec<Vote>>,
    /// Double-vote / equivocation detector across (height, round, phase, validator).
    vote_tracker: VoteTracker,
    /// Evidence hashes already submitted to `/validator/slash` to avoid spam.
    submitted_slash_evidence: HashSet<String>,
    /// Monotonic nonce for locally signed `/validator/slash` ModuleOps.
    slash_nonce: u64,
}

impl ConsensusState {
    fn to_wal(&self) -> ConsensusWalState {
        ConsensusWalState {
            height: self.height,
            round: self.round,
            lock_state: self.lock_state.clone(),
            valid_proposal: self.valid_proposal.clone(),
            polka_votes: self.polka_votes.clone(),
            sent_prevote_for: self.sent_prevote_for.clone(),
            sent_precommit_for: self.sent_precommit_for.clone(),
            proposed_in: self.proposed_in,
        }
    }

    fn restore_from_wal(&mut self, wal: ConsensusWalState) {
        self.height = wal.height;
        self.round = wal.round;
        self.round_started = Some(Instant::now());
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.future_votes.clear();
        self.lock_state = wal.lock_state;
        self.valid_proposal = wal.valid_proposal;
        self.polka_votes = wal.polka_votes;
        self.sent_prevote_for = wal.sent_prevote_for;
        self.sent_precommit_for = wal.sent_precommit_for;
        self.proposed_in = wal.proposed_in;
    }
}

struct InboundPeerGuard {
    _permit: OwnedSemaphorePermit,
    ip: IpAddr,
    ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for InboundPeerGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.ip_counts.try_lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.ip);
                }
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let ip = self.ip;
            let ip_counts = self.ip_counts.clone();
            handle.spawn(async move {
                let mut map = ip_counts.lock().await;
                if let Some(cnt) = map.get_mut(&ip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        map.remove(&ip);
                    }
                }
            });
        }
    }
}

#[derive(Default)]
struct SnapshotAssembler {
    height: u64,
    block_hash: String,
    module_state_hash_post: String,
    total_chunks: u32,
    total_hash: String,
    chunks: HashMap<u32, Vec<u8>>,
}

impl SnapshotAssembler {
    fn ingest(
        &mut self,
        height: u64,
        block_hash: String,
        module_state_hash_post: String,
        chunk_index: u32,
        total_chunks: u32,
        total_hash: String,
        data: Vec<u8>,
    ) -> Result<Option<ExportedStateSnapshot>, String> {
        if total_chunks == 0 || (total_chunks as usize) > MAX_SNAPSHOT_CHUNKS {
            return Err(format!("invalid snapshot total_chunks {}", total_chunks));
        }
        if chunk_index >= total_chunks {
            return Err(format!(
                "snapshot chunk_index {} >= {}",
                chunk_index, total_chunks
            ));
        }
        if data.is_empty()
            || data.len() > SNAPSHOT_CHUNK_BYTES
            || (chunk_index + 1 < total_chunks && data.len() != SNAPSHOT_CHUNK_BYTES)
        {
            return Err("invalid snapshot chunk length".to_string());
        }
        if height == 0
            || block_hash.is_empty()
            || block_hash.len() > MAX_SNAPSHOT_METADATA_BYTES
            || module_state_hash_post.is_empty()
            || module_state_hash_post.len() > MAX_SNAPSHOT_METADATA_BYTES
            || total_hash.len() != 66
            || !total_hash.starts_with("0x")
        {
            return Err("invalid snapshot chunk metadata".to_string());
        }
        if self.total_chunks == 0 {
            *self = Self {
                height,
                block_hash,
                module_state_hash_post,
                total_chunks,
                total_hash,
                chunks: HashMap::new(),
            };
        } else if self.total_hash != total_hash
            || self.height != height
            || self.block_hash != block_hash
            || self.module_state_hash_post != module_state_hash_post
            || self.total_chunks != total_chunks
        {
            return Err("inconsistent snapshot transfer metadata".to_string());
        }
        if let Some(previous) = self.chunks.get(&chunk_index) {
            if previous != &data {
                return Err("conflicting duplicate snapshot chunk".to_string());
            }
            return Ok(None);
        }
        self.chunks.insert(chunk_index, data);
        if self.chunks.len() < self.total_chunks as usize {
            return Ok(None);
        }
        let mut combined = Vec::new();
        for idx in 0..self.total_chunks {
            let part = self
                .chunks
                .get(&idx)
                .ok_or_else(|| format!("missing snapshot chunk {}", idx))?;
            combined.extend_from_slice(part);
        }
        let computed_hash = format!("0x{}", blake3::hash(&combined).to_hex());
        if computed_hash != self.total_hash {
            self.chunks.clear();
            return Err(format!(
                "snapshot chunk payload hash mismatch: {} != {}",
                computed_hash, self.total_hash
            ));
        }
        let snap: ExportedStateSnapshot = serde_json::from_slice(&combined)
            .map_err(|e| format!("invalid snapshot JSON: {}", e))?;
        if snap.height != self.height
            || snap.block_hash != self.block_hash
            || snap.module_state_hash_post != self.module_state_hash_post
        {
            return Err("snapshot envelope does not match chunk metadata".to_string());
        }
        self.chunks.clear();
        Ok(Some(snap))
    }
}

/// Abort wire serialization at the cap, instead of first allocating an
/// arbitrarily large serialized snapshot and only then checking length.
#[derive(Default)]
struct SnapshotWireBuffer(Vec<u8>);

impl std::io::Write for SnapshotWireBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > MAX_SNAPSHOT_WIRE_BYTES.saturating_sub(self.0.len()) {
            return Err(std::io::Error::other("snapshot exceeds wire size cap"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct PendingSnapshot {
    requested_at: Instant,
    assembler: SnapshotAssembler,
    // The slot is retained by the completed snapshot until import
    // finishes, not released when the final chunk arrives.
    slot: OwnedSemaphorePermit,
}

/// Bulk-response frames retain their permit until the socket writer drains
/// them. Snapshots and block sync have independent global slot pools;
/// ordinary peer messages do not consume either pool.
struct PeerFrame {
    // One immutable, newline-terminated encoding per broadcast, shared by
    // all bounded peer queues. Slow peers no longer retain full copies of
    // the same proposal/block/transaction; the wire bytes are unchanged.
    line: Arc<String>,
    _bulk_slot: Option<Arc<OwnedSemaphorePermit>>,
}

impl From<String> for PeerFrame {
    fn from(mut line: String) -> Self {
        line.push('\n');
        Self {
            line: Arc::new(line),
            _bulk_slot: None,
        }
    }
}

pub(crate) fn serialize_snapshot_wire(
    snap: &ExportedStateSnapshot,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut writer = SnapshotWireBuffer::default();
    serde_json::to_writer(&mut writer, snap)?;
    Ok(writer.0)
}

pub(crate) fn split_snapshot_chunks(
    snap: &ExportedStateSnapshot,
) -> Result<Vec<(u32, u32, String, String)>, String> {
    let bytes = serialize_snapshot_wire(snap).map_err(|e| format!("serialize snapshot: {}", e))?;
    let total_hash = format!("0x{}", blake3::hash(&bytes).to_hex());
    let total_chunks = bytes.len().max(1).div_ceil(SNAPSHOT_CHUNK_BYTES) as u32;
    if (total_chunks as usize) > MAX_SNAPSHOT_CHUNKS {
        return Err(format!(
            "snapshot too large ({} chunks > max {})",
            total_chunks, MAX_SNAPSHOT_CHUNKS
        ));
    }
    let mut out = Vec::with_capacity(total_chunks as usize);
    for (idx, slice) in bytes.chunks(SNAPSHOT_CHUNK_BYTES).enumerate() {
        out.push((
            idx as u32,
            total_chunks,
            total_hash.clone(),
            format!("0x{}", hex::encode(slice)),
        ));
    }
    Ok(out)
}

pub struct P2pNode {
    config: ConsensusConfig,
    state: Arc<WorldState>,
    mempool: Arc<Mempool>,
    executor: Arc<TransactionExecutor>,
    identity_key: SigningKey,
    /// Connected authenticated peer writers, keyed by a connection id.
    peers: Mutex<HashMap<u64, mpsc::Sender<PeerFrame>>>,
    peer_info: Mutex<HashMap<u64, String>>,
    next_conn: Mutex<u64>,
    peer_semaphore: Arc<Semaphore>,
    peer_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    known_peers: Mutex<HashSet<SocketAddr>>,
    dialed_peers: Mutex<HashSet<SocketAddr>>,
    pex_last_request: Mutex<HashMap<u64, Instant>>,
    peer_scores: Mutex<HashMap<IpAddr, i32>>,
    snapshot_assemblers: Mutex<HashMap<u64, PendingSnapshot>>,
    snapshot_receive_slots: Arc<Semaphore>,
    snapshot_export_slots: Arc<Semaphore>,
    sync_response_slots: Arc<Semaphore>,
    consensus: Mutex<ConsensusState>,
    /// Serializes block application (finalize vs sync) so heights never race.
    apply_lock: Mutex<()>,
    /// Phase 4: pending module ops + finalized receipts. Replaced by
    /// the RPC server's shared instance via `set_module_runtime`.
    module_mempool: std::sync::Mutex<Arc<ModuleMempool>>,
    /// Phase 4: local module handler dispatch (loopback HTTP),
    /// injected by the RPC server. Required to apply blocks that
    /// contain module ops.
    module_dispatch: std::sync::Mutex<Option<ModuleDispatch>>,
    /// Phase 5/6: reloads in-memory module handler state after a
    /// speculative/apply transaction rollback. Wired by the RPC
    /// server via `set_module_state_restore_hook`.
    module_restore_hook: std::sync::Mutex<Option<ModuleRestoreHook>>,
    consensus_notify: Arc<Notify>,
}

impl P2pNode {
    pub fn new(config: ConsensusConfig, state: Arc<WorldState>, mempool: Arc<Mempool>) -> Self {
        let executor = Arc::new(TransactionExecutor::new(state.clone()));
        let identity_key = config
            .signing_key
            .clone()
            .unwrap_or_else(|| SigningKey::from_bytes(&rand::random::<[u8; 32]>()));
        let max_peers = config.max_peers.max(1);
        let private_set: HashSet<SocketAddr> = config.private_peers.iter().copied().collect();
        let mut initial_known = HashSet::new();
        for addr in config.peers.iter().chain(config.seed_peers.iter()) {
            if !private_set.contains(addr) && Some(*addr) != config.advertise_addr {
                initial_known.insert(*addr);
            }
        }
        Self {
            config,
            state,
            mempool,
            executor,
            identity_key,
            peers: Mutex::new(HashMap::new()),
            peer_info: Mutex::new(HashMap::new()),
            next_conn: Mutex::new(1),
            peer_semaphore: Arc::new(Semaphore::new(max_peers)),
            peer_ip_counts: Arc::new(Mutex::new(HashMap::new())),
            known_peers: Mutex::new(initial_known),
            dialed_peers: Mutex::new(HashSet::new()),
            pex_last_request: Mutex::new(HashMap::new()),
            peer_scores: Mutex::new(HashMap::new()),
            snapshot_assemblers: Mutex::new(HashMap::new()),
            snapshot_receive_slots: Arc::new(Semaphore::new(MAX_INBOUND_SNAPSHOT_TRANSFERS)),
            snapshot_export_slots: Arc::new(Semaphore::new(MAX_OUTBOUND_SNAPSHOT_TRANSFERS)),
            sync_response_slots: Arc::new(Semaphore::new(MAX_OUTBOUND_SYNC_RESPONSES)),
            consensus: Mutex::new(ConsensusState::default()),
            apply_lock: Mutex::new(()),
            module_mempool: std::sync::Mutex::new(Arc::new(ModuleMempool::new())),
            module_dispatch: std::sync::Mutex::new(None),
            module_restore_hook: std::sync::Mutex::new(None),
            consensus_notify: Arc::new(Notify::new()),
        }
    }

    pub fn config(&self) -> &ConsensusConfig {
        &self.config
    }

    /// Phase 4: inject the RPC server's shared module mempool and
    /// handler dispatch. Called before `start()`.
    pub fn set_module_runtime(&self, mempool: Arc<ModuleMempool>, dispatch: ModuleDispatch) {
        // Phase 5: persist pending ops/receipts and recover pending
        // ops from before a restart (re-gossiped by the status loop).
        mempool.attach_state(self.state.clone());
        let recover_pool = mempool.clone();
        tokio::spawn(async move {
            recover_pool.recover_pending().await;
        });
        *self.module_mempool.lock().unwrap() = mempool;
        *self.module_dispatch.lock().unwrap() = Some(dispatch);
    }

    /// Phase 5/6: wire the in-memory module-state restore hook.
    /// The RPC server must call this with a closure reloading each
    /// module service from the persisted snapshots; without it,
    /// speculative rollback cannot undo in-memory handler state.
    pub fn set_module_state_restore_hook(&self, hook: ModuleRestoreHook) {
        *self.module_restore_hook.lock().unwrap() = Some(hook);
    }

    fn restore_hook(&self) -> Option<ModuleRestoreHook> {
        self.module_restore_hook.lock().unwrap().clone()
    }

    /// Phase 5: derive the validator set from current stake state:
    /// static VALIDATORS (env order) plus non-suspended stakers at
    /// or above MIN_VALIDATOR_STAKE (address order), suspended
    /// excluded. Falls back to the static set if derivation would
    /// empty it (liveness over punishment).
    pub async fn derive_validator_set(&self) -> Vec<String> {
        match self.derive_validator_set_and_weights().await {
            Ok((set, _, _)) => set,
            Err(e) => {
                // Read-only liveness fallback (static set),
                // logged loudly — never silent. The epoch
                // SNAPSHOT paths propagate the error instead
                // (batch 38): persisting a set derived from
                // a failed stakes read would diverge quorum.
                eprintln!(
                    "⛔ derive_validator_set: stakes read failed ({}); \
                     falling back to static set",
                    e
                );
                self.config.validators.clone()
            }
        }
    }

    /// Phase 6: derive set + stake weights + suspended set from
    /// current stake state. Weights come from
    /// `bft::weights_from_stakes` with base weight
    /// MIN_VALIDATOR_STAKE for static validators without a stake
    /// row. This live derivation is used at an epoch boundary, where
    /// the result is recorded inside the boundary block's transaction.
    /// Quorum arithmetic uses only committed epoch records.
    /// Permissionless Top-N validator rotation: selects up to `max_active` active
    /// non-jailed staked validators sorted deterministically by `(stake DESC, address ASC)`.
    /// Falls back to non-excluded `static_genesis` validators during bootstrap when no
    /// permissionless stake reaches `min_stake`.
    pub async fn derive_validator_set_and_weights(
        &self,
    ) -> Result<(Vec<String>, ValidatorWeights, HashSet<String>), String> {
        // Batch 38 fail-closed: propagate a failed stakes
        // read. Callers persisting the result as the epoch
        // snapshot abort the block; read-only callers log
        // and fall back to the static set explicitly.
        let stakes = self.state.list_validator_stakes().await?;
        Ok(select_top_n_validators(
            &stakes,
            &self.config.validators,
            self.config.min_validator_stake,
            self.config.max_active_validators,
        ))
    }

    pub fn is_private_peer_ip(&self, ip: IpAddr) -> bool {
        self.config.private_peers.iter().any(|p| p.ip() == ip)
    }

    pub async fn accept_inbound_ip(&self, ip: IpAddr) -> bool {
        if self.config.private_peers_only && !self.is_private_peer_ip(ip) {
            return false;
        }
        let score = self.peer_scores.lock().await.get(&ip).copied().unwrap_or(0);
        score > PEER_BAN_SCORE_THRESHOLD
    }

    /// Deduct `penalty` (negative delta) from `ip`. Returns `true` when banned (`<= threshold`).
    pub async fn penalize_peer(&self, ip: IpAddr, penalty: i32) -> bool {
        if self.is_private_peer_ip(ip) {
            return false;
        }
        let mut scores = self.peer_scores.lock().await;
        if scores.len() >= MAX_KNOWN_PEERS && !scores.contains_key(&ip) {
            scores.retain(|_, v| *v <= PEER_BAN_SCORE_THRESHOLD);
        }
        let s = scores.entry(ip).or_insert(0);
        *s = s.saturating_add(penalty);
        *s <= PEER_BAN_SCORE_THRESHOLD
    }

    pub async fn handle_get_peers(
        &self,
        conn_id: u64,
        remote_ip: IpAddr,
        now: Instant,
    ) -> Option<Vec<String>> {
        if self.config.private_peers_only && !self.is_private_peer_ip(remote_ip) {
            return None;
        }
        {
            let mut last = self.pex_last_request.lock().await;
            if let Some(prev) = last.get(&conn_id) {
                if now.saturating_duration_since(*prev) < Duration::from_secs(PEX_COOLDOWN_SECS) {
                    drop(last);
                    self.penalize_peer(remote_ip, PEER_PEX_ABUSE_PENALTY).await;
                    return None;
                }
            }
            last.insert(conn_id, now);
        }
        let private_set: HashSet<SocketAddr> = self.config.private_peers.iter().copied().collect();
        let known = self.known_peers.lock().await;
        let mut list: Vec<String> = known
            .iter()
            .filter(|a| !private_set.contains(a) && Some(**a) != self.config.advertise_addr)
            .map(|a| a.to_string())
            .collect();
        list.sort();
        list.truncate(MAX_PEX_PEERS_PER_RESPONSE);
        Some(list)
    }

    pub async fn handle_peers_response(
        &self,
        remote_ip: IpAddr,
        addrs: Vec<String>,
    ) -> Result<Vec<SocketAddr>, String> {
        if addrs.len() > MAX_PEX_PEERS_PER_RESPONSE {
            self.penalize_peer(remote_ip, PEER_PEX_ABUSE_PENALTY).await;
            return Err(format!(
                "PEX response length {} exceeds max {}",
                addrs.len(),
                MAX_PEX_PEERS_PER_RESPONSE
            ));
        }
        let private_set: HashSet<SocketAddr> = self.config.private_peers.iter().copied().collect();
        let mut newly_discovered = Vec::new();
        let mut known = self.known_peers.lock().await;
        for raw in addrs {
            if known.len() >= MAX_KNOWN_PEERS {
                break;
            }
            if let Ok(addr) = raw.trim().parse::<SocketAddr>() {
                if addr.port() == 0
                    || addr.ip().is_unspecified()
                    || private_set.contains(&addr)
                    || Some(addr) == self.config.advertise_addr
                {
                    continue;
                }
                if known.insert(addr) {
                    newly_discovered.push(addr);
                }
            }
        }
        Ok(newly_discovered)
    }

    /// Shared outbound budget for peer and authenticated HTTP exports.
    pub(crate) fn try_snapshot_export_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.snapshot_export_slots.clone().try_acquire_owned().ok()
    }

    pub async fn export_certified_snapshot(&self) -> Result<ExportedStateSnapshot, String> {
        // Bind the tip, certificate and exported rows to the same committed
        // state. The process-global ambient transaction is not a read view.
        let _exec_guard = execution_guard().await;
        let tip = self
            .state
            .try_latest_block()
            .await?
            .ok_or_else(|| "no finalized tip block to snapshot".to_string())?;
        let raw_payload = self
            .state
            .load_block_payload(tip.height)
            .await?
            .ok_or_else(|| "certified snapshot requires finalized block payload".to_string())?;
        let bp: BlockPayload = serde_json::from_value(raw_payload)
            .map_err(|e| format!("invalid finalized snapshot block payload: {}", e))?;
        if bp.height as u128 != tip.height
            || bp.hash != tip.hash
            || bp.prev_hash != tip.prev_hash
            || bp.timestamp != tip.ts
            || bp.precommits.is_empty()
        {
            return Err("snapshot payload does not match finalized tip/certificate".to_string());
        }
        let precommits = bp
            .precommits
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid snapshot precommit: {}", e))?;
        let mut snap = self.state.export_state_snapshot(precommits).await?;
        if bp.module_state_hash_post != snap.module_state_hash_post {
            return Err("snapshot state root does not match finalized payload".to_string());
        }
        snap.proposer = bp.block_proposer.unwrap_or(bp.proposer);
        snap.module_state_hash_prev = bp.module_state_hash_prev;
        snap.module_op_ids = bp.module_ops.iter().map(|op| op.id()).collect();
        snap.last_commit_signers = bp.last_commit_signers;
        let mut tx_hashes = Vec::with_capacity(bp.txs.len());
        for raw in &bp.txs {
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|e| format!("invalid snapshot transaction hex: {}", e))?;
            let tx = NusaTxV1::decode_raw(&bytes)
                .map_err(|e| format!("invalid snapshot transaction: {}", e))?;
            tx_hashes.push(tx.hash);
        }
        snap.tx_hashes = tx_hashes;
        Self::verify_snapshot_header(&snap)?;
        // Header fields above changed the payload after
        // export_state_snapshot signed it; re-sign the final form
        // (production fails closed without NUSA_SNAPSHOT_MAC_KEY).
        snap.apply_snapshot_mac()?;
        Ok(snap)
    }

    pub async fn import_certified_snapshot(
        &self,
        snap: &ExportedStateSnapshot,
    ) -> Result<String, String> {
        // Batch 11: reject tampered/unsigned snapshots before any
        // quorum work (import_state_snapshot re-verifies).
        snap.verify_snapshot_mac()?;
        let expected_chain = crate::core::nusa_tx::active_chain_id();
        if snap.chain_id != expected_chain {
            return Err(format!(
                "snapshot chain_id mismatch: expected {}, got {}",
                expected_chain, snap.chain_id
            ));
        }
        if snap.precommits.is_empty() {
            return Err("snapshot missing +2/3 precommit quorum certificate".to_string());
        }
        let precommits: Vec<Vote> = snap
            .precommits
            .iter()
            .map(|v| serde_json::from_value::<Vote>(v.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid precommit vote in snapshot: {}", e))?;
        Self::verify_snapshot_header(snap)?;
        // Match apply_block_payload's lock order. Check the tip and
        // validator set only once both locks are held: a competing block
        // apply/import must not invalidate the certificate or height check.
        let _apply = self.apply_lock.lock().await;
        let _exec_guard = execution_guard().await;
        // Batch 41: a corrupt tip row must not read as "no
        // tip" and bypass the not-newer-than-tip guard.
        if let Some(tip) = self.state.try_latest_block().await? {
            if (snap.height as u128) <= tip.height {
                return Err(format!(
                    "snapshot height {} is not newer than local tip {}",
                    snap.height, tip.height
                ));
            }
        }
        let round = precommits[0].round;
        let (active, weights, suspended) = self.committed_validator_set_locked(snap.height).await?;
        let tally = vote_tally_certified(
            &precommits,
            &active,
            weights.as_ref(),
            &suspended,
            VotePhase::Precommit,
            snap.height,
            round,
            &snap.block_hash,
            Some(&snap.module_state_hash_post),
        );
        if !tally.quorum_reached {
            return Err(format!(
                "snapshot lacks +2/3 state-bound precommit quorum (weight {}/{}, weighted={})",
                tally.weight, tally.threshold_weight, tally.weighted
            ));
        }
        self.verify_snapshot_epoch_history(snap).await?;
        let hash = self.state.import_state_snapshot(snap).await?;
        if let Some(hook) = self.restore_hook() {
            let mod_snaps = self.state.load_all_module_states().await?;
            hook(mod_snaps).await?;
        }
        let mut cs = self.consensus.lock().await;
        cs.height = snap.height + 1;
        cs.round = 0;
        cs.lock_state.reset_for_height(snap.height + 1);
        cs.proposal = None;
        cs.prevotes.clear();
        cs.precommits.clear();
        cs.valid_proposal = None;
        cs.polka_votes.clear();
        cs.sent_prevote_for = None;
        cs.sent_precommit_for = None;
        cs.finalized.clear();
        cs.future_votes.clear();
        cs.proposed_in = None;
        cs.vote_tracker.prune_below_height(snap.height + 1);
        Ok(hash)
    }

    /// Epoch records are derived after the block post-state root and
    /// are not themselves committed by that root. A valid certificate
    /// plus a shared backup MAC must never replace local epoch authority
    /// with unverified incoming records. At a boundary use block sync
    /// (which re-derives the next epoch), not a shortcut snapshot.
    async fn verify_snapshot_epoch_history(
        &self,
        snap: &ExportedStateSnapshot,
    ) -> Result<(), String> {
        let epoch_blocks = self.config.epoch_blocks.max(1);
        if (snap.height + 1).is_multiple_of(epoch_blocks) {
            return Err("snapshot at epoch boundary requires block sync".to_string());
        }
        let epoch = snap.height / epoch_blocks;
        if u64::try_from(snap.validator_epochs.len()).ok() != Some(epoch) {
            return Err(
                "snapshot epoch history incomplete or contains future authority; sync blocks"
                    .to_string(),
            );
        }
        let mut seen = HashSet::new();
        for incoming in &snap.validator_epochs {
            if incoming.epoch == 0 || incoming.epoch > epoch || !seen.insert(incoming.epoch) {
                return Err("snapshot has invalid epoch history".to_string());
            }
            let local = self
                .state
                .load_validator_epoch(incoming.epoch)
                .await?
                .ok_or("snapshot epoch history is not locally committed; sync blocks")?;
            if incoming.effective_height != local.effective_height
                || incoming.validators != local.validators
                || incoming.suspended != local.suspended
                || incoming.weights.len() != local.weights.len()
                || incoming.weights.iter().any(|(key, weight)| {
                    local.weights.get(key).map(u128::to_string).as_ref() != Some(weight)
                })
            {
                return Err(
                    "snapshot epoch history conflicts with locally committed authority".to_string(),
                );
            }
        }
        Ok(())
    }

    /// Certified snapshots must always bind the complete header, including
    /// the state root. An omitted proposer is not a legacy bypass.
    fn verify_snapshot_header(snap: &ExportedStateSnapshot) -> Result<(), String> {
        if snap.height == 0
            || snap.height >= i64::MAX as u64
            || snap.proposer.trim().is_empty()
            || snap.prev_hash.trim().is_empty()
            || snap.module_state_hash_prev.trim().is_empty()
            || snap.module_state_hash_post.trim().is_empty()
            || snap.block_hash.trim().is_empty()
        {
            return Err("snapshot missing complete certified block header".to_string());
        }
        let tx_hash_refs: Vec<&str> = snap.tx_hashes.iter().map(|s| s.as_str()).collect();
        let recomputed = Block::compute_hash_from_parts(
            snap.height as u128,
            snap.timestamp,
            &snap.prev_hash,
            &snap.proposer,
            0,
            0,
            &tx_hash_refs,
            &snap.module_op_ids,
            &snap.module_state_hash_prev,
            &snap.module_state_hash_post,
            &snap.last_commit_signers,
        );
        if recomputed != snap.block_hash {
            return Err(format!(
                "snapshot block_hash commitment mismatch: recomputed {} != {}",
                recomputed, snap.block_hash
            ));
        }
        Ok(())
    }

    /// Shared validator trust rule for consensus and certified snapshots.
    /// Caller must hold the execution guard for epoch > 0, so reads cannot
    /// join a process-global speculative/ambient transaction.
    async fn committed_validator_set_locked(
        &self,
        height: u64,
    ) -> Result<(Vec<String>, Option<ValidatorWeights>, HashSet<String>), String> {
        let epoch_blocks = self.config.epoch_blocks.max(1);
        let epoch = height / epoch_blocks;
        let (active, weights, suspended) = if epoch == 0 {
            (self.config.validators.clone(), None, HashSet::new())
        } else {
            let record = self
                .state
                .load_validator_epoch(epoch)
                .await?
                .ok_or_else(|| {
                    format!(
                        "epoch {} is not locally committed; sync blocks first",
                        epoch
                    )
                })?;
            let boundary = epoch * epoch_blocks;
            if record.epoch != epoch || record.effective_height != boundary {
                return Err("epoch effective height mismatch".to_string());
            }
            let tip = self
                .state
                .try_latest_block()
                .await?
                .ok_or_else(|| "epoch has no locally committed tip".to_string())?;
            if tip.height < (boundary - 1) as u128 {
                return Err("epoch boundary is not locally committed".to_string());
            }
            let suspended: HashSet<String> = record.suspended.into_iter().collect();
            (record.validators, Some(record.weights), suspended)
        };
        Self::validate_epoch_voters(&active, weights.as_ref(), &suspended)?;
        Ok((active, weights, suspended))
    }

    fn validate_epoch_voters(
        active: &[String],
        weights: Option<&ValidatorWeights>,
        suspended: &HashSet<String>,
    ) -> Result<(), String> {
        let unique: HashSet<&String> = active.iter().collect();
        if active.is_empty()
            || active.iter().any(|v| v.is_empty())
            || unique.len() != active.len()
            || active.iter().all(|v| suspended.contains(v))
        {
            return Err("epoch has invalid or empty validator set".to_string());
        }
        if let Some(weights) = weights {
            // Incomplete, zero-weight or overflowed records must not
            // trigger vote_tally's equal-weight fallback.
            let mut total = 0u128;
            for validator in active.iter().filter(|v| !suspended.contains(*v)) {
                let weight = weights
                    .get(validator)
                    .copied()
                    .filter(|w| *w > 0)
                    .ok_or_else(|| "epoch missing positive validator weight".to_string())?;
                total = total
                    .checked_add(weight)
                    .ok_or_else(|| "epoch weight overflow".to_string())?;
            }
        }
        Ok(())
    }

    /// Read the locally committed active validator set at this height.
    pub async fn active_validators(&self, height: u64) -> Result<Vec<String>, String> {
        Ok(self.active_set_and_weights(height).await?.0)
    }

    /// Read the locally committed epoch weights and suspended set.
    pub async fn active_validator_weights(
        &self,
        height: u64,
    ) -> Result<(Option<ValidatorWeights>, HashSet<String>), String> {
        let (_, weights, suspended) = self.active_set_and_weights(height).await?;
        Ok((weights, suspended))
    }

    /// Epoch 0 is configuration-only. For later epochs serialize the
    /// short state read against execution, then release the guard before
    /// signature verification, network I/O or speculative execution.
    pub async fn active_set_and_weights(
        &self,
        height: u64,
    ) -> Result<(Vec<String>, Option<ValidatorWeights>, HashSet<String>), String> {
        if height / self.config.epoch_blocks.max(1) == 0 {
            return self.committed_validator_set_locked(height).await;
        }
        let _guard = execution_guard().await;
        self.committed_validator_set_locked(height).await
    }

    /// Batch 20: valid state-bound precommits for height-1 from
    /// the locally stored payload, deduped by validator. An honest
    /// proposer derives `last_commit_signers` from these and
    /// carries the votes in the proposal/payload so verifiers
    /// check the signer list against signatures, not against
    /// their own local precommit subset (subsets legitimately
    /// differ between nodes that finalized locally vs via sync).
    pub async fn prev_commit_votes(&self, height: u64) -> Option<Vec<Vote>> {
        if height <= 1 {
            return None;
        }
        let _guard = execution_guard().await;
        let prev_payload_val = self
            .state
            .load_block_payload((height - 1) as u128)
            .await
            .ok()??;
        let prev_bp = serde_json::from_value::<BlockPayload>(prev_payload_val).ok()?;
        if prev_bp.height != height - 1 {
            return None;
        }
        let (act, _, _) = self.committed_validator_set_locked(height - 1).await.ok()?;
        let mut seen: HashSet<String> = HashSet::new();
        let mut votes: Vec<Vote> = Vec::new();
        for v in &prev_bp.precommits {
            if v.phase == VotePhase::Precommit
                && v.height == height - 1
                && v.round == prev_bp.round
                && v.block_hash == prev_bp.hash
                && v.state_hash == prev_bp.module_state_hash_post
                && v.verify_vote(&act).is_ok()
                && seen.insert(v.validator.clone())
            {
                votes.push(v.clone());
            }
        }
        Some(votes)
    }

    /// Batch 20: verify a claimed `last_commit_signers` list
    /// against the carried prev-block precommits. Before this,
    /// verifiers only checked ordering + membership: a proposer
    /// could invent signers (shield offline allies from liveness
    /// jailing) or frame honest signers by omission down to any
    /// subset. Now a non-empty signer list must be backed by
    /// exactly those validators' valid state-bound precommits for
    /// the prev block, forming a quorum at height-1 weights.
    /// Empty signers+votes remains allowed (liveness tracking
    /// skipped for that height, the pre-existing behaviour when
    /// no prev payload is known).
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_last_commit(
        &self,
        height: u64,
        prev_hash: &str,
        prev_state_hash: &str,
        signers: &[String],
        votes: &[Vote],
    ) -> Result<(), String> {
        if signers.is_empty() && votes.is_empty() {
            return Ok(());
        }
        if height <= 1 {
            return Err("last_commit_signers must be empty at height <= 1".to_string());
        }
        let vote_signers: HashSet<&str> = votes.iter().map(|v| v.validator.as_str()).collect();
        let claimed: HashSet<&str> = signers.iter().map(|s| s.as_str()).collect();
        if vote_signers.len() != votes.len() || vote_signers != claimed {
            return Err(format!(
                "last_commit_signers {:?} not backed by carried prev precommits {:?}",
                signers,
                votes.iter().map(|v| &v.validator).collect::<Vec<_>>()
            ));
        }
        let round = votes[0].round;
        for v in votes {
            if v.phase != VotePhase::Precommit
                || v.height != height - 1
                || v.round != round
                || v.block_hash != prev_hash
                || v.state_hash != prev_state_hash
            {
                return Err(format!(
                    "last_commit vote from {} does not match prev block",
                    v.validator
                ));
            }
        }
        let (active, weights, suspended) = self.active_set_and_weights(height - 1).await?;
        let tally = vote_tally_certified(
            votes,
            &active,
            weights.as_ref(),
            &suspended,
            VotePhase::Precommit,
            height - 1,
            round,
            prev_hash,
            Some(prev_state_hash),
        );
        if !tally.quorum_reached {
            return Err(format!(
                "last_commit_signers weight {}/{} below prev-height quorum threshold {}",
                tally.weight, tally.total_weight, tally.threshold_weight
            ));
        }
        Ok(())
    }

    pub fn module_mempool(&self) -> Arc<ModuleMempool> {
        self.module_mempool.lock().unwrap().clone()
    }

    /// Gossip a signed module op admitted via RPC.
    pub async fn broadcast_module_op(&self, op: &ModuleOp) {
        self.broadcast(&P2pMessage::ModuleOp { op: op.clone() })
            .await;
    }

    pub async fn peer_count(&self) -> usize {
        self.peers.lock().await.len()
    }

    pub async fn status_json(&self) -> serde_json::Value {
        // Batch 41: corrupt tip surfaces as tip_error with
        // null height, distinct from an empty chain.
        let (tip, tip_error) = match self.state.try_latest_block().await {
            Ok(tip) => (tip, None),
            Err(e) => (None, Some(e)),
        };
        let next_height = tip
            .as_ref()
            .and_then(|t| crate::core::state::height_u64(t.height))
            .map(|h| h.saturating_add(1))
            .unwrap_or(if tip.is_some() { u64::MAX } else { 1 });
        // The REST dispatcher already owns the committed read guard.
        let (active, weights, suspended, epoch_error) =
            match self.committed_validator_set_locked(next_height).await {
                Ok((active, weights, suspended)) => (active, weights, suspended, None),
                Err(e) => (Vec::new(), None, HashSet::new(), Some(e)),
            };
        // Phase 6: expose the epoch weight snapshot + quorum math
        // for the next height. Empty-vote tally reports total /
        // threshold / weighted-mode exactly as vote counting sees it.
        let tally = vote_tally(
            &[],
            &active,
            weights.as_ref(),
            &suspended,
            VotePhase::Precommit,
            next_height,
            0,
            "",
        );
        let mut weight_entries: Vec<(&String, &u128)> = weights
            .as_ref()
            .map(|w| w.iter().collect())
            .unwrap_or_default();
        weight_entries.sort_by(|a, b| a.0.cmp(b.0));
        let validator_weights: serde_json::Map<String, serde_json::Value> = weight_entries
            .into_iter()
            .map(|(addr, w)| (addr.clone(), serde_json::json!(w.to_string())))
            .collect();
        let mut suspended_sorted: Vec<String> = suspended.into_iter().collect();
        suspended_sorted.sort();
        let cs = self.consensus.lock().await;
        serde_json::json!({
            "node_id": self.config.node_id,
            "validator": self.config.my_address(),
            "is_validator": self.config.my_address().map(|a| active.contains(&a)).unwrap_or(false),
            "validators": self.config.validators,
            "active_validators": active,
            "validator_weights": validator_weights,
            "suspended_validators": suspended_sorted,
            "weighted_quorum": tally.weighted,
            "total_weight": tally.total_weight.to_string(),
            "quorum_threshold_weight": tally.threshold_weight.to_string(),
            "epoch": next_height / self.config.epoch_blocks.max(1),
            "epoch_blocks": self.config.epoch_blocks,
            "min_validator_stake": self.config.min_validator_stake.to_string(),
            "min_block_time_secs": self.config.min_block_time_secs,
            "config_hash": self.config.config_hash(),
            "peers_connected": self.peer_count().await,
            "height": tip.as_ref().map(|t| t.height),
            "tip_hash": tip.as_ref().map(|t| t.hash.clone()),
            "tip_error": tip_error,
            "epoch_error": epoch_error,
            "consensus_height": cs.height,
            "round": cs.round,
            "locked_round": cs.lock_state.locked_round,
            "locked_value": cs.lock_state.locked_value,
            "equivocations_detected": cs.vote_tracker.equivocation_count(),
            "genesis_hash": genesis_block_hash(),
            "module_state_hash": self.state.module_state_hash().await.ok(),
            "pending_module_ops": self.module_mempool().size().await,
        })
    }

    /// Gossip a raw signed tx (called from RPC after mempool admission).
    pub async fn broadcast_tx(&self, raw_hex: &str) {
        self.broadcast(&P2pMessage::Tx {
            raw: raw_hex.to_string(),
        })
        .await;
    }

    async fn broadcast(&self, msg: &P2pMessage) {
        self.broadcast_except(msg, None).await;
    }

    async fn broadcast_except(&self, msg: &P2pMessage, ingress: Option<u64>) {
        let frame = match serde_json::to_string(msg) {
            Ok(s) => PeerFrame::from(s),
            Err(_) => return,
        };
        let peers = self.peers.lock().await;
        for (&conn, tx) in peers.iter() {
            // An authenticated ingress already sent us this exact gossip;
            // do not reflect it back. Locally originated gossip and all
            // consensus/sync broadcasts still fan out to every connection.
            if ingress == Some(conn) {
                continue;
            }
            let _ = tx.try_send(PeerFrame {
                line: Arc::clone(&frame.line),
                _bulk_slot: None,
            });
        }
    }

    async fn send_to(&self, conn: u64, msg: &P2pMessage) {
        let _ = self.queue_peer_frame(conn, msg, None).await;
    }

    async fn queue_peer_frame(
        &self,
        conn: u64,
        msg: &P2pMessage,
        bulk_slot: Option<Arc<OwnedSemaphorePermit>>,
    ) -> bool {
        match serde_json::to_string(msg) {
            Ok(line) => {
                self.queue_serialized_peer_frame(conn, line, bulk_slot)
                    .await
            }
            Err(_) => false,
        }
    }

    async fn queue_serialized_peer_frame(
        &self,
        conn: u64,
        line: String,
        bulk_slot: Option<Arc<OwnedSemaphorePermit>>,
    ) -> bool {
        let mut frame = PeerFrame::from(line);
        frame._bulk_slot = bulk_slot;
        let peers = self.peers.lock().await;
        if let Some(tx) = peers.get(&conn) {
            return tx.try_send(frame).is_ok();
        }
        false
    }

    pub async fn persist_wal(&self, wal: &ConsensusWalState) -> Result<(), String> {
        let json = serde_json::to_value(wal).map_err(|e| e.to_string())?;
        self.state
            .save_consensus_wal(&self.config.node_id, wal.height, wal.round, &json)
            .await
    }

    pub async fn recover_consensus_wal(&self) -> Result<bool, String> {
        let Some(raw) = self.state.load_consensus_wal(&self.config.node_id).await? else {
            return Ok(false);
        };
        let wal: ConsensusWalState =
            serde_json::from_value(raw).map_err(|e| format!("corrupt consensus WAL: {}", e))?;
        // Batch 41: corrupt tip errors the recovery instead
        // of reading height 0 and restoring a WAL that may
        // already be finalized.
        let tip_h = self
            .state
            .try_latest_block()
            .await?
            .map(|t| u64::try_from(t.height).unwrap_or(u64::MAX))
            .unwrap_or(0);
        if wal.height > tip_h {
            let mut cs = self.consensus.lock().await;
            cs.restore_from_wal(wal);
            return Ok(true);
        }
        Ok(false)
    }

    pub async fn start(self: Arc<Self>) -> Result<(), String> {
        // A corrupt/unreadable WAL is not a fresh node. Starting consensus
        // with lost round/lock/vote state could allow signing twice after
        // restart. Refuse before spawning ANY node tasks; preserve the WAL
        // and require operator recovery rather than silently resetting it.
        self.recover_consensus_wal()
            .await
            .map_err(|e| format!("consensus WAL recovery refused: {}", e))?;
        println!(
            "🌐 P2P/consensus: node_id={} validator={:?} is_validator={} validators={} quorum={}",
            self.config.node_id,
            self.config.my_address(),
            self.config.is_validator(),
            self.config.validators.len(),
            crate::consensus::bft::quorum(self.config.validators.len())
        );
        if let Some(listen) = self.config.listen {
            let node = self.clone();
            tokio::spawn(async move {
                match TcpListener::bind(listen).await {
                    Ok(listener) => {
                        println!("🌐 P2P listening on {}", listen);
                        loop {
                            match listener.accept().await {
                                Ok((stream, remote)) => {
                                    let ip = remote.ip();
                                    if !node.accept_inbound_ip(ip).await {
                                        eprintln!(
                                            "⛔ P2P rejecting {} (private-only or banned IP)",
                                            remote
                                        );
                                        drop(stream);
                                        continue;
                                    }
                                    let is_private = node.is_private_peer_ip(ip);
                                    if !is_private {
                                        let permit = match node
                                            .peer_semaphore
                                            .clone()
                                            .try_acquire_owned()
                                        {
                                            Ok(p) => p,
                                            Err(_) => {
                                                eprintln!(
                                                    "⛔ P2P rejecting {} — max global peers ({}) reached",
                                                    remote, node.config.max_peers
                                                );
                                                drop(stream);
                                                continue;
                                            }
                                        };
                                        let per_ip_ok = {
                                            let mut counts = node.peer_ip_counts.lock().await;
                                            let c = counts.entry(ip).or_insert(0);
                                            if *c >= node.config.max_peers_per_ip {
                                                false
                                            } else {
                                                *c += 1;
                                                true
                                            }
                                        };
                                        if !per_ip_ok {
                                            eprintln!(
                                                "⛔ P2P rejecting {} — max peers per IP ({}) reached",
                                                remote, node.config.max_peers_per_ip
                                            );
                                            drop(permit);
                                            drop(stream);
                                            continue;
                                        }
                                        let guard = InboundPeerGuard {
                                            _permit: permit,
                                            ip,
                                            ip_counts: node.peer_ip_counts.clone(),
                                        };
                                        let node = node.clone();
                                        tokio::spawn(async move {
                                            let _guard = guard;
                                            node.handle_connection(stream, remote).await;
                                        });
                                    } else {
                                        // Sentry isolation: dedicated private peer slot bypasses public caps.
                                        let node = node.clone();
                                        tokio::spawn(async move {
                                            node.handle_connection(stream, remote).await;
                                        });
                                    }
                                }
                                Err(e) => {
                                    eprintln!("⚠️ P2P accept error: {}", e);
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                }
                            }
                        }
                    }
                    Err(e) => eprintln!("⚠️ P2P listen {} failed: {}", listen, e),
                }
            });
        }
        let initial_dial: Vec<SocketAddr> = self
            .config
            .peers
            .iter()
            .chain(self.config.seed_peers.iter())
            .chain(self.config.private_peers.iter())
            .copied()
            .collect();
        for peer in initial_dial {
            self.dial_peer_loop(peer);
        }
        // Consensus loop.
        {
            let node = self.clone();
            tokio::spawn(async move {
                loop {
                    // Phase 7 event-driven: wake on proposal/vote/tx/op
                    // arrival; 200ms fallback preserves round timeouts.
                    tokio::select! {
                        _ = node.consensus_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                    node.consensus_tick().await;
                }
            });
        }
        // Periodic status gossip (drives sync for lagging/rejoined nodes).
        {
            let node = self.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tick.tick().await;
                    if let Some(tip) = node.state.latest_block().await {
                        // Batch 42: never advertise a wrapped height.
                        if let Some(height) = crate::core::state::height_u64(tip.height) {
                            node.broadcast(&P2pMessage::Status {
                                node_id: node.config.node_id.clone(),
                                height,
                                tip_hash: tip.hash,
                            })
                            .await;
                        } else {
                            eprintln!(
                                "⛔ tip height {} exceeds u64; status gossip skipped",
                                tip.height
                            );
                        }
                    }
                    // Phase 5: re-gossip pending module ops so ops
                    // recovered after a restart (or admitted while
                    // peers were down) reach proposers. Receivers
                    // dedupe by op id.
                    for op in node.module_mempool().peek(100).await {
                        node.broadcast(&P2pMessage::ModuleOp { op }).await;
                    }
                }
            });
        }
        Ok(())
    }

    fn dial_peer_loop(self: &Arc<Self>, peer: SocketAddr) {
        let node = self.clone();
        tokio::spawn(async move {
            {
                let mut dialed = node.dialed_peers.lock().await;
                if !dialed.insert(peer) {
                    return;
                }
            }
            loop {
                match TcpStream::connect(peer).await {
                    Ok(stream) => {
                        println!("🌐 P2P dialed peer {}", peer);
                        node.clone().handle_connection(stream, peer).await;
                        println!("🌐 P2P connection to {} closed; redialing", peer);
                    }
                    Err(e) => {
                        eprintln!("⚠️ P2P dial {} failed: {}; retrying", peer, e);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    async fn hello_msg(&self, local_challenge: String) -> P2pMessage {
        let tip = self.state.latest_block().await;
        let listen_addr = if self.config.sentry_mode || self.config.private_peers_only {
            None
        } else {
            self.config.advertise_addr.map(|a| a.to_string())
        };
        P2pMessage::Hello {
            node_id: self.config.node_id.clone(),
            genesis_hash: genesis_block_hash(),
            height: tip
                .as_ref()
                .map(|t| crate::core::state::height_u64(t.height).unwrap_or(u64::MAX))
                .unwrap_or(0),
            tip_hash: tip.map(|t| t.hash).unwrap_or_default(),
            validator: self.config.my_address(),
            pubkey: format!(
                "0x{}",
                hex::encode(self.identity_key.verifying_key().to_bytes())
            ),
            challenge: local_challenge,
            listen_addr,
            config_hash: self.config.config_hash(),
        }
    }

    async fn handle_connection(self: Arc<Self>, stream: TcpStream, remote: SocketAddr) {
        let conn_id = {
            let mut next = self.next_conn.lock().await;
            let id = *next;
            *next += 1;
            id
        };
        // Votes and control messages are latency sensitive. Avoid Nagle's
        // delayed sends; the original per-peer message/rate bounds remain.
        if let Err(e) = stream.set_nodelay(true) {
            eprintln!("⚠️ P2P failed to set TCP_NODELAY for {}: {}", remote, e);
        }
        let (read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<PeerFrame>(256);
        let writer = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                // A stalled socket may not retain queued snapshot
                // permits (or ordinary peer messages) indefinitely.
                // The delimiter travels with the serialized JSON in a single
                // write_all, rather than a separate small TCP write.
                let written = tokio::time::timeout(
                    P2P_READ_TIMEOUT,
                    write_half.write_all(frame.line.as_bytes()),
                )
                .await;
                if !matches!(written, Ok(Ok(()))) {
                    break;
                }
            }
        });

        let local_challenge = format!("0x{}", hex::encode(rand::random::<[u8; 32]>()));
        let hello = self.hello_msg(local_challenge.clone()).await;
        if let Ok(line) = serde_json::to_string(&hello) {
            if tx.send(line.into()).await.is_err() {
                writer.abort();
                return;
            }
        }

        let my_pubkey_hex = format!(
            "0x{}",
            hex::encode(self.identity_key.verifying_key().to_bytes())
        );
        let mut reader = BufReader::new(read_half);
        let handshake_result: Result<(String, u64, String, Option<String>, Option<String>), String> =
            tokio::time::timeout(P2P_HANDSHAKE_TIMEOUT, async {
                struct PeerHello {
                    node_id: String,
                    height: u64,
                    tip_hash: String,
                    validator: Option<String>,
                    pubkey: String,
                    listen_addr: Option<String>,
                }
                let mut peer_hello: Option<PeerHello> = None;
                let mut peer_auth: Option<(String, String)> = None;
                loop {
                    let Some(line) = read_bounded_line(
                        &mut reader,
                        MAX_P2P_FRAME_BYTES,
                        P2P_HANDSHAKE_TIMEOUT,
                    )
                    .await?
                    else {
                        return Err("connection closed before handshake".to_string());
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let msg: P2pMessage = serde_json::from_str(&line)
                        .map_err(|e| format!("bad handshake message: {}", e))?;
                    match msg {
                        P2pMessage::Hello {
                            node_id,
                            genesis_hash,
                            height,
                            tip_hash,
                            validator,
                            pubkey,
                            challenge,
                            listen_addr,
                            config_hash,
                        } => {
                            if genesis_hash != genesis_block_hash() {
                                return Err(format!(
                                    "genesis mismatch (peer {} != ours {})",
                                    genesis_hash,
                                    genesis_block_hash()
                                ));
                            }
                            // Batch 22: reject peers on different
                            // consensus parameters (or pre-batch-22
                            // peers with no hash) at handshake time.
                            if config_hash != self.config.config_hash() {
                                return Err(format!(
                                    "consensus config mismatch (peer {} != ours {});                                      align epoch/min-stake/quorum/executor/UBI/block-limit/min-block-time env",
                                    if config_hash.is_empty() { "<none>".to_string() } else { config_hash },
                                    self.config.config_hash()
                                ));
                            }
                            if challenge.trim().len() < 16 {
                                return Err("peer hello challenge missing or too short".to_string());
                            }
                            let pk_bytes = parse_ed25519_pubkey(&pubkey)?;
                            if let Some(ref val) = validator {
                                if NusaTxV1::address_from_pubkey(&pk_bytes) != *val {
                                    return Err(format!(
                                        "peer hello validator {} does not match pubkey",
                                        val
                                    ));
                                }
                            }
                            let payload = p2p_auth_payload(
                                &genesis_hash,
                                &challenge,
                                &my_pubkey_hex,
                                &self.config.node_id,
                            );
                            let sig = self.identity_key.sign(&payload);
                            let auth_msg = P2pMessage::HelloAuth {
                                challenge,
                                signature: format!("0x{}", hex::encode(sig.to_bytes())),
                            };
                            if let Ok(line) = serde_json::to_string(&auth_msg) {
                                let _ = tx.send(line.into()).await;
                            }
                            peer_hello = Some(PeerHello {
                                node_id,
                                height,
                                tip_hash,
                                validator,
                                pubkey,
                                listen_addr,
                            });
                        }
                        P2pMessage::HelloAuth {
                            challenge,
                            signature,
                        } => {
                            if challenge != local_challenge {
                                return Err("peer hello_auth challenge mismatch".to_string());
                            }
                            peer_auth = Some((challenge, signature));
                        }
                        _ => {
                            return Err("protocol message received before authentication".to_string());
                        }
                    }
                    if let (Some(ph), Some((ch, sig))) = (&peer_hello, &peer_auth) {
                        verify_peer_auth(
                            &genesis_block_hash(),
                            ch,
                            &ph.pubkey,
                            &ph.node_id,
                            ph.validator.as_deref(),
                            sig,
                        )?;
                        return Ok((
                            ph.node_id.clone(),
                            ph.height,
                            ph.tip_hash.clone(),
                            ph.validator.clone(),
                            ph.listen_addr.clone(),
                        ));
                    }
                }
            })
            .await
            .unwrap_or_else(|_| Err("handshake timed out".to_string()));

        let (peer_node_id, peer_height, peer_tip, peer_validator, peer_listen_addr) =
            match handshake_result {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("⛔ P2P rejecting unauthenticated peer {}: {}", remote, e);
                    self.penalize_peer(remote.ip(), PEER_INVALID_FRAME_PENALTY)
                        .await;
                    writer.abort();
                    return;
                }
            };

        if let Some(raw_addr) = peer_listen_addr {
            if let Ok(sock) = raw_addr.trim().parse::<SocketAddr>() {
                if !self.is_private_peer_ip(sock.ip()) && Some(sock) != self.config.advertise_addr {
                    let mut known = self.known_peers.lock().await;
                    if known.len() < MAX_KNOWN_PEERS {
                        known.insert(sock);
                    }
                }
            }
        }

        self.peers.lock().await.insert(conn_id, tx);
        self.peer_info
            .lock()
            .await
            .insert(conn_id, peer_node_id.clone());
        println!(
            "🌐 P2P peer authenticated: {} validator={:?} height={} tip={}",
            peer_node_id, peer_validator, peer_height, peer_tip
        );
        self.maybe_request_sync(conn_id, peer_height).await;
        if !self.config.private_peers_only {
            self.send_to(conn_id, &P2pMessage::GetPeers).await;
        }

        let mut gossip_budget = GossipBudget::new(Instant::now());
        let mut sync_budget = SyncResponseBudget::default();
        loop {
            let line =
                match read_bounded_line(&mut reader, MAX_P2P_FRAME_BYTES, P2P_READ_TIMEOUT).await {
                    Ok(Some(line)) => line,
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("⚠️ P2P closing connection {}: {}", remote, e);
                        self.penalize_peer(remote.ip(), PEER_INVALID_FRAME_PENALTY)
                            .await;
                        break;
                    }
                };
            if line.trim().is_empty() {
                continue;
            }
            let msg: P2pMessage = match serde_json::from_str(&line) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("⚠️ P2P bad message from {}: {}", remote, e);
                    if self
                        .penalize_peer(remote.ip(), PEER_INVALID_FRAME_PENALTY)
                        .await
                    {
                        eprintln!("⛔ P2P banning misbehaving peer {}", remote);
                        break;
                    }
                    continue;
                }
            };
            match msg {
                P2pMessage::Hello { .. } | P2pMessage::HelloAuth { .. } => {
                    // Duplicate handshake ignored after authentication.
                }
                P2pMessage::Status { height, .. } => {
                    self.maybe_request_sync(conn_id, height).await;
                }
                P2pMessage::GetPeers => {
                    if let Some(addrs) = self
                        .handle_get_peers(conn_id, remote.ip(), Instant::now())
                        .await
                    {
                        self.send_to(conn_id, &P2pMessage::Peers { addrs }).await;
                    }
                }
                P2pMessage::Peers { addrs } => {
                    match self.handle_peers_response(remote.ip(), addrs).await {
                        Ok(discovered) => {
                            for addr in discovered {
                                if !self.config.private_peers_only {
                                    self.dial_peer_loop(addr);
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("⚠️ Rejecting PEX Peers from {}: {}", remote, e);
                            break;
                        }
                    }
                }
                P2pMessage::Tx { raw } => {
                    if gossip_budget.admit(Instant::now(), line.len()) {
                        self.on_tx(conn_id, raw).await;
                    }
                }
                P2pMessage::ModuleOp { op } => {
                    if gossip_budget.admit(Instant::now(), line.len()) {
                        self.on_module_op(conn_id, op).await;
                    }
                }
                P2pMessage::Proposal { proposal } => {
                    self.on_proposal(proposal).await;
                }
                P2pMessage::Vote { vote } => {
                    self.on_vote(vote).await;
                }
                P2pMessage::GetBlocks { from_height } => {
                    // A busy connection can retry from the same local tip
                    // on the next Status. Never queuing extra large frames
                    // is preferable to building a response we cannot serve.
                    let Some(slot) =
                        sync_budget.try_admit(Instant::now(), &self.sync_response_slots)
                    else {
                        continue;
                    };
                    let (frame, issue) =
                        build_sync_frame(&self.state, from_height, MAX_P2P_FRAME_BYTES).await;
                    if let Some((height, error)) = issue {
                        eprintln!(
                            "⛔ GetBlocks from {}: stopped at height {} ({})",
                            remote, height, error
                        );
                    }
                    if let Some(line) = frame {
                        let _ = self
                            .queue_serialized_peer_frame(conn_id, line, Some(slot))
                            .await;
                    }
                }
                P2pMessage::Blocks { blocks } => {
                    if blocks.len() > MAX_SYNC_BLOCKS_PER_MSG {
                        eprintln!(
                            "⛔ P2P rejecting oversized sync batch from {} ({} > {})",
                            remote,
                            blocks.len(),
                            MAX_SYNC_BLOCKS_PER_MSG
                        );
                        self.penalize_peer(remote.ip(), PEER_INVALID_FRAME_PENALTY)
                            .await;
                        break;
                    }
                    for payload in blocks {
                        if let Err(e) = self.apply_block_payload(payload, true).await {
                            eprintln!("⚠️ P2P sync apply failed: {}", e);
                            break;
                        }
                    }
                }
                P2pMessage::GetSnapshot { .. } => {
                    let Some(slot) = self.try_snapshot_export_slot() else {
                        continue;
                    };
                    let slot = Arc::new(slot);
                    if let Ok(snap) = self.export_certified_snapshot().await {
                        if let Ok(chunks) = split_snapshot_chunks(&snap) {
                            for (chunk_index, total_chunks, total_hash, data_hex) in chunks {
                                if !self
                                    .queue_peer_frame(
                                        conn_id,
                                        &P2pMessage::SnapshotChunk {
                                            height: snap.height,
                                            block_hash: snap.block_hash.clone(),
                                            module_state_hash_post: snap
                                                .module_state_hash_post
                                                .clone(),
                                            chunk_index,
                                            total_chunks,
                                            total_hash,
                                            data_hex,
                                        },
                                        Some(slot.clone()),
                                    )
                                    .await
                                {
                                    // Do not continue expensive serialization
                                    // of chunks that cannot be queued.
                                    break;
                                }
                            }
                        }
                    }
                }
                P2pMessage::SnapshotChunk {
                    height,
                    block_hash,
                    module_state_hash_post,
                    chunk_index,
                    total_chunks,
                    total_hash,
                    data_hex,
                } => {
                    let completed = self
                        .accept_requested_snapshot_chunk(
                            conn_id,
                            height,
                            block_hash,
                            module_state_hash_post,
                            chunk_index,
                            total_chunks,
                            total_hash,
                            &data_hex,
                        )
                        .await;
                    match completed {
                        Ok(Some((snap, _slot))) => {
                            if let Err(e) = self.import_certified_snapshot(&snap).await {
                                eprintln!("⛔ Fast state-sync snapshot import failed: {}", e);
                            } else {
                                println!(
                                    "⚡ Fast-synced to snapshot height #{} ({})",
                                    snap.height, snap.block_hash
                                );
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            eprintln!("⛔ Invalid SnapshotChunk from {}: {}", remote, e);
                            self.penalize_peer(remote.ip(), PEER_INVALID_FRAME_PENALTY)
                                .await;
                            break;
                        }
                    }
                }
            }
        }
        self.peers.lock().await.remove(&conn_id);
        self.peer_info.lock().await.remove(&conn_id);
        self.pex_last_request.lock().await.remove(&conn_id);
        self.snapshot_assemblers.lock().await.remove(&conn_id);
        writer.abort();
    }

    async fn reserve_snapshot_request(&self, conn: u64) -> bool {
        let mut pending = self.snapshot_assemblers.lock().await;
        pending.retain(|_, request| request.requested_at.elapsed() < SNAPSHOT_REQUEST_TTL);
        if pending.contains_key(&conn) {
            return false;
        }
        let Ok(slot) = self.snapshot_receive_slots.clone().try_acquire_owned() else {
            return false;
        };
        pending.insert(
            conn,
            PendingSnapshot {
                requested_at: Instant::now(),
                assembler: SnapshotAssembler::default(),
                slot,
            },
        );
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_requested_snapshot_chunk(
        &self,
        conn: u64,
        height: u64,
        block_hash: String,
        module_state_hash_post: String,
        chunk_index: u32,
        total_chunks: u32,
        total_hash: String,
        data_hex: &str,
    ) -> Result<Option<(ExportedStateSnapshot, OwnedSemaphorePermit)>, String> {
        let mut pending = self.snapshot_assemblers.lock().await;
        pending.retain(|_, request| request.requested_at.elapsed() < SNAPSHOT_REQUEST_TTL);
        let Some(request) = pending.get_mut(&conn) else {
            // Unsolicited or late chunks never allocate an assembly.
            return Ok(None);
        };
        let hex_data = data_hex.trim_start_matches("0x");
        let result = if hex_data.len() > 2 * SNAPSHOT_CHUNK_BYTES {
            Err("snapshot chunk exceeds hex size limit".to_string())
        } else {
            hex::decode(hex_data)
                .map_err(|e| format!("invalid snapshot chunk hex: {}", e))
                .and_then(|data| {
                    request.assembler.ingest(
                        height,
                        block_hash,
                        module_state_hash_post,
                        chunk_index,
                        total_chunks,
                        total_hash,
                        data,
                    )
                })
        };
        match result {
            Ok(Some(snapshot)) => {
                let request = pending
                    .remove(&conn)
                    .ok_or_else(|| "snapshot request disappeared".to_string())?;
                Ok(Some((snapshot, request.slot)))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                pending.remove(&conn);
                Err(e)
            }
        }
    }

    async fn maybe_request_sync(&self, conn: u64, peer_height: u64) {
        if let Some(tip) = self.state.latest_block().await {
            if peer_height as u128 > tip.height {
                if (peer_height as u128).saturating_sub(tip.height)
                    >= FAST_SYNC_LAG_THRESHOLD as u128
                    && self.reserve_snapshot_request(conn).await
                {
                    if !self
                        .queue_peer_frame(
                            conn,
                            &P2pMessage::GetSnapshot {
                                height: Some(peer_height),
                            },
                            None,
                        )
                        .await
                    {
                        self.snapshot_assemblers.lock().await.remove(&conn);
                    }
                }
                if let Some(from_height) = tip
                    .height
                    .checked_add(1)
                    .and_then(crate::core::state::height_u64)
                {
                    self.send_to(conn, &P2pMessage::GetBlocks { from_height })
                        .await;
                }
            }
        }
    }

    async fn on_tx(&self, ingress: u64, raw: String) {
        let bytes = match hex::decode(raw.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(_) => return,
        };
        let tx = match NusaTxV1::decode_raw(&bytes) {
            Ok(tx) => tx,
            Err(_) => return,
        };
        if let Err(e) = tx.validate_chain_id() {
            eprintln!("⚠️ Rejecting gossiped transaction: {}", e);
            return;
        }
        if tx.fee == 0 {
            return;
        }
        // A decoded hash is derived from the transaction itself, never a
        // claimed wire hash. Already-pending hashes can only be *rejected*
        // here, never marked verified. Fresh transactions still undergo the
        // full balance, sequence, chain and signature admission checks, and
        // add_transaction still arbitrates concurrent duplicate inserts.
        if self.mempool.contains_pending_hash(&tx.hash).await {
            return;
        }
        // Read committed balances/sequence, never an ambient speculative
        // transaction. Future sequences remain queueable; stale and
        // individually unfunded transactions are rejected. This is local
        // admission only, not the validity rule for received blocks.
        let admission = match tokio::time::timeout(Duration::from_secs(5), execution_guard()).await
        {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let (balance, sequence) = match tokio::time::timeout(
            Duration::from_secs(5),
            self.state.try_get_balance_and_sequence(&tx.from),
        )
        .await
        {
            Ok(Ok(Some(pair))) => pair,
            _ => return,
        };
        if tx.sequence < sequence
            || tx
                .amount
                .checked_add(tx.fee)
                .is_none_or(|cost| cost > balance)
        {
            return;
        }
        // The mempool validates the signature itself. Release the
        // committed read lock before verification or network I/O.
        drop(admission);
        if self.mempool.add_transaction(tx).await.is_ok() {
            self.consensus_notify.notify_waiters();
            self.broadcast_except(&P2pMessage::Tx { raw }, Some(ingress))
                .await;
        }
    }

    /// Phase 4 gossip admission: same checks as fresh RPC submission
    /// (signature, actor, role, freshness window, nonce not yet claimed),
    /// then dedupe into the pending queue and rebroadcast if new.
    async fn on_module_op(&self, ingress: u64, op: ModuleOp) {
        // Keep the existing cheap body-size bound ahead of hashing.
        if op.body.len() > crate::core::module_log::MAX_MODULE_OP_BODY_BYTES {
            return;
        }
        let mempool = self.module_mempool();
        // Content id includes the complete signed op. This local rejection
        // of an existing pending op cannot authorize any new operation.
        if mempool.contains_pending_id(&op.id()).await {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        if let Err(e) = op.verify(Some((now, self.config.auth_window_secs))) {
            eprintln!("⚠️ Rejecting gossiped module op {}: {}", op.id(), e);
            return;
        }
        if let Err(e) = auth::check_role(&op.path, &op.signer) {
            eprintln!(
                "⚠️ Rejecting unauthorized gossiped module op {} ({}): {}",
                op.id(),
                op.path,
                e.message
            );
            return;
        }
        let admission_guard = execution_guard().await;
        match self.state.auth_nonce_claimed(&op.signer, op.nonce).await {
            Ok(false) => {}
            Ok(true) => return, // already finalized in the log
            Err(e) => {
                eprintln!("⚠️ Module op nonce check failed: {}", e);
                return;
            }
        }
        let admitted = mempool.admit(op.clone()).await;
        drop(admission_guard);
        if matches!(admitted, AdmitOutcome::New) {
            // Wake consensus only for genuinely new admitted work, not
            // invalid or repetitive gossip from remote connections.
            self.consensus_notify.notify_waiters();
            self.broadcast_except(&P2pMessage::ModuleOp { op }, Some(ingress))
                .await;
        }
    }

    /// Batch 80: true when consensus has already moved past
    /// this proposal's height/round, so validating it can
    /// no longer lead to a vote in its round. Checked
    /// before expensive validation and again after queueing
    /// for the execution guard.
    async fn proposal_round_is_stale(&self, height: u64, round: u64) -> bool {
        let cs = self.consensus.lock().await;
        cs.height > height || (cs.height == height && round < cs.round)
    }

    async fn on_proposal(&self, proposal: Proposal) {
        let _timing = measure(Stage::IncomingTotal);
        self.consensus_notify.notify_waiters();
        let (active, weights, suspended) = match self.active_set_and_weights(proposal.height).await
        {
            Ok(set) => set,
            Err(e) => {
                eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
                return;
            }
        };
        if let Err(e) = proposal.verify_proposal_weighted(&active, weights.as_ref(), &suspended) {
            eprintln!(
                "⚠️ Rejecting proposal h{} r{}: {}",
                proposal.height, proposal.round, e
            );
            return;
        }
        if let Err(e) = validate_block_limits(&proposal.txs, &proposal.module_ops) {
            eprintln!(
                "⚠️ Rejecting proposal h{} r{}: {}",
                proposal.height, proposal.round, e
            );
            return;
        }
        let tip = match self.state.latest_block().await {
            Some(t) => t,
            None => return,
        };
        if proposal.height as u128 <= tip.height {
            return; // already finalized
        }
        if proposal.height as u128 > tip.height + 1 {
            // We are behind; status/hello sync will pull missing blocks.
            return;
        }
        // Batch 80: shed stale-round proposals before the
        // expensive signature verification + speculative
        // execution. At 400/600 tx/block validation can span
        // a round timeout; without this, queued stale
        // proposals each pay full validation serially behind
        // the execution guard and the current round's
        // proposal never gets processed in time (livelock).
        if self
            .proposal_round_is_stale(proposal.height, proposal.round)
            .await
        {
            return;
        }
        if proposal.prev_hash != tip.hash {
            eprintln!(
                "⚠️ Rejecting proposal h{}: prev_hash {} != tip {}",
                proposal.height, proposal.prev_hash, tip.hash
            );
            return;
        }
        if let Err(e) = validate_proposal_timestamp(
            proposal.timestamp,
            tip.ts,
            chrono::Utc::now().timestamp(),
            self.config.min_block_time_secs,
        ) {
            eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
            return;
        }
        if proposal.module_state_hash_prev.is_empty() || proposal.module_state_hash_post.is_empty()
        {
            eprintln!(
                "⚠️ Rejecting proposal h{} r{}: empty module state hash commitment",
                proposal.height, proposal.round
            );
            return;
        }
        if proposal.valid_round.is_some() || !proposal.polka_votes.is_empty() {
            let Some(vr) = proposal.valid_round else {
                eprintln!(
                    "⚠️ Rejecting proposal h{} r{}: polka_votes present without valid_round",
                    proposal.height, proposal.round
                );
                return;
            };
            if let Err(e) = verify_polka_votes(
                &proposal.polka_votes,
                &active,
                weights.as_ref(),
                &suspended,
                proposal.height,
                proposal.round,
                vr,
                &proposal.block_hash,
                Some(&proposal.module_state_hash_post),
            ) {
                eprintln!(
                    "⚠️ Rejecting proposal h{} r{}: invalid polka proof: {}",
                    proposal.height, proposal.round, e
                );
                return;
            }
        }
        // Phase 4 + High-TPS: check timestamp bounds relative to proposal
        // timestamp, then batch-verify all tx (Ed25519 + ML-DSA-44) and
        // module op signatures in parallel via rayon before execution.
        // Batch 80: the prev-state check runs under the
        // execution guard. The ambient block transaction is
        // process-global, so a prev-hash read taken while
        // another proposal's speculation/apply is in flight
        // joins that transaction and returns its partial/post
        // root — a transient false "module state divergence"
        // rejection (observed at 400/600 tx/block even after
        // the cache-poisoning fix). The guard is released for
        // parallel signature verification (holding it across
        // verification serializes competing proposals behind
        // full validation and livelocks at 600 tx/block), then
        // re-acquired for speculation with a prev re-check, so
        // the speculation still observes exactly the committed
        // parent state the proposal commits to.
        let _prev_guard = {
            let _timing = measure(Stage::IncomingPrevGuardWait);
            execution_guard().await
        };
        {
            for op in &proposal.module_ops {
                let age = proposal.timestamp - op.timestamp;
                if age < -self.config.auth_window_secs || age > self.config.auth_window_secs + 900 {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: module op {} timestamp {} too far from proposal timestamp {}",
                        proposal.height,
                        op.id(),
                        op.timestamp,
                        proposal.timestamp
                    );
                    return;
                }
            }
            match self.state.module_state_hash().await {
                Ok(ours) if ours == proposal.module_state_hash_prev => {}
                Ok(ours) => {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: module state divergence (proposer prev {} != ours {})",
                        proposal.height, proposal.module_state_hash_prev, ours
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("⚠️ Module state hash check failed: {}", e);
                    return;
                }
            }
        }
        drop(_prev_guard);
        // Validate txs + module_ops in parallel and recompute block hash once.
        let verified_txs = {
            let _timing = measure(Stage::IncomingSignatures);
            match Self::validate_block_signatures(&proposal.txs, &proposal.module_ops) {
                Ok(txs) => txs,
                Err(e) => {
                    eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
                    return;
                }
            }
        };
        let recomputed_hash = Self::recompute_block_hash_from_txs(&proposal, &verified_txs);
        if recomputed_hash != proposal.block_hash {
            eprintln!(
                "⚠️ Rejecting proposal h{}: block_hash mismatch {} != {}",
                proposal.height, proposal.block_hash, recomputed_hash
            );
            return;
        }
        // Validate deterministic last_commit_signers ordering and membership.
        if !proposal.last_commit_signers.windows(2).all(|w| w[0] < w[1]) {
            eprintln!(
                "⚠️ Rejecting proposal h{} r{}: last_commit_signers must be strictly sorted and unique",
                proposal.height, proposal.round
            );
            return;
        }
        // Batch 20: signer list must be backed by carried prev
        // precommits forming a prev-height quorum.
        if let Err(e) = self
            .verify_last_commit(
                proposal.height,
                &proposal.prev_hash,
                &proposal.module_state_hash_prev,
                &proposal.last_commit_signers,
                &proposal.last_commit_votes,
            )
            .await
        {
            eprintln!(
                "⚠️ Rejecting proposal h{} r{}: {}",
                proposal.height, proposal.round, e
            );
            return;
        }
        let (active_prev, prev_signers_set): (Vec<String>, HashSet<String>) = if proposal.height > 1
            && !proposal.last_commit_signers.is_empty()
        {
            let (act, _, _) = match self.active_set_and_weights(proposal.height - 1).await {
                Ok(set) => set,
                Err(e) => {
                    eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
                    return;
                }
            };
            for s in &proposal.last_commit_signers {
                if !act.contains(s) {
                    eprintln!(
                            "⚠️ Rejecting proposal h{} r{}: last_commit_signer {} not in h{} active set",
                            proposal.height, proposal.round, s, proposal.height - 1
                        );
                    return;
                }
            }
            (act, proposal.last_commit_signers.iter().cloned().collect())
        } else {
            (Vec::new(), HashSet::new())
        };
        let liveness_ctx: Option<(&[String], &HashSet<String>)> =
            if !active_prev.is_empty() && !prev_signers_set.is_empty() {
                Some((&active_prev, &prev_signers_set))
            } else {
                None
            };
        // Phase 5 pre-execution commitment: speculatively execute
        // txs+ops on a snapshot and only accept (hence prevote) if
        // the computed post-state hash exactly matches the hash
        // committed in the proposal signature.
        {
            let txs = verified_txs;
            let dispatch = self.module_dispatch.lock().unwrap().clone();
            if dispatch.is_none()
                && proposal
                    .module_ops
                    .iter()
                    .any(|op| !is_validator_path(&op.path))
            {
                eprintln!(
                    "⚠️ Rejecting proposal h{}: module dispatch not wired, cannot verify post-state hash",
                    proposal.height
                );
                return;
            }
            let block_proposer = proposal
                .block_proposer
                .as_deref()
                .unwrap_or(&proposal.proposer);
            let _exec_guard = {
                let _timing = measure(Stage::IncomingSpecGuardWait);
                execution_guard().await
            };
            // Batch 80: shed proposals that went stale while
            // queued for the guard, and re-check prev under
            // the guard (state may have advanced via an apply
            // while signatures verified outside it).
            if self
                .proposal_round_is_stale(proposal.height, proposal.round)
                .await
            {
                return;
            }
            match self.state.module_state_hash().await {
                Ok(ours) if ours == proposal.module_state_hash_prev => {}
                Ok(ours) => {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: module state divergence (proposer prev {} != ours {})",
                        proposal.height, proposal.module_state_hash_prev, ours
                    );
                    return;
                }
                Err(e) => {
                    eprintln!("⚠️ Module state hash check failed: {}", e);
                    return;
                }
            }
            let speculative = {
                let _timing = measure(Stage::IncomingSpecExec);
                speculative_execute_with_context(
                    &self.state,
                    dispatch.as_ref(),
                    self.restore_hook().as_ref(),
                    &txs,
                    &proposal.module_ops,
                    proposal.height,
                    proposal.timestamp,
                    Some(block_proposer),
                    liveness_ctx,
                )
                .await
            };
            match speculative {
                Ok(outcome)
                    if post_state_hash_matches(
                        &proposal.module_state_hash_post,
                        &outcome.post_state_hash,
                    ) => {}
                Ok(outcome) => {
                    eprintln!(
                        "⛔ Rejecting proposal h{} r{} from {}: post-state hash mismatch (committed {} != speculative {}); not voting, round will view-change",
                        proposal.height,
                        proposal.round,
                        proposal.proposer,
                        proposal.module_state_hash_post,
                        outcome.post_state_hash
                    );
                    return;
                }
                Err(e) => {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: speculative execution failed: {}",
                        proposal.height, e
                    );
                    return;
                }
            }
        }
        let slash_evidence = {
            let mut cs = self.consensus.lock().await;
            if cs.height != proposal.height {
                cs.height = proposal.height;
                cs.round = 0;
                cs.round_started = Some(Instant::now());
                cs.proposal = None;
                cs.prevotes.clear();
                cs.precommits.clear();
                cs.sent_prevote_for = None;
                cs.sent_precommit_for = None;
                cs.valid_proposal = None;
                cs.polka_votes.clear();
                cs.future_votes.clear();
                cs.lock_state.reset_for_height(proposal.height);
                cs.vote_tracker
                    .prune_below_height(proposal.height.saturating_sub(16));
            }
            if proposal.round < cs.round {
                return;
            }
            if proposal.round > cs.round {
                // C1-4: Prevent single-Byzantine future-round jump attack.
                let within_lookahead =
                    proposal.round <= cs.round.saturating_add(MAX_ROUND_SKIP_LOOKAHEAD);
                let has_skip_votes = cs.future_votes.get(&proposal.round).is_some_and(|votes| {
                    has_round_skip_quorum(
                        votes,
                        &active,
                        weights.as_ref(),
                        &suspended,
                        proposal.height,
                        proposal.round,
                    )
                });
                let has_polka_advance = proposal
                    .valid_round
                    .is_some_and(|vr| vr >= cs.round && proposal.round == vr.saturating_add(1));
                if !within_lookahead || (!has_skip_votes && !has_polka_advance) {
                    eprintln!(
                        "⚠️ Rejecting uncertified future proposal h{} r{} (local r={})",
                        proposal.height, proposal.round, cs.round
                    );
                    return;
                }
                cs.round = proposal.round;
                cs.round_started = Some(Instant::now());
                // C1-3: clear stale prior-round proposal before checking conflicts.
                cs.proposal = None;
                cs.prevotes.clear();
                cs.precommits.clear();
                if let Some(buffered) = cs.future_votes.remove(&proposal.round) {
                    for v in buffered {
                        match v.phase {
                            VotePhase::Prevote => cs.prevotes.push(v),
                            VotePhase::Precommit => cs.precommits.push(v),
                        }
                    }
                }
                let current_round = cs.round;
                cs.future_votes.retain(|r, _| *r > current_round);
                cs.sent_prevote_for = None;
                cs.sent_precommit_for = None;
                // Note: lock_state, valid_proposal, polka_votes intentionally persist across rounds.
            }
            match cs.proposal.clone() {
                Some(existing)
                    if existing.height == proposal.height
                        && existing.round == proposal.round
                        && existing.block_hash != proposal.block_hash =>
                {
                    // Conflicting proposal same height/round: keep first seen and check equivocation.
                    eprintln!(
                        "⚠️ Conflicting proposal h{} r{} ignored (keeping {})",
                        proposal.height, proposal.round, existing.block_hash
                    );
                    let accused = proposal.proposer.clone();
                    match check_equivocation(
                        &accused,
                        &EvidenceMessage::Proposal(existing.clone()),
                        &EvidenceMessage::Proposal(proposal.clone()),
                    ) {
                        Ok(evidence_hash)
                            if cs.submitted_slash_evidence.insert(evidence_hash.clone()) =>
                        {
                            let mut body = serde_json::json!({
                                "validator": accused,
                                "evidence": {
                                    "a": existing,
                                    "b": proposal,
                                }
                            });
                            if let Some(rep) = self.config.my_address() {
                                if let Some(obj) = body.as_object_mut() {
                                    obj.insert("reporter".to_string(), serde_json::json!(rep));
                                }
                            }
                            Some((accused, evidence_hash, body))
                        }
                        _ => None,
                    }
                }
                _ => {
                    cs.proposal = Some(proposal);
                    None
                }
            }
        };
        if let Some((accused, evidence_hash, slash_body)) = slash_evidence {
            self.submit_slash_op(&accused, &evidence_hash, slash_body)
                .await;
        }
    }

    /// Verify block size limits, duplicate module nonces, and all tx + module_op
    /// cryptographic signatures in parallel via `rayon`, preserving exact tx ordering.
    pub(crate) fn validate_block_signatures(
        raw_txs: &[String],
        module_ops: &[ModuleOp],
    ) -> Result<Vec<NusaTxV1>, String> {
        validate_block_limits(raw_txs, module_ops)?;
        let mut seen_nonces = HashSet::with_capacity(module_ops.len());
        for op in module_ops {
            if !seen_nonces.insert((op.signer.as_str(), op.nonce)) {
                return Err(format!(
                    "duplicate module nonce {} for {}",
                    op.nonce, op.signer
                ));
            }
        }
        let (tx_res, op_res) = rayon::join(
            || NusaTxV1::decode_and_verify_batch(raw_txs),
            || verify_module_ops_parallel(module_ops, None),
        );
        for (op, res) in module_ops.iter().zip(op_res) {
            if let Err(e) = res {
                return Err(format!("module op {} invalid: {}", op.id(), e));
            }
        }
        let verified_txs = tx_res?;
        crate::core::nusa_tx::validate_evm_block_gas(&verified_txs)?;
        Ok(verified_txs)
    }

    /// BFT block construction needs only the ordered transaction hashes
    /// and module op ids. Rehashing a Block after each add_transaction/
    /// add_module_op is quadratic in block length and clones entire signed
    /// PQ transactions. Preserve the existing canonical hash exactly while
    /// hashing the complete, bounded block once.
    #[allow(clippy::too_many_arguments)]
    fn validator_block_hash(
        height: u64,
        timestamp: i64,
        prev_hash: &str,
        proposer: &str,
        txs: &[NusaTxV1],
        module_ops: &[ModuleOp],
        module_state_hash_prev: &str,
        module_state_hash_post: &str,
        last_commit_signers: &[String],
    ) -> String {
        let tx_hashes: Vec<&str> = txs.iter().map(|tx| tx.hash.as_str()).collect();
        let op_ids: Vec<String> = module_ops.iter().map(ModuleOp::id).collect();
        // Same canonicalization as Block::set_last_commit_signers.
        // This does not replace the independent strict sorted/unique and
        // prev-height quorum validation at the proposal/apply boundaries.
        let mut signers = last_commit_signers.to_vec();
        signers.sort();
        signers.dedup();
        Block::compute_hash_from_parts(
            height as u128,
            timestamp,
            prev_hash,
            proposer,
            0, // BFT nonce
            0, // BFT difficulty
            &tx_hashes,
            &op_ids,
            module_state_hash_prev,
            module_state_hash_post,
            &signers,
        )
    }

    fn recompute_block_hash_from_txs(proposal: &Proposal, verified_txs: &[NusaTxV1]) -> String {
        let block_proposer = proposal
            .block_proposer
            .as_deref()
            .unwrap_or(&proposal.proposer);
        Self::validator_block_hash(
            proposal.height,
            proposal.timestamp,
            &proposal.prev_hash,
            block_proposer,
            verified_txs,
            &proposal.module_ops,
            &proposal.module_state_hash_prev,
            &proposal.module_state_hash_post,
            &proposal.last_commit_signers,
        )
    }

    fn recompute_block_hash(proposal: &Proposal) -> Result<String, String> {
        let verified_txs = NusaTxV1::decode_and_verify_batch(&proposal.txs)?;
        Ok(Self::recompute_block_hash_from_txs(proposal, &verified_txs))
    }

    async fn on_vote(&self, vote: Vote) {
        self.consensus_notify.notify_waiters();
        let (active, weights, suspended) = match self.active_set_and_weights(vote.height).await {
            Ok(set) => set,
            Err(e) => {
                eprintln!("⚠️ Rejecting vote h{}: {}", vote.height, e);
                return;
            }
        };
        if let Err(e) = vote.verify_vote(&active) {
            eprintln!("⚠️ Rejecting vote from {}: {}", vote.validator, e);
            return;
        }
        let mut wal_to_persist: Option<ConsensusWalState> = None;
        let slash_evidence = {
            let mut cs = self.consensus.lock().await;
            match cs.vote_tracker.record_vote(&vote, &active) {
                Ok(VoteRecordOutcome::Accepted) => {
                    if vote.height == cs.height && vote.round == cs.round {
                        let list = match vote.phase {
                            VotePhase::Prevote => &mut cs.prevotes,
                            VotePhase::Precommit => &mut cs.precommits,
                        };
                        if !list.iter().any(|v| {
                            v.validator == vote.validator && v.block_hash == vote.block_hash
                        }) {
                            list.push(vote);
                        }
                    } else if vote.height == cs.height
                        && vote.round > cs.round
                        && vote.round <= cs.round.saturating_add(MAX_ROUND_SKIP_LOOKAHEAD)
                    {
                        let round = vote.round;
                        let cur_height = cs.height;
                        let skip_ready = {
                            let buf = cs.future_votes.entry(round).or_default();
                            if !buf.iter().any(|v| {
                                v.validator == vote.validator
                                    && v.phase == vote.phase
                                    && v.block_hash == vote.block_hash
                            }) {
                                buf.push(vote);
                            }
                            has_round_skip_quorum(
                                buf,
                                &active,
                                weights.as_ref(),
                                &suspended,
                                cur_height,
                                round,
                            )
                        };
                        if skip_ready {
                            cs.round = round;
                            cs.round_started = Some(Instant::now());
                            cs.proposal = None;
                            cs.prevotes.clear();
                            cs.precommits.clear();
                            if let Some(buffered) = cs.future_votes.remove(&round) {
                                for v in buffered {
                                    match v.phase {
                                        VotePhase::Prevote => cs.prevotes.push(v),
                                        VotePhase::Precommit => cs.precommits.push(v),
                                    }
                                }
                            }
                            cs.future_votes.retain(|r, _| *r > round);
                            cs.sent_prevote_for = None;
                            cs.sent_precommit_for = None;
                            wal_to_persist = Some(cs.to_wal());
                        }
                    }
                    None
                }
                Ok(VoteRecordOutcome::Duplicate) => None,
                Ok(VoteRecordOutcome::Equivocation(evidence)) => {
                    eprintln!(
                        "🚨 EQUIVOCATION DETECTED: validator {} double-voted {:?} at h{} r{} ({} vs {}) — rejecting second vote",
                        evidence.validator,
                        evidence.phase,
                        evidence.height,
                        evidence.round,
                        evidence.vote_a.block_hash,
                        evidence.vote_b.block_hash
                    );
                    if cs
                        .submitted_slash_evidence
                        .insert(evidence.evidence_hash.clone())
                    {
                        Some(evidence)
                    } else {
                        None
                    }
                }
                Err(e) => {
                    eprintln!("⚠️ Vote tracking error for {}: {}", vote.validator, e);
                    None
                }
            }
        };

        if let Some(wal) = wal_to_persist {
            if let Err(e) = self.persist_wal(&wal).await {
                eprintln!("⚠️ Consensus WAL persist on round skip failed: {}", e);
            }
        }
        if let Some(evidence) = slash_evidence {
            let body = evidence.to_slash_body(self.config.my_address().as_deref());
            self.submit_slash_op(&evidence.validator, &evidence.evidence_hash, body)
                .await;
        }
    }

    /// Build, sign, admit, and gossip a `/validator/slash` `ModuleOp` when
    /// equivocation evidence is observed on the consensus network.
    async fn submit_slash_op(
        &self,
        accused: &str,
        evidence_hash: &str,
        slash_body: serde_json::Value,
    ) {
        let Some(key) = &self.config.signing_key else {
            return;
        };
        let body = slash_body.to_string();
        let now = chrono::Utc::now().timestamp();
        let nonce = {
            let mut cs = self.consensus.lock().await;
            let min_nonce = chrono::Utc::now().timestamp_millis().max(1) as u64;
            cs.slash_nonce = cs.slash_nonce.saturating_add(1).max(min_nonce);
            cs.slash_nonce
        };
        let headers: HashMap<String, String> =
            auth::sign_request(key, "POST", "/validator/slash", body.as_bytes(), nonce, now)
                .into_iter()
                .collect();
        let op = ModuleOp {
            path: "/validator/slash".to_string(),
            query: String::new(),
            body,
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            nonce,
            timestamp: now,
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: headers.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: headers.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        };
        let admission_guard = execution_guard().await;
        let admitted = self.module_mempool().admit(op.clone()).await;
        drop(admission_guard);
        match admitted {
            AdmitOutcome::New => {
                println!(
                    "⚖️ Submitted slash op for equivocating validator {} (evidence {})",
                    accused, evidence_hash
                );
                self.broadcast_module_op(&op).await;
            }
            AdmitOutcome::AlreadyPending => {
                eprintln!(
                    "⚠️ Slash op for {} ({}) already pending in module mempool",
                    accused, evidence_hash
                );
            }
            AdmitOutcome::AlreadyFinalized(_) => {
                eprintln!(
                    "⚠️ Slash op for {} ({}) already finalized",
                    accused, evidence_hash
                );
            }
            AdmitOutcome::NonceConflict => {
                eprintln!(
                    "⚠️ Slash op for {} ({}) hit nonce conflict",
                    accused, evidence_hash
                );
            }
            AdmitOutcome::Rejected(err) | AdmitOutcome::StorageError(err) => {
                eprintln!(
                    "⚠️ Slash op for {} ({}) failed admission: {}",
                    accused, evidence_hash, err
                );
            }
        }
    }

    async fn consensus_tick(&self) {
        if !self.config.enabled() {
            return;
        }
        let tip = match self.state.latest_block().await {
            Some(t) => t,
            None => return,
        };
        let Some(next_height) = tip
            .height
            .checked_add(1)
            .and_then(crate::core::state::height_u64)
        else {
            eprintln!(
                "⛔ tip height {} exceeds u64; consensus tick skipped",
                tip.height
            );
            return;
        };
        // Phase 5/6: proposer from the epoch active set; quorum by
        // epoch-snapshotted stake weights (equal-weight fallback in
        // epoch 0 / equal stakes, see bft::vote_tally).
        let (active, weights, suspended) = match self.active_set_and_weights(next_height).await {
            Ok(set) => set,
            Err(e) => {
                eprintln!("⛔ consensus paused at h{}: {}", next_height, e);
                return;
            }
        };
        let i_am_active = self
            .config
            .my_address()
            .map(|a| active.contains(&a))
            .unwrap_or(false);
        let mempool_size = self.mempool.size().await + self.module_mempool().size().await;

        // Phase 1: state transitions under lock; collect actions.
        enum Action {
            Propose,
            Prevote(Proposal, ConsensusWalState),
            Precommit(Proposal, ConsensusWalState),
            Finalize(Proposal, Vec<Vote>),
            None,
        }
        let mut timeout_wal: Option<ConsensusWalState> = None;
        let action = {
            let mut cs = self.consensus.lock().await;
            if cs.height != next_height {
                cs.height = next_height;
                cs.round = 0;
                cs.round_started = Some(Instant::now());
                cs.proposal = None;
                cs.prevotes.clear();
                cs.precommits.clear();
                cs.sent_prevote_for = None;
                cs.sent_precommit_for = None;
                cs.valid_proposal = None;
                cs.polka_votes.clear();
                cs.future_votes.clear();
                cs.lock_state.reset_for_height(next_height);
                cs.vote_tracker
                    .prune_below_height(next_height.saturating_sub(16));
            }
            // Round timeout / view change: only when there is work pending
            // (proposal seen, locked valid proposal, or txs waiting) so idle chains don't churn.
            let work_pending =
                cs.proposal.is_some() || cs.valid_proposal.is_some() || mempool_size > 0;
            if work_pending {
                if let Some(started) = cs.round_started {
                    if started.elapsed()
                        > round_timeout_for_round(self.config.round_timeout, cs.round)
                        && !cs.finalized.contains(&next_height)
                    {
                        if let Some(next_r) = cs.round.checked_add(1) {
                            cs.round = next_r;
                            cs.round_started = Some(Instant::now());
                            cs.proposal = None;
                            cs.prevotes.clear();
                            cs.precommits.clear();
                            if let Some(buffered) = cs.future_votes.remove(&next_r) {
                                for v in buffered {
                                    match v.phase {
                                        VotePhase::Prevote => cs.prevotes.push(v),
                                        VotePhase::Precommit => cs.precommits.push(v),
                                    }
                                }
                            }
                            cs.future_votes.retain(|r, _| *r > next_r);
                            cs.sent_prevote_for = None;
                            cs.sent_precommit_for = None;
                            // Intentionally keep lock_state, valid_proposal, polka_votes across rounds.
                            timeout_wal = Some(cs.to_wal());
                            println!(
                                "⏱️ Consensus view change: height {} -> round {} (proposer {:?})",
                                next_height,
                                cs.round,
                                proposer_for_weighted(
                                    &active,
                                    weights.as_ref(),
                                    &suspended,
                                    next_height,
                                    cs.round
                                )
                            );
                        }
                    }
                }
            } else {
                cs.round_started = Some(Instant::now());
            }

            let my_addr = self.config.my_address();
            let proposer =
                proposer_for_weighted(&active, weights.as_ref(), &suspended, next_height, cs.round);
            // Batch 22: minimum block time — do not propose a
            // fresh block until wall-clock reaches
            // tip_ts + min_block_time_secs. A locked valid
            // proposal (re-proposal) keeps its original timestamp,
            // which already satisfied the bound against the parent.
            let min_block_time_reached = cs.valid_proposal.is_some()
                || chrono::Utc::now().timestamp()
                    >= tip
                        .ts
                        .saturating_add(self.config.min_block_time_secs.max(0));
            if cs.proposal.is_none()
                && (mempool_size > 0 || cs.valid_proposal.is_some())
                && min_block_time_reached
                && my_addr.is_some()
                && proposer.as_deref() == my_addr.as_deref()
                && cs.proposed_in != Some((next_height, cs.round))
            {
                cs.proposed_in = Some((next_height, cs.round));
                Action::Propose
            } else if let Some(proposal) = cs.proposal.clone() {
                if vote_tally_certified(
                    &cs.precommits,
                    &active,
                    weights.as_ref(),
                    &suspended,
                    VotePhase::Precommit,
                    next_height,
                    cs.round,
                    &proposal.block_hash,
                    Some(&proposal.module_state_hash_post),
                )
                .quorum_reached
                    && !cs.finalized.contains(&next_height)
                {
                    cs.finalized.insert(next_height);
                    Action::Finalize(proposal, cs.precommits.clone())
                } else if i_am_active
                    && cs.sent_precommit_for.as_deref() != Some(proposal.block_hash.as_str())
                    && vote_tally_certified(
                        &cs.prevotes,
                        &active,
                        weights.as_ref(),
                        &suspended,
                        VotePhase::Prevote,
                        next_height,
                        cs.round,
                        &proposal.block_hash,
                        Some(&proposal.module_state_hash_post),
                    )
                    .quorum_reached
                {
                    let round = cs.round;
                    cs.lock_state.on_prevote_quorum(round, &proposal.block_hash);
                    let mut seen_polka = HashSet::new();
                    let polka_votes: Vec<Vote> = cs
                        .prevotes
                        .iter()
                        .filter(|v| {
                            v.phase == VotePhase::Prevote
                                && v.height == proposal.height
                                && v.round == round
                                && v.block_hash == proposal.block_hash
                                && v.state_hash == proposal.module_state_hash_post
                                && active.contains(&v.validator)
                                && !suspended.contains(&v.validator)
                                && seen_polka.insert(v.validator.clone())
                        })
                        .take(active.len())
                        .cloned()
                        .collect();
                    cs.valid_proposal = Some(proposal.clone());
                    cs.polka_votes = polka_votes;
                    println!(
                        "🔒 Locked on h{} r{} {} before precommit",
                        proposal.height, cs.round, proposal.block_hash
                    );
                    cs.sent_precommit_for = Some(proposal.block_hash.clone());
                    let wal = cs.to_wal();
                    Action::Precommit(proposal, wal)
                } else if i_am_active && cs.sent_prevote_for.is_none() {
                    if let Some(vr) = proposal.valid_round {
                        if !proposal.polka_votes.is_empty()
                            && cs.lock_state.try_unlock(
                                &proposal.polka_votes,
                                &active,
                                weights.as_ref(),
                                &suspended,
                                proposal.round,
                                vr,
                                &proposal.block_hash,
                                Some(&proposal.module_state_hash_post),
                            )
                        {
                            cs.valid_proposal = Some(proposal.clone());
                            cs.polka_votes = proposal.polka_votes.clone();
                        }
                    }
                    if cs.lock_state.can_prevote(&proposal.block_hash) {
                        cs.sent_prevote_for = Some(proposal.block_hash.clone());
                        let wal = cs.to_wal();
                        Action::Prevote(proposal, wal)
                    } else {
                        // Record decision for this round so we do not re-log every tick.
                        cs.sent_prevote_for = Some(String::new());
                        eprintln!(
                            "🔒 Locked on h{} r{:?} {:?}; refusing to prevote conflicting {}",
                            proposal.height,
                            cs.lock_state.locked_round,
                            cs.lock_state.locked_value,
                            proposal.block_hash
                        );
                        Action::None
                    }
                } else {
                    Action::None
                }
            } else {
                Action::None
            }
        };

        if let Some(wal) = timeout_wal {
            if let Err(e) = self.persist_wal(&wal).await {
                eprintln!("⚠️ Consensus WAL persist on view-change failed: {}", e);
            }
        }

        match action {
            Action::None => {}
            Action::Propose => {
                if let Err(e) = self.propose_block(next_height, &tip.hash).await {
                    eprintln!("⚠️ Propose failed h{}: {}", next_height, e);
                }
            }
            Action::Prevote(proposal, wal) => {
                if let Err(e) = self.persist_wal(&wal).await {
                    eprintln!(
                        "⛔ Refusing to sign/broadcast prevote h{} r{}: WAL persist failed: {}",
                        proposal.height, proposal.round, e
                    );
                    return;
                }
                if let Some(key) = &self.config.signing_key {
                    let vote = sign_vote_with_state_hash(
                        key,
                        VotePhase::Prevote,
                        proposal.height,
                        proposal.round,
                        &proposal.block_hash,
                        &proposal.module_state_hash_post,
                    );
                    self.on_vote(vote.clone()).await;
                    self.broadcast(&P2pMessage::Vote { vote }).await;
                }
            }
            Action::Precommit(proposal, wal) => {
                if let Err(e) = self.persist_wal(&wal).await {
                    eprintln!(
                        "⛔ Refusing to sign/broadcast precommit h{} r{}: WAL persist failed: {}",
                        proposal.height, proposal.round, e
                    );
                    return;
                }
                if let Some(key) = &self.config.signing_key {
                    let vote = sign_vote_with_state_hash(
                        key,
                        VotePhase::Precommit,
                        proposal.height,
                        proposal.round,
                        &proposal.block_hash,
                        &proposal.module_state_hash_post,
                    );
                    println!(
                        "🗳️ Precommit h{} r{} {} (prevote quorum reached)",
                        proposal.height, proposal.round, proposal.block_hash
                    );
                    self.on_vote(vote.clone()).await;
                    self.broadcast(&P2pMessage::Vote { vote }).await;
                }
            }
            Action::Finalize(proposal, precommits) => {
                let payload = BlockPayload {
                    height: proposal.height,
                    hash: proposal.block_hash.clone(),
                    prev_hash: proposal.prev_hash.clone(),
                    timestamp: proposal.timestamp,
                    proposer: proposal.proposer.clone(),
                    block_proposer: proposal.block_proposer.clone(),
                    round: proposal.round,
                    txs: proposal.txs.clone(),
                    precommits,
                    module_ops: proposal.module_ops.clone(),
                    module_state_hash_prev: proposal.module_state_hash_prev.clone(),
                    module_state_hash: String::new(),
                    module_state_hash_post: proposal.module_state_hash_post.clone(),
                    last_commit_signers: proposal.last_commit_signers.clone(),
                    last_commit_votes: proposal.last_commit_votes.clone(),
                };
                let applied = {
                    let _timing = measure(Stage::LocalFinalizeApply);
                    self.apply_block_payload(payload.clone(), true).await
                };
                match applied {
                    Ok(()) => {
                        println!(
                            "✅ Finalized block #{} {} (round {}, quorum precommits)",
                            payload.height, payload.hash, payload.round
                        );
                        // Broadcast the stored payload (carries our
                        // post-execution module state hash).
                        let stored = self
                            .state
                            .load_block_payload(payload.height as u128)
                            .await
                            .ok()
                            .flatten()
                            .and_then(|v| serde_json::from_value::<BlockPayload>(v).ok())
                            .unwrap_or(payload);
                        self.broadcast(&P2pMessage::Blocks {
                            blocks: vec![stored],
                        })
                        .await;
                        if let Some(tip) = self.state.latest_block().await {
                            if let Some(height) = crate::core::state::height_u64(tip.height) {
                                self.broadcast(&P2pMessage::Status {
                                    node_id: self.config.node_id.clone(),
                                    height,
                                    tip_hash: tip.hash,
                                })
                                .await;
                            } else {
                                eprintln!(
                                    "⛔ tip height {} exceeds u64; status gossip skipped",
                                    tip.height
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("⚠️ Finalize h{} failed: {}", proposal.height, e);
                        // C1-2: Never reset sent_prevote_for/sent_precommit_for on the
                        // same round; advance cs.round safely instead and persist WAL.
                        let wal = {
                            let mut cs = self.consensus.lock().await;
                            cs.finalized.remove(&proposal.height);
                            cs.round_started = Some(Instant::now());
                            if let Some(next_r) = cs.round.checked_add(1) {
                                cs.round = next_r;
                                cs.proposal = None;
                                cs.prevotes.clear();
                                cs.precommits.clear();
                                cs.sent_prevote_for = None;
                                cs.sent_precommit_for = None;
                            }
                            cs.to_wal()
                        };
                        if let Err(we) = self.persist_wal(&wal).await {
                            eprintln!(
                                "⚠️ Consensus WAL persist after finalize error failed: {}",
                                we
                            );
                        }
                    }
                }
            }
        }
    }

    async fn epoch_weights_hash(&self, height: u64) -> Result<String, String> {
        let (active, weights, suspended) = self.active_set_and_weights(height).await?;
        Ok(weights_hash(&active, weights.as_ref(), &suspended))
    }

    async fn propose_block(&self, height: u64, prev_hash: &str) -> Result<(), String> {
        let key = self.config.signing_key.as_ref().ok_or("no validator key")?;
        let my_addr = self.config.my_address().ok_or("no validator address")?;
        let (round, valid_proposal, polka_votes, valid_round, wal) = {
            let cs = self.consensus.lock().await;
            (
                cs.round,
                cs.valid_proposal.clone(),
                cs.polka_votes.clone(),
                cs.lock_state.valid_round,
                cs.to_wal(),
            )
        };

        // C1-1: Re-propose locked/valid proposal across rounds preserving original
        // block payload, hash, transactions, module ops, and original block_proposer.
        let proposal = if let (Some(vp), Some(vr)) = (valid_proposal, valid_round) {
            if vp.height == height
                && vp.prev_hash == prev_hash
                && vr < round
                && !polka_votes.is_empty()
            {
                let orig_proposer = vp
                    .block_proposer
                    .clone()
                    .unwrap_or_else(|| vp.proposer.clone());
                let mut reproposed = sign_proposal_with_commit_and_weights(
                    key,
                    crate::core::nusa_tx::active_chain_id(),
                    height,
                    round,
                    prev_hash,
                    &vp.block_hash,
                    vp.timestamp,
                    vp.txs.clone(),
                    vp.module_ops.clone(),
                    vp.module_state_hash_prev.clone(),
                    vp.module_state_hash_post.clone(),
                    Some(vr),
                    polka_votes,
                    Some(orig_proposer),
                    vp.last_commit_signers.clone(),
                    self.epoch_weights_hash(height).await?,
                );
                reproposed.last_commit_votes = vp.last_commit_votes.clone();
                Some(reproposed)
            } else {
                self.build_fresh_proposal(key, &my_addr, height, round, prev_hash)
                    .await?
            }
        } else {
            self.build_fresh_proposal(key, &my_addr, height, round, prev_hash)
                .await?
        };
        let Some(proposal) = proposal else {
            return Ok(());
        };
        self.persist_wal(&wal).await?;
        println!(
            "📦 Proposing block #{} round {} hash {} valid_round {:?} txs {} module_ops {} post_state_hash {}",
            height,
            round,
            proposal.block_hash,
            proposal.valid_round,
            proposal.txs.len(),
            proposal.module_ops.len(),
            proposal.module_state_hash_post
        );
        self.on_proposal(proposal.clone()).await;
        self.broadcast(&P2pMessage::Proposal { proposal }).await;
        Ok(())
    }

    async fn build_fresh_proposal(
        &self,
        key: &SigningKey,
        my_addr: &str,
        height: u64,
        round: u64,
        prev_hash: &str,
    ) -> Result<Option<Proposal>, String> {
        let _timing = measure(Stage::FreshProposalTotal);
        let max_txs = max_txs_per_block();
        let max_ops = max_ops_per_block();
        let max_bytes = max_block_bytes();
        let mut txs = self.mempool.peek_transactions(max_txs).await;
        let mut module_ops = self.module_mempool().peek(max_ops).await;
        let tip_ts = self
            .state
            .try_latest_block()
            .await?
            .map(|t| t.ts)
            .unwrap_or(0);
        // C1-9 + batch 22: positive timestamp at least
        // tip_ts + min_block_time_secs, and never future-dated to
        // get there — if wall-clock has not reached the bound yet,
        // propose nothing this round (consensus_tick also gates).
        let now_ts = chrono::Utc::now().timestamp();
        if now_ts < tip_ts.saturating_add(self.config.min_block_time_secs.max(0)) {
            return Ok(None);
        }
        let timestamp = now_ts.max(tip_ts.saturating_add(1)).max(1);
        // Prune ops too old for the proposal timestamp bound voters enforce.
        let max_age = self.config.auth_window_secs + 900;
        let expired: Vec<ModuleOp> = module_ops
            .iter()
            .filter(|op| timestamp - op.timestamp > max_age)
            .cloned()
            .collect();
        if !expired.is_empty() {
            eprintln!("🧩 Pruning {} expired pending module op(s)", expired.len());
            self.module_mempool().remove_pending(&expired).await;
            let expired_ids: HashSet<String> = expired.iter().map(|op| op.id()).collect();
            module_ops.retain(|op| !expired_ids.contains(&op.id()));
        }
        // Reserve gas in FIFO order before applying the byte limit.
        // The remainder is left in the mempool for the next block.
        txs.truncate(crate::core::nusa_tx::evm_gas_bounded_prefix_len(&txs));
        // Trim txs/ops to stay safely within max_block_bytes.
        let mut raw_txs = Vec::new();
        let mut kept_txs = Vec::new();
        let mut approx_bytes: usize = 0;
        for tx in txs.drain(..) {
            let encoded = format!("0x{}", hex::encode(tx.encode_signed()));
            if approx_bytes + encoded.len() > max_bytes {
                break;
            }
            approx_bytes += encoded.len();
            raw_txs.push(encoded);
            kept_txs.push(tx);
        }
        let mut kept_ops = Vec::new();
        for op in module_ops.drain(..) {
            let sz = serde_json::to_vec(&op).map(|b| b.len()).unwrap_or(0);
            if approx_bytes + sz > max_bytes {
                break;
            }
            approx_bytes += sz;
            kept_ops.push(op);
        }
        if kept_txs.is_empty() && kept_ops.is_empty() {
            return Ok(None);
        }
        let mut last_commit_signers: Vec<String> = Vec::new();
        let mut last_commit_votes: Vec<Vote> = Vec::new();
        let mut active_prev: Vec<String> = Vec::new();
        if let Some(votes) = self.prev_commit_votes(height).await {
            let (act, _, _) = self.active_set_and_weights(height - 1).await?;
            last_commit_signers = votes.iter().map(|v| v.validator.clone()).collect();
            last_commit_signers.sort();
            last_commit_votes = votes;
            active_prev = act;
        }
        let prev_signers_set: HashSet<String> = last_commit_signers.iter().cloned().collect();
        let liveness_ctx: Option<(&[String], &HashSet<String>)> =
            if !active_prev.is_empty() && !prev_signers_set.is_empty() {
                Some((&active_prev, &prev_signers_set))
            } else {
                None
            };
        let dispatch = self.module_dispatch.lock().unwrap().clone();
        // Batch 80: prev hash and speculative post hash under
        // one execution guard. Reading prev outside the guard
        // could join another proposal's in-flight ambient
        // transaction and commit to its partial/post root as
        // "prev" — every voter then rejects this proposal for
        // module-state divergence (observed at 400/600
        // tx/block). Under the guard both hashes describe
        // the same committed parent state.
        let (module_state_hash_prev, module_state_hash_post) = {
            let _guard = {
                let _timing = measure(Stage::ProposalGuardWait);
                execution_guard().await
            };
            // Batch 80: if the round moved on while queueing
            // for the guard, do not spend a full speculative
            // execution on a proposal voters will shed as
            // stale; the next round's proposer builds fresh.
            if self.proposal_round_is_stale(height, round).await {
                return Ok(None);
            }
            let prev = self.state.module_state_hash().await?;
            if prev.is_empty() {
                return Err("empty module_state_hash_prev".to_string());
            }
            let outcome = {
                let _timing = measure(Stage::ProposalSpecExec);
                speculative_execute_with_context(
                    &self.state,
                    dispatch.as_ref(),
                    self.restore_hook().as_ref(),
                    &kept_txs,
                    &kept_ops,
                    height,
                    timestamp,
                    Some(my_addr),
                    liveness_ctx,
                )
                .await?
            };
            (prev, outcome.post_state_hash)
        };
        let module_state_hash_post = if self.config.tamper_post_state_hash {
            eprintln!(
                "🧪 NUSA_TAMPER_POST_STATE_HASH: proposing wrong post-state hash at h{}",
                height
            );
            "0x000000000000000000000000000000000000000000000000000000000000dead".to_string()
        } else {
            module_state_hash_post
        };
        if module_state_hash_post.is_empty() {
            return Err("empty module_state_hash_post".to_string());
        }
        let block_hash = Self::validator_block_hash(
            height,
            timestamp,
            prev_hash,
            my_addr,
            &kept_txs,
            &kept_ops,
            &module_state_hash_prev,
            &module_state_hash_post,
            &last_commit_signers,
        );
        let mut proposal = sign_proposal_with_commit_and_weights(
            key,
            crate::core::nusa_tx::active_chain_id(),
            height,
            round,
            prev_hash,
            &block_hash,
            timestamp,
            raw_txs,
            kept_ops,
            module_state_hash_prev,
            module_state_hash_post,
            None,
            Vec::new(),
            None,
            last_commit_signers,
            self.epoch_weights_hash(height).await?,
        );
        proposal.last_commit_votes = last_commit_votes;
        Ok(Some(proposal))
    }

    /// Apply a finalized/synced block: validate linkage + hash +
    /// quorum, then execute txs+ops and store block + txs + payload
    /// + receipts in one ambient Postgres transaction (phase 6
    /// atomic apply: any failure, including the test-only
    /// NUSA_FAIL_APPLY_AT injection, or a crash before commit,
    /// rolls back every touched table and reloads in-memory module
    /// state, leaving no partial block).
    pub async fn apply_block_payload(
        &self,
        mut payload: BlockPayload,
        require_quorum: bool,
    ) -> Result<(), String> {
        let _timing = measure(Stage::ApplyTotal);
        let _guard = {
            let _timing = measure(Stage::ApplyLockWait);
            self.apply_lock.lock().await
        };
        // Batch 40: corrupt tip is an error, not "no tip".
        let tip = self
            .state
            .try_latest_block()
            .await?
            .ok_or("no genesis/tip")?;
        if payload.height as u128 <= tip.height {
            // Already have it; verify same hash if it's the tip.
            if payload.height as u128 == tip.height && payload.hash != tip.hash {
                return Err(format!(
                    "conflicting block at height {}: ours {} theirs {}",
                    payload.height, tip.hash, payload.hash
                ));
            }
            return Ok(());
        }
        if payload.height as u128 != tip.height + 1 {
            return Err(format!(
                "block height {} not sequential after tip {}",
                payload.height, tip.height
            ));
        }
        if payload.prev_hash != tip.hash {
            return Err(format!(
                "prev_hash {} != tip hash {}",
                payload.prev_hash, tip.hash
            ));
        }
        validate_block_limits(&payload.txs, &payload.module_ops)?;
        if require_quorum && self.config.enabled() {
            validate_proposal_timestamp(
                payload.timestamp,
                tip.ts,
                chrono::Utc::now().timestamp(),
                self.config.min_block_time_secs,
            )?;
            if payload.module_state_hash_prev.is_empty()
                || payload.module_state_hash_post.is_empty()
            {
                return Err(format!(
                    "block h{} missing required module state hash commitments",
                    payload.height
                ));
            }
            // Phase 6: weighted tally against the epoch snapshot
            // for this height (equal-weight fallback epoch 0).
            let (active, weights, suspended) = self.active_set_and_weights(payload.height).await?;
            // Batch 20: state-bound tally, matching the snapshot
            // certification path — precommits for this block hash
            // but a different post-state hash must not finalize it.
            let tally = vote_tally_certified(
                &payload.precommits,
                &active,
                weights.as_ref(),
                &suspended,
                VotePhase::Precommit,
                payload.height,
                payload.round,
                &payload.hash,
                Some(&payload.module_state_hash_post),
            );
            if !tally.quorum_reached {
                return Err(format!(
                    "insufficient precommit quorum for h{}: {} valid, \
                     weight {}/{} (threshold {}, weighted={})",
                    payload.height,
                    tally.count,
                    tally.weight,
                    tally.total_weight,
                    tally.threshold_weight,
                    tally.weighted
                ));
            }
        }
        // Decode + verify txs in parallel via rayon, recompute hash.
        let txs = {
            let _timing = measure(Stage::ApplySignatures);
            NusaTxV1::decode_and_verify_batch(&payload.txs)?
        };
        crate::core::nusa_tx::validate_evm_block_gas(&txs)?;
        let block_proposer = payload
            .block_proposer
            .as_deref()
            .unwrap_or(&payload.proposer);
        let block_hash = Self::validator_block_hash(
            payload.height,
            payload.timestamp,
            &payload.prev_hash,
            block_proposer,
            &txs,
            &payload.module_ops,
            &payload.module_state_hash_prev,
            &payload.module_state_hash_post,
            &payload.last_commit_signers,
        );
        if block_hash != payload.hash {
            return Err(format!(
                "block hash mismatch: recomputed {} != payload {}",
                block_hash, payload.hash
            ));
        }
        if !payload.last_commit_signers.windows(2).all(|w| w[0] < w[1]) {
            return Err("block last_commit_signers must be strictly sorted and unique".to_string());
        }
        // Batch 20: signer list must be backed by carried prev
        // precommits forming a prev-height quorum.
        self.verify_last_commit(
            payload.height,
            &payload.prev_hash,
            &payload.module_state_hash_prev,
            &payload.last_commit_signers,
            &payload.last_commit_votes,
        )
        .await?;
        let (active_prev_apply, prev_signers_apply): (Vec<String>, HashSet<String>) =
            if payload.height > 1 && !payload.last_commit_signers.is_empty() {
                let (act, _, _) = self.active_set_and_weights(payload.height - 1).await?;
                for s in &payload.last_commit_signers {
                    if !act.contains(s) {
                        return Err(format!(
                            "last_commit_signer {} not in h{} active set",
                            s,
                            payload.height - 1
                        ));
                    }
                }
                (act, payload.last_commit_signers.iter().cloned().collect())
            } else {
                (Vec::new(), HashSet::new())
            };
        // Module dispatch must be wired before we mutate anything
        // (validator-only ops execute in core and need none).
        let module_dispatch = self.module_dispatch.lock().unwrap().clone();
        if module_dispatch.is_none()
            && payload
                .module_ops
                .iter()
                .any(|op| !is_validator_path(&op.path))
        {
            return Err(
                "module dispatch not wired; cannot apply block with module ops".to_string(),
            );
        }
        let hook = self.restore_hook();
        // Batch 23: same hook also serves per-op savepoint
        // rollback inside execute_block_effects.
        let hook_for_ops = hook.clone();
        let ops_for_rollback = payload.module_ops.clone();
        let block_proposer_owned = block_proposer.to_string();
        let _exec_guard = {
            let _timing = measure(Stage::ApplyExecGuardWait);
            execution_guard().await
        };
        let txn_timing = measure(Stage::ApplyTxn);
        let applied = with_block_tx(
            &self.state,
            hook.as_ref(),
            &ops_for_rollback,
            TxKind::Apply,
            || async move {
                let liveness_ctx: Option<(&[String], &HashSet<String>)> =
                    if !active_prev_apply.is_empty() && !prev_signers_apply.is_empty() {
                        Some((&active_prev_apply, &prev_signers_apply))
                    } else {
                        None
                    };
                let outcome = execute_block_effects_with_context_and_hook(
                    &self.state,
                    module_dispatch.as_ref(),
                    hook_for_ops.as_ref(),
                    &txs,
                    &payload.module_ops,
                    payload.height,
                    payload.timestamp,
                    Some(block_proposer_owned.as_str()),
                    liveness_ctx,
                )
                .await?;
                // Phase 5: the executed post-state hash must equal
                // the hash committed in the proposal; divergence
                // rolls the whole block back instead of persisting
                // a diverged state. Legacy payloads (empty post)
                // keep phase 4 log-only behaviour.
                if !payload.module_state_hash_post.is_empty()
                    && !post_state_hash_matches(
                        &payload.module_state_hash_post,
                        &outcome.post_state_hash,
                    )
                {
                    return Err(format!(
                        "post-state hash mismatch at h{}: committed {} != executed {}",
                        payload.height, payload.module_state_hash_post, outcome.post_state_hash
                    ));
                }
                if !payload.module_state_hash.is_empty()
                    && payload.module_state_hash != outcome.post_state_hash
                {
                    eprintln!(
                        "⛔ Module state divergence at h{}: payload {} != ours {}",
                        payload.height, payload.module_state_hash, outcome.post_state_hash
                    );
                }
                payload.module_state_hash = outcome.post_state_hash.clone();
                self.state
                    .insert_block(
                        payload.height as u128,
                        &payload.hash,
                        &payload.prev_hash,
                        payload.timestamp,
                        txs.len(),
                    )
                    .await?;
                fail_point("after_block_insert")?;
                crash_point("after_block_insert").await;
                self.state
                    .insert_transactions(payload.height as u128, &txs, &outcome.tx_receipts)
                    .await?;
                let payload_json = serde_json::to_value(&payload).map_err(|e| e.to_string())?;
                self.state
                    .save_block_payload(payload.height as u128, &payload_json)
                    .await?;
                // Receipts persisted inside the block transaction;
                // in-memory record_finalized happens after commit.
                self.state
                    .persist_receipts(&payload.module_ops, &outcome.module_receipts)
                    .await?;
                // Epoch boundary: record the next epoch's Top-N validator
                // set + stake weights + excluded (suspended/jailed) set.
                if (payload.height + 1).is_multiple_of(self.config.epoch_blocks.max(1)) {
                    let next_epoch = (payload.height + 1) / self.config.epoch_blocks.max(1);
                    // Batch 38: epoch snapshot derivation
                    // failure aborts the apply (rollback +
                    // retry) instead of persisting a set
                    // derived from an empty stake list.
                    let (set, weights, suspended) = self.derive_validator_set_and_weights().await?;
                    if self.config.enabled() {
                        Self::validate_epoch_voters(&set, Some(&weights), &suspended)?;
                    }
                    let suspended_vec: Vec<String> = suspended.into_iter().collect();
                    self.state
                        .save_validator_epoch(
                            next_epoch,
                            &set,
                            &weights,
                            &suspended_vec,
                            payload.height + 1,
                        )
                        .await?;
                    println!(
                        "🗳️ Epoch {} validator set from h{}: {:?} weights={:?} suspended={:?}",
                        next_epoch,
                        payload.height + 1,
                        set,
                        weights,
                        suspended_vec
                    );
                }
                Ok::<_, String>((payload, outcome.module_receipts, txs))
            },
        )
        .await;
        drop(txn_timing);
        let (payload, module_receipts, txs) = applied?;
        for receipt in &module_receipts {
            println!(
                "🧩 Module op {} h{}#{} success={}",
                receipt.op_id, receipt.height, receipt.index, receipt.success
            );
        }
        let hashes: Vec<String> = txs.iter().map(|t| t.hash.clone()).collect();
        self.mempool.remove_transactions(&hashes).await;
        if !payload.module_ops.is_empty() {
            self.module_mempool()
                .record_finalized(&payload.module_ops, &module_receipts)
                .await;
        }
        println!(
            "⛓️ Applied block #{} {} txs={} module_ops={} module_state_hash={}",
            payload.height,
            payload.hash,
            txs.len(),
            payload.module_ops.len(),
            payload.module_state_hash
        );
        Ok(())
    }
}

pub(crate) fn parse_ed25519_pubkey(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.trim().strip_prefix("0x").unwrap_or(s.trim()))
        .map_err(|_| "peer pubkey is not valid hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "peer pubkey must be 32 bytes".to_string())
}

pub(crate) fn p2p_auth_payload(
    genesis_hash: &str,
    challenge: &str,
    pubkey: &str,
    node_id: &str,
) -> Vec<u8> {
    format!(
        "nusa-p2p-auth:v1\n{}\n{}\n{}\n{}",
        genesis_hash, challenge, pubkey, node_id
    )
    .into_bytes()
}

pub(crate) fn verify_peer_auth(
    genesis_hash: &str,
    challenge: &str,
    pubkey_hex: &str,
    node_id: &str,
    validator: Option<&str>,
    signature_hex: &str,
) -> Result<String, String> {
    let pk_bytes = parse_ed25519_pubkey(pubkey_hex)?;
    let derived_addr = NusaTxV1::address_from_pubkey(&pk_bytes);
    if let Some(val) = validator {
        if derived_addr != val {
            return Err(format!(
                "validator {} does not match pubkey address {}",
                val, derived_addr
            ));
        }
    }
    let sig_bytes = hex::decode(
        signature_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(signature_hex.trim()),
    )
    .map_err(|_| "peer auth signature is not valid hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "peer auth signature must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| "invalid peer Ed25519 public key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = p2p_auth_payload(genesis_hash, challenge, pubkey_hex, node_id);
    vk.verify_strict(&payload, &sig)
        .map_err(|_| "invalid peer challenge signature".to_string())?;
    Ok(derived_addr)
}

pub(crate) async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<String>, String> {
    tokio::time::timeout(timeout, async move {
        let mut buf = Vec::new();
        loop {
            let available = reader
                .fill_buf()
                .await
                .map_err(|e| format!("p2p read error: {}", e))?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return String::from_utf8(buf)
                    .map(Some)
                    .map_err(|_| "p2p frame is not valid UTF-8".to_string());
            }
            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                if buf.len() + pos > max_bytes {
                    return Err(format!("p2p frame exceeds {} bytes limit", max_bytes));
                }
                buf.extend_from_slice(&available[..pos]);
                reader.consume(pos + 1);
                return String::from_utf8(buf)
                    .map(Some)
                    .map_err(|_| "p2p frame is not valid UTF-8".to_string());
            }
            if buf.len() + available.len() > max_bytes {
                return Err(format!("p2p frame exceeds {} bytes limit", max_bytes));
            }
            buf.extend_from_slice(available);
            let len = available.len();
            reader.consume(len);
        }
    })
    .await
    .map_err(|_| "p2p read timed out".to_string())?
}

pub fn select_top_n_validators(
    stakes: &[ValidatorStake],
    static_genesis: &[String],
    min_stake: u128,
    max_active: usize,
) -> (Vec<String>, ValidatorWeights, HashSet<String>) {
    let max_active = max_active.max(1);
    let mut excluded: HashSet<String> = stakes
        .iter()
        .filter(|s| s.status == "suspended" || s.jailed)
        .map(|s| s.validator.clone())
        .collect();

    let mut eligible: Vec<&ValidatorStake> = stakes
        .iter()
        .filter(|s| s.status == "active" && !s.jailed && s.stake >= min_stake)
        .collect();
    eligible.sort_by(|a, b| {
        b.stake
            .cmp(&a.stake)
            .then_with(|| a.validator.as_bytes().cmp(b.validator.as_bytes()))
    });
    eligible.truncate(max_active);

    // Batch 22 bootstrap rule: the stake-derived set replaces
    // the static set only once at least
    // MIN_STAKERS_TO_REPLACE_STATIC stakers qualify AND there are
    // at least as many eligible stakers as (non-excluded) static
    // validators. Below that threshold static + stakers merge
    // (static first, env order; then stakers, stake order), so a
    // single staker — even at the raised 1000 ZRAX minimum — can
    // never discard the static set and finalize alone. With no
    // static set, eligible stakers are the set (dev/bootstrap).
    let static_live: Vec<String> = static_genesis
        .iter()
        .filter(|v| !excluded.contains(v.as_str()))
        .cloned()
        .collect();
    let stake_set_replaces_static = !static_live.is_empty()
        && eligible.len() >= MIN_STAKERS_TO_REPLACE_STATIC
        && eligible.len() >= static_live.len();
    let mut set: Vec<String> = if stake_set_replaces_static || static_live.is_empty() {
        eligible.iter().map(|s| s.validator.clone()).collect()
    } else if !eligible.is_empty() {
        let mut merged = static_live.clone();
        for s in &eligible {
            if !merged.contains(&s.validator) {
                merged.push(s.validator.clone());
            }
        }
        merged.truncate(max_active);
        merged
    } else {
        let mut fallback: Vec<String> = static_genesis
            .iter()
            .filter(|v| !excluded.contains(v.as_str()))
            .take(max_active)
            .cloned()
            .collect();
        if fallback.is_empty() {
            fallback = static_genesis.iter().take(max_active).cloned().collect();
        }
        fallback
    };
    if set.is_empty() {
        set = static_genesis.iter().take(max_active).cloned().collect();
    }

    let stake_tuples: Vec<(String, u128, bool)> = stakes
        .iter()
        .map(|s| {
            (
                s.validator.clone(),
                s.stake,
                s.status == "suspended" || s.jailed,
            )
        })
        .collect();
    let (weights, bft_excluded) = weights_from_stakes(&set, &stake_tuples, min_stake);
    excluded.extend(bft_excluded);
    (set, weights, excluded)
}

pub(crate) fn validate_block_limits(txs: &[String], module_ops: &[ModuleOp]) -> Result<(), String> {
    let max_txs = max_txs_per_block();
    let max_ops = max_ops_per_block();
    let max_bytes = max_block_bytes();
    if txs.len() > max_txs {
        return Err(format!(
            "block has {} txs, exceeds MAX_TXS_PER_BLOCK ({})",
            txs.len(),
            max_txs
        ));
    }
    if module_ops.len() > max_ops {
        return Err(format!(
            "block has {} module ops, exceeds MAX_OPS_PER_BLOCK ({})",
            module_ops.len(),
            max_ops
        ));
    }
    let tx_bytes: usize = txs.iter().map(|t| t.len()).sum();
    let op_bytes: usize = module_ops
        .iter()
        .map(|op| serde_json::to_vec(op).map(|v| v.len()).unwrap_or(0))
        .sum();
    if tx_bytes + op_bytes > max_bytes {
        return Err(format!(
            "block body size {} bytes exceeds MAX_BLOCK_BYTES ({})",
            tx_bytes + op_bytes,
            max_bytes
        ));
    }
    Ok(())
}

pub(crate) fn validate_proposal_timestamp(
    proposal_ts: i64,
    tip_ts: i64,
    now_ts: i64,
    min_block_time_secs: i64,
) -> Result<(), String> {
    if proposal_ts <= 0 {
        return Err(format!(
            "proposal timestamp {} must be positive",
            proposal_ts
        ));
    }
    if proposal_ts <= tip_ts {
        return Err(format!(
            "proposal timestamp {} must be strictly greater than tip timestamp {}",
            proposal_ts, tip_ts
        ));
    }
    // Batch 22: consensus minimum block time (emission bound).
    // Deterministic: depends only on parent + proposal timestamps
    // and the config-hash-bound parameter, never on local clocks
    // beyond the pre-existing future-drift bound below.
    let earliest = tip_ts.saturating_add(min_block_time_secs.max(0));
    if proposal_ts < earliest {
        return Err(format!(
            "proposal timestamp {} violates minimum block time {}s after tip timestamp {} (earliest {})",
            proposal_ts, min_block_time_secs, tip_ts, earliest
        ));
    }
    if proposal_ts > now_ts.saturating_add(MAX_PROPOSAL_TIME_DRIFT_SECS) {
        return Err(format!(
            "proposal timestamp {} exceeds max future drift ({}s above {})",
            proposal_ts, MAX_PROPOSAL_TIME_DRIFT_SECS, now_ts
        ));
    }
    Ok(())
}

#[cfg(test)]
mod configured_endpoint_tests {
    use super::*;

    #[test]
    fn public_dns_expands_deduplicates_and_preserves_numeric_peers() {
        let mut resolver = |name: &str| {
            assert_eq!(name, "validator.example.invalid:30303");
            Ok(vec![
                "[2001:db8::1]:30303".parse().unwrap(),
                "192.0.2.1:30303".parse().unwrap(),
                "192.0.2.1:30303".parse().unwrap(),
            ])
        };
        let peers = parse_configured_endpoints(
            "127.0.0.1:30303,validator.example.invalid:30303,192.0.2.1:30303",
            true,
            &mut resolver,
        )
        .unwrap();
        assert_eq!(
            peers,
            vec![
                "127.0.0.1:30303".parse().unwrap(),
                "192.0.2.1:30303".parse().unwrap(),
                "[2001:db8::1]:30303".parse().unwrap()
            ]
        );
        assert_eq!(
            choose_advertise_endpoint(&peers[1..], Some("0.0.0.0:30303".parse().unwrap())).unwrap(),
            peers[1]
        );
        assert_eq!(
            choose_advertise_endpoint(&peers[1..], Some("[::]:30303".parse().unwrap())).unwrap(),
            peers[2]
        );
        assert!(
            choose_advertise_endpoint(&peers[2..], Some("0.0.0.0:30303".parse().unwrap())).is_err()
        );
    }

    #[test]
    fn private_and_invalid_names_never_trigger_dns() {
        let mut resolver =
            |_: &str| -> Result<Vec<SocketAddr>, String> { panic!("unexpected DNS lookup") };
        assert!(parse_configured_endpoints(
            "validator.example.invalid:30303",
            false,
            &mut resolver
        )
        .is_err());
        for invalid in [
            "https://validator.example.invalid:30303",
            "validator.example.invalid",
            "bad..name:30303",
            "bad-name:0",
            "999.999.999.999:30303",
        ] {
            assert!(
                parse_configured_endpoints(invalid, true, &mut resolver).is_err(),
                "accepted {invalid}"
            );
        }
        let literal =
            parse_configured_endpoints("[::1]:30303,127.0.0.1:30303", false, &mut resolver)
                .unwrap();
        assert_eq!(literal.len(), 2);
        assert!(parse_configured_endpoints("", true, &mut resolver)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn dns_failure_and_oversized_answers_fail_closed() {
        let mut missing = |_: &str| Err("not found".to_string());
        assert!(
            parse_configured_endpoints("validator.example.invalid:30303", true, &mut missing)
                .is_err()
        );
        let mut bad = |_: &str| {
            Ok(vec![
                "0.0.0.0:30303".parse().unwrap(),
                "192.0.2.1:9999".parse().unwrap(),
            ])
        };
        assert!(
            parse_configured_endpoints("validator.example.invalid:30303", true, &mut bad).is_err()
        );
        let mut oversized = |_: &str| {
            Ok((1..=9)
                .map(|i| format!("192.0.2.{i}:30303").parse().unwrap())
                .collect())
        };
        assert!(parse_configured_endpoints(
            "validator.example.invalid:30303",
            true,
            &mut oversized
        )
        .is_err());
    }
}

#[cfg(test)]
mod phase6_weights_tests {
    use super::*;
    use crate::core::nusa_tx::{sign_nusa_tx, NUSA_CHAIN_ID};
    use crate::core::Mempool;
    use ed25519_dalek::SigningKey;

    fn node(state: Arc<WorldState>) -> P2pNode {
        P2pNode::new(
            ConsensusConfig {
                validators: vec![
                    "nusa1a".to_string(),
                    "nusa1b".to_string(),
                    "nusa1c".to_string(),
                ],
                signing_key: None,
                listen: None,
                peers: Vec::new(),
                seed_peers: Vec::new(),
                private_peers: Vec::new(),
                sentry_mode: false,
                private_peers_only: false,
                advertise_addr: None,
                max_active_validators: DEFAULT_MAX_ACTIVE_VALIDATORS,
                node_id: "test".to_string(),
                round_timeout: Duration::from_secs(5),
                auth_window_secs: 300,
                epoch_blocks: 100,
                min_validator_stake: 1_000,
                min_block_time_secs: 1,
                tamper_post_state_hash: false,
                max_peers: MAX_P2P_PEERS,
                max_peers_per_ip: MAX_P2P_PEERS_PER_IP,
            },
            state,
            Arc::new(Mempool::new(100)),
        )
    }

    #[test]
    fn proposal_with_foreign_chain_transaction_is_rejected() {
        let sender = SigningKey::from_bytes(&[1; 32]);
        let recipient = SigningKey::from_bytes(&[2; 32]);
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
        let tx = sign_nusa_tx(&sender, to, 1, 1, 0, Vec::new(), NUSA_CHAIN_ID + 1);
        let proposal = Proposal {
            chain_id: NUSA_CHAIN_ID,
            height: 1,
            round: 0,
            prev_hash: "0xparent".to_string(),
            block_hash: "0xproposal".to_string(),
            timestamp: 1,
            proposer: "nusa1proposer".to_string(),
            pubkey: String::new(),
            signature: String::new(),
            txs: vec![format!("0x{}", hex::encode(tx.encode_signed()))],
            module_ops: Vec::new(),
            module_state_hash_prev: String::new(),
            module_state_hash_post: String::new(),
            valid_round: None,
            polka_votes: Vec::new(),
            block_proposer: None,
            last_commit_signers: Vec::new(),
            last_commit_votes: Vec::new(),
            weights_hash: String::new(),
        };

        let err = P2pNode::recompute_block_hash(&proposal).unwrap_err();
        assert!(err.contains("Invalid chain_id"));
    }

    #[tokio::test]
    async fn epoch_zero_equal_then_snapshot_weights() {
        let state = Arc::new(WorldState::new_in_memory());
        let mut node = node(state.clone());
        node.config.epoch_blocks = 2;
        // Epoch 0: static set, equal quorum (no weights).
        let (set, weights, suspended) = node.active_set_and_weights(1).await.unwrap();
        assert_eq!(set.len(), 3);
        assert!(weights.is_none());
        assert!(suspended.is_empty());
        // Epoch 1 snapshot recorded with stake weights + suspended.
        let weights_map: HashMap<String, u128> = HashMap::from([
            ("nusa1a".to_string(), 60u128),
            ("nusa1b".to_string(), 20u128),
            ("nusa1c".to_string(), 20u128),
        ]);
        state
            .save_validator_epoch(1, &set, &weights_map, &["nusa1z".to_string()], 2)
            .await
            .unwrap();
        assert!(node.active_set_and_weights(2).await.is_err());
        let tip = state.latest_block().await.unwrap();
        state
            .insert_block(1, "0xboundary1", &tip.hash, 1_700_000_001, 0)
            .await
            .unwrap();
        let (set1, weights1, suspended1) = node.active_set_and_weights(2).await.unwrap();
        assert_eq!(set1, set);
        assert_eq!(weights1, Some(weights_map));
        assert!(suspended1.contains("nusa1z"));
        let (weights2, _) = node.active_validator_weights(2).await.unwrap();
        assert!(weights2.is_some());
        // Legacy epoch row (empty weights) must fail closed even
        // with its boundary present locally.
        state
            .save_validator_epoch(2, &set, &HashMap::new(), &[], 4)
            .await
            .unwrap();
        state
            .insert_block(2, "0xepoch1", "0xboundary1", 1_700_000_002, 0)
            .await
            .unwrap();
        state
            .insert_block(3, "0xboundary2", "0xepoch1", 1_700_000_003, 0)
            .await
            .unwrap();
        let err = node.active_set_and_weights(4).await.unwrap_err();
        assert!(err.contains("missing positive validator weight"));
    }
}

#[cfg(test)]
mod wave2_p0_regression_tests {
    use super::*;
    use crate::core::nusa_tx::{sign_nusa_tx, NUSA_CHAIN_ID};
    use crate::core::Mempool;
    use ed25519_dalek::{Signer, SigningKey};

    fn val_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn val_addr(seed: u8) -> String {
        NusaTxV1::address_from_pubkey(&val_key(seed).verifying_key().to_bytes())
    }

    #[test]
    fn production_boot_rejects_unsafe_genesis_validator_config() {
        let validators: Vec<String> = (1..=4).map(val_addr).collect();
        assert!(validate_production_genesis_validators(&[], 50, false).is_ok());
        assert!(validate_production_genesis_validators(&[], 50, true).is_err());
        assert!(validate_production_genesis_validators(&validators[..1], 50, true).is_err());
        assert!(validate_production_genesis_validators(&validators[..3], 50, true).is_err());
        assert!(validate_production_genesis_validators(&validators, 3, true).is_err());
        let mut duplicate = validators.clone();
        duplicate[3] = duplicate[0].clone();
        assert!(validate_production_genesis_validators(&duplicate, 50, true).is_err());
        let mut invalid = validators.clone();
        invalid[3] = "nusa1invalid".into();
        assert!(validate_production_genesis_validators(&invalid, 50, true).is_err());
        let mut noncanonical = validators.clone();
        noncanonical[3] = noncanonical[3].to_uppercase();
        assert!(validate_production_genesis_validators(&noncanonical, 50, true).is_err());
        assert!(validate_production_genesis_validators(&validators, 4, true).is_ok());
    }

    fn mk_node(
        state: Arc<WorldState>,
        validators: Vec<String>,
        my_key: Option<SigningKey>,
        node_id: &str,
    ) -> P2pNode {
        P2pNode::new(
            ConsensusConfig {
                validators,
                signing_key: my_key,
                listen: None,
                peers: Vec::new(),
                seed_peers: Vec::new(),
                private_peers: Vec::new(),
                sentry_mode: false,
                private_peers_only: false,
                advertise_addr: None,
                max_active_validators: DEFAULT_MAX_ACTIVE_VALIDATORS,
                node_id: node_id.to_string(),
                round_timeout: Duration::from_secs(60),
                auth_window_secs: 300,
                epoch_blocks: 100,
                min_validator_stake: 1_000,
                min_block_time_secs: 1,
                tamper_post_state_hash: false,
                max_peers: MAX_P2P_PEERS,
                max_peers_per_ip: MAX_P2P_PEERS_PER_IP,
            },
            state,
            Arc::new(Mempool::new(100)),
        )
    }

    async fn build_signed_transfer_proposal(
        state: &Arc<WorldState>,
        proposer_key: &SigningKey,
        height: u64,
        round: u64,
        ts: i64,
        sender_seed: u8,
        recipient_seed: u8,
    ) -> Proposal {
        let sender = val_key(sender_seed);
        let to = val_addr(recipient_seed);
        let from = val_addr(sender_seed);
        let seq = state.get_sequence(&from).await.unwrap_or(0);
        let tx = sign_nusa_tx(&sender, to, 10, 1, seq, Vec::new(), NUSA_CHAIN_ID);
        let raw_tx = format!("0x{}", hex::encode(tx.encode_signed()));
        let tip = state.latest_block().await.unwrap();
        let proposer_addr = NusaTxV1::address_from_pubkey(&proposer_key.verifying_key().to_bytes());

        let mut block = Block::new(height as u128, tip.hash.clone(), proposer_addr.clone());
        block.timestamp = ts;
        block.add_transaction(tx.clone());
        let prev_hash_state = state.module_state_hash().await.unwrap();
        let outcome = speculative_execute_with_context(
            state,
            None,
            None,
            &[tx],
            &[],
            height,
            ts,
            Some(&proposer_addr),
            None,
        )
        .await
        .unwrap();
        block.set_module_state_hashes(prev_hash_state.clone(), outcome.post_state_hash.clone());
        sign_proposal_v3(
            proposer_key,
            height,
            round,
            &tip.hash,
            &block.hash,
            ts,
            vec![raw_tx],
            Vec::new(),
            prev_hash_state,
            outcome.post_state_hash,
            None,
            Vec::new(),
            None,
        )
    }

    #[tokio::test]
    async fn c1_1_and_h1_2_multi_round_valid_proposal_auto_reproposal() {
        let state = Arc::new(WorldState::new_in_memory());
        state.create_account(val_addr(10), 1_000_000).await;
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        // Height = 1: round 0 proposer is vals[1] (seed 2), round 1 proposer is vals[2] (seed 3).
        let node_r1 = mk_node(state.clone(), vals.clone(), Some(val_key(3)), "node-3");
        let now = chrono::Utc::now().timestamp().max(100);
        let p_r0 = build_signed_transfer_proposal(&state, &val_key(2), 1, 0, now, 10, 11).await;

        node_r1.on_proposal(p_r0.clone()).await;
        // Inject strict >2/3 prevote polka at round 0 for p_r0.
        for seed in [1u8, 2u8, 3u8] {
            let v = sign_vote_with_state_hash(
                &val_key(seed),
                VotePhase::Prevote,
                1,
                0,
                &p_r0.block_hash,
                &p_r0.module_state_hash_post,
            );
            node_r1.on_vote(v).await;
        }
        // consensus_tick transitions to precommit, storing valid_proposal + polka_votes + lock.
        node_r1.consensus_tick().await;
        {
            let mut cs = node_r1.consensus.lock().await;
            assert_eq!(cs.lock_state.valid_round, Some(0));
            assert_eq!(
                cs.valid_proposal.as_ref().map(|p| &p.block_hash),
                Some(&p_r0.block_hash)
            );
            assert_eq!(cs.polka_votes.len(), 3);
            // Force a round timeout into round 1 (now vals[2] / node_r1 is proposer).
            cs.round_started = Some(Instant::now() - Duration::from_secs(120));
        }
        // Tick triggers view-change to round 1 (preserving valid_proposal & polka_votes)
        // and auto-reproposes the locked block immediately on round 1.
        node_r1.consensus_tick().await;
        let reproposed = {
            let cs = node_r1.consensus.lock().await;
            assert_eq!(cs.round, 1);
            assert!(cs.valid_proposal.is_some());
            assert_eq!(cs.polka_votes.len(), 3);
            cs.proposal.clone().expect("round 1 re-proposal must exist")
        };
        assert_eq!(reproposed.round, 1);
        assert_eq!(reproposed.proposer, val_addr(3));
        assert_eq!(
            reproposed.block_proposer.as_deref(),
            Some(val_addr(2).as_str())
        );
        assert_eq!(reproposed.block_hash, p_r0.block_hash);
        assert_eq!(reproposed.valid_round, Some(0));
        assert_eq!(reproposed.polka_votes.len(), 3);
        assert_eq!(reproposed.verify_proposal(&vals), Ok(()));
        assert_eq!(
            P2pNode::recompute_block_hash(&reproposed).unwrap(),
            p_r0.block_hash
        );

        // Validator locked at round 0 on a conflicting hash MUST NOT unlock on valid_round = 0,
        // while an unlocked validator (at round 0) accepts the certified round-1 re-proposal
        // and updates valid_round to 0.
        let mut conflicting_lock = BftLockState::new(1);
        conflicting_lock.on_prevote_quorum(0, "0xother");
        assert!(!conflicting_lock.try_unlock(
            &reproposed.polka_votes,
            &vals,
            None,
            &HashSet::new(),
            reproposed.round,
            reproposed.valid_round.unwrap(),
            &reproposed.block_hash,
            Some(&reproposed.module_state_hash_post),
        ));

        let follower = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "node-1");
        follower.on_proposal(reproposed.clone()).await;
        follower.consensus_tick().await;
        assert_eq!(
            follower.consensus.lock().await.sent_prevote_for.as_deref(),
            Some(reproposed.block_hash.as_str())
        );

        // And a polka obtained at round 1 (> locked_round 0) unlocks `conflicting_lock` at round 2.
        let r1_polka = vec![
            sign_vote_with_state_hash(
                &val_key(1),
                VotePhase::Prevote,
                1,
                1,
                &reproposed.block_hash,
                &reproposed.module_state_hash_post,
            ),
            sign_vote_with_state_hash(
                &val_key(2),
                VotePhase::Prevote,
                1,
                1,
                &reproposed.block_hash,
                &reproposed.module_state_hash_post,
            ),
            sign_vote_with_state_hash(
                &val_key(3),
                VotePhase::Prevote,
                1,
                1,
                &reproposed.block_hash,
                &reproposed.module_state_hash_post,
            ),
        ];
        assert!(conflicting_lock.try_unlock(
            &r1_polka,
            &vals,
            None,
            &HashSet::new(),
            2,
            1,
            &reproposed.block_hash,
            Some(&reproposed.module_state_hash_post),
        ));
    }

    #[tokio::test]
    async fn startup_refuses_malformed_consensus_wal_without_clearing_it() {
        let state = Arc::new(WorldState::new_in_memory());
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let node = Arc::new(mk_node(
            state.clone(),
            vals,
            Some(val_key(1)),
            "wal-refusal",
        ));
        let malformed = serde_json::json!({"height": 1, "round": "invalid"});
        state
            .save_consensus_wal("wal-refusal", 1, 0, &malformed)
            .await
            .unwrap();
        let err = node.clone().start().await.unwrap_err();
        assert!(err.contains("consensus WAL recovery refused"), "{err}");
        assert!(err.contains("corrupt consensus WAL"), "{err}");
        assert_eq!(
            state.load_consensus_wal("wal-refusal").await.unwrap(),
            Some(malformed)
        );
        assert!(node.peers.lock().await.is_empty());
    }

    #[tokio::test]
    async fn c1_2_wal_recovery_and_finalize_failure_advances_round() {
        let state = Arc::new(WorldState::new_in_memory());
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let node1 = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "val-1");
        let now = chrono::Utc::now().timestamp().max(100);
        let prop = build_signed_transfer_proposal(&state, &val_key(2), 1, 0, now, 10, 11).await;

        node1.on_proposal(prop.clone()).await;
        // First tick casts Prevote + persists WAL.
        node1.consensus_tick().await;

        // Fresh node restart recovers height/round/sent_prevote_for from WAL.
        let node_restarted = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "val-1");
        assert!(node_restarted.recover_consensus_wal().await.unwrap());
        {
            let cs = node_restarted.consensus.lock().await;
            assert_eq!(cs.height, 1);
            assert_eq!(cs.round, 0);
            assert_eq!(
                cs.sent_prevote_for.as_deref(),
                Some(prop.block_hash.as_str())
            );
        }

        // Simulate finalize failure in consensus_tick (e.g. missing quorum precommits
        // on bad precommit or apply error): verify round advances cleanly on Err.
        {
            let mut cs = node_restarted.consensus.lock().await;
            cs.proposal = Some(prop.clone());
            cs.sent_precommit_for = Some(prop.block_hash.clone());
            // Craft invalid precommits from wrong round? Wait: consensus_tick checks has_weighted_quorum,
            // so give valid precommits + tamper payload failure via tampered block_hash mismatch in cs.
            // Batch 20: precommits must be state-bound to reach the
            // finalize attempt whose failure advances the round.
            let bad_precommits = vec![
                sign_vote_with_state_hash(
                    &val_key(1),
                    VotePhase::Precommit,
                    1,
                    0,
                    &prop.block_hash,
                    &prop.module_state_hash_post,
                ),
                sign_vote_with_state_hash(
                    &val_key(2),
                    VotePhase::Precommit,
                    1,
                    0,
                    &prop.block_hash,
                    &prop.module_state_hash_post,
                ),
                sign_vote_with_state_hash(
                    &val_key(3),
                    VotePhase::Precommit,
                    1,
                    0,
                    &prop.block_hash,
                    &prop.module_state_hash_post,
                ),
            ];
            cs.precommits = bad_precommits;
            // Make proposal.prev_hash bad so apply_block_payload returns Err.
            if let Some(ref mut p) = cs.proposal {
                p.prev_hash = "0xwrongtip".to_string();
            }
        }
        node_restarted.consensus_tick().await;
        {
            let cs = node_restarted.consensus.lock().await;
            assert_eq!(
                cs.round, 1,
                "finalize failure must advance round rather than resetting same-round votes"
            );
            assert!(cs.sent_prevote_for.is_none());
            assert!(cs.sent_precommit_for.is_none());
        }
    }

    #[tokio::test]
    async fn c1_3_and_c1_4_round_jump_clears_proposal_and_blocks_uncertified_future_round() {
        let state = Arc::new(WorldState::new_in_memory());
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let node = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "val-1");
        let now = chrono::Utc::now().timestamp().max(100);

        // Round 0 proposal from vals[1].
        let p_r0 = build_signed_transfer_proposal(&state, &val_key(2), 1, 0, now, 10, 11).await;
        node.on_proposal(p_r0.clone()).await;
        assert_eq!(node.consensus.lock().await.round, 0);

        // Byzantine proposer tries jumping to round 10 without >1/3 skip quorum or valid_round proof.
        // Round 10 at h=1 -> proposer index (1+10)%3 = 2 (vals[2], seed 3).
        let p_future =
            build_signed_transfer_proposal(&state, &val_key(3), 1, 10, now + 1, 10, 11).await;
        node.on_proposal(p_future).await;
        assert_eq!(
            node.consensus.lock().await.round,
            0,
            "uncertified future proposal must NOT advance cs.round"
        );

        // Same-round conflicting proposal at r=0 DOES trigger equivocation evidence.
        let p_r0_conflict =
            build_signed_transfer_proposal(&state, &val_key(2), 1, 0, now + 2, 10, 12).await;
        node.on_proposal(p_r0_conflict).await;
        assert_eq!(
            node.consensus.lock().await.submitted_slash_evidence.len(),
            1,
            "same-round conflicting proposal must record equivocation"
        );

        // Certify round 1 skip with >1/3 votes (2/3 validators = 2/3 > 1/3).
        node.on_vote(sign_vote(&val_key(1), VotePhase::Prevote, 1, 1, "nil"))
            .await;
        node.on_vote(sign_vote(&val_key(3), VotePhase::Prevote, 1, 1, "nil"))
            .await;
        assert_eq!(node.consensus.lock().await.round, 1);

        // Proposal at round 1 (different block_hash from round 0) must be accepted cleanly
        // with NO false cross-round equivocation!
        let p_r1 = build_signed_transfer_proposal(&state, &val_key(3), 1, 1, now + 3, 10, 13).await;
        node.on_proposal(p_r1.clone()).await;
        {
            let cs = node.consensus.lock().await;
            assert_eq!(cs.proposal.as_ref().map(|p| p.round), Some(1));
            assert_eq!(
                cs.submitted_slash_evidence.len(),
                1,
                "cross-round proposal must NOT trigger false equivocation"
            );
        }

        // Timeout at u64::MAX must not panic or overflow.
        {
            let mut cs = node.consensus.lock().await;
            cs.round = u64::MAX;
            cs.sent_prevote_for = Some("keep".to_string());
            cs.round_started = Some(Instant::now() - Duration::from_secs(120));
        }
        node.consensus_tick().await;
        assert_eq!(node.consensus.lock().await.round, u64::MAX);
        assert_eq!(
            node.consensus.lock().await.sent_prevote_for.as_deref(),
            Some("keep")
        );
    }

    #[tokio::test]
    async fn c1_5_bounded_frame_peer_auth_and_block_limits() {
        // read_bounded_line enforces max_bytes and timeout.
        let mut ok_reader = BufReader::new(&b"{\"ok\":true}\n"[..]);
        let line = read_bounded_line(&mut ok_reader, 64, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(line, "{\"ok\":true}");

        let oversized = format!("{}\n", "x".repeat(200));
        let mut bad_reader = BufReader::new(oversized.as_bytes());
        let err = read_bounded_line(&mut bad_reader, 64, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("exceeds"), "unexpected error: {err}");

        // Timeout check on stalled reader (duplex pipe with no data sent).
        let (mut _writer, client_half) = tokio::io::duplex(64);
        let mut stalled = BufReader::new(client_half);
        let timeout_err = read_bounded_line(&mut stalled, 64, Duration::from_millis(30))
            .await
            .unwrap_err();
        assert!(
            timeout_err.contains("timed out"),
            "unexpected error: {timeout_err}"
        );

        // Peer challenge authentication.
        let key = val_key(5);
        let pubkey_hex = format!("0x{}", hex::encode(key.verifying_key().to_bytes()));
        let addr = val_addr(5);
        let challenge = "0x11223344556677889900aabbccddeeff";
        let payload = p2p_auth_payload("0xgen", challenge, &pubkey_hex, "node-5");
        let sig_hex = format!("0x{}", hex::encode(key.sign(&payload).to_bytes()));
        assert_eq!(
            verify_peer_auth(
                "0xgen",
                challenge,
                &pubkey_hex,
                "node-5",
                Some(&addr),
                &sig_hex
            )
            .unwrap(),
            addr
        );
        // Spoofed validator address rejected.
        assert!(verify_peer_auth(
            "0xgen",
            challenge,
            &pubkey_hex,
            "node-5",
            Some(&val_addr(6)),
            &sig_hex
        )
        .is_err());
        // Mismatched challenge rejected.
        assert!(verify_peer_auth(
            "0xgen",
            "0xwrong",
            &pubkey_hex,
            "node-5",
            Some(&addr),
            &sig_hex
        )
        .is_err());

        // Block limits enforced.
        let too_many_txs = vec!["0x00".to_string(); MAX_TXS_PER_BLOCK + 1];
        assert!(validate_block_limits(&too_many_txs, &[]).is_err());
        let huge_txs = vec![format!("0x{}", "aa".repeat(MAX_BLOCK_BYTES / 2 + 100))];
        assert!(validate_block_limits(&huge_txs, &[]).is_err());
    }

    #[tokio::test]
    async fn c1_7_p2p_on_module_op_enforces_role_check() {
        let state = Arc::new(WorldState::new_in_memory());
        let node = mk_node(state.clone(), vec![val_addr(1)], None, "node-1");
        let attacker = val_key(42);
        let now = chrono::Utc::now().timestamp();
        let body = r#"{"validator":"nusa1someone"}"#;
        let hdrs: HashMap<String, String> = auth::sign_request(
            &attacker,
            "POST",
            "/validator/unsuspend",
            body.as_bytes(),
            1,
            now,
        )
        .into_iter()
        .collect();
        let unauthorized_op = ModuleOp {
            path: "/validator/unsuspend".to_string(),
            query: String::new(),
            body: body.to_string(),
            signer: hdrs[auth::HEADER_SIGNER].clone(),
            pubkey: hdrs[auth::HEADER_PUBKEY].clone(),
            nonce: 1,
            timestamp: now,
            signature: hdrs[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: hdrs.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: hdrs.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        };
        assert!(unauthorized_op.verify(Some((now, 300))).is_ok());
        // Attacker is NOT in OPERATOR_ADDRESSES -> P2P gossip must reject before mempool!
        node.on_module_op(0, unauthorized_op).await;
        assert_eq!(node.module_mempool().size().await, 0);
    }

    // ---- Batch 22 adversarial tests ----

    fn stake_row(validator: &str, stake: u128) -> ValidatorStake {
        ValidatorStake {
            validator: validator.to_string(),
            stake,
            status: "active".to_string(),
            updated_height: 1,
            suspended_at_height: None,
            jailed: false,
            jailed_at_height: None,
            signed_blocks_window: 0,
            missed_blocks_window: 0,
        }
    }

    #[test]
    fn batch22_min_block_time_bounds_emission() {
        // Default 12s, production floor 12s (batch 71), dev override allowed.
        assert_eq!(resolve_capped_usize(None, MAX_P2P_PEERS), MAX_P2P_PEERS);
        assert_eq!(
            resolve_capped_usize(Some("999999"), MAX_P2P_PEERS),
            MAX_P2P_PEERS
        );
        assert_eq!(resolve_capped_usize(Some("7"), MAX_P2P_PEERS), 7);
        assert_eq!(
            resolve_capped_usize(Some("0"), MAX_P2P_PEERS),
            MAX_P2P_PEERS
        );
        assert_eq!(resolve_capped_usize(Some("junk"), 4), 4);
        // Batch 43 clamps.
        assert_eq!(
            resolve_max_active_validators(None),
            DEFAULT_MAX_ACTIVE_VALIDATORS
        );
        assert_eq!(
            resolve_max_active_validators(Some("999999")),
            MAX_ACTIVE_VALIDATORS_CAP
        );
        assert_eq!(
            resolve_max_active_validators(Some("0")),
            DEFAULT_MAX_ACTIVE_VALIDATORS
        );
        assert_eq!(resolve_round_timeout_ms(None), 3_000);
        // Batch 85: timeout grows per round, capped.
        let base = Duration::from_millis(3_000);
        assert_eq!(round_timeout_for_round(base, 0), base);
        assert_eq!(round_timeout_for_round(base, 3), Duration::from_secs(12));
        assert_eq!(
            round_timeout_for_round(base, 1_000),
            Duration::from_millis(MAX_ROUND_TIMEOUT_MS)
        );
        assert_eq!(resolve_round_timeout_ms(Some("0")), 3_000);
        assert_eq!(resolve_round_timeout_ms(Some("1")), MIN_ROUND_TIMEOUT_MS);
        assert_eq!(
            resolve_round_timeout_ms(Some("999999999")),
            MAX_ROUND_TIMEOUT_MS
        );
        assert_eq!(auth::resolve_auth_window_secs(None), 300);
        assert_eq!(auth::resolve_auth_window_secs(Some("-5")), 300);
        assert_eq!(auth::resolve_auth_window_secs(Some("999999999")), 3_600);
        assert_eq!(auth::resolve_auth_window_secs(Some("5")), 30);
        assert_eq!(
            crate::core::module_log::resolve_epoch_blocks(Some("999999999")),
            1_000_000
        );
        assert_eq!(resolve_min_block_time_secs(Some("999999"), false), 3_600);
        assert_eq!(crate::core::state::height_u64(0), Some(0));
        assert_eq!(
            crate::core::state::height_u64(u64::MAX as u128),
            Some(u64::MAX)
        );
        assert_eq!(crate::core::state::height_u64(u64::MAX as u128 + 1), None);
        // Batch 44: PG i64 binds checked, sequence exhaustion fail-closed.
        assert_eq!(
            crate::core::state::pg_i64("h", i64::MAX as u64),
            Ok(i64::MAX)
        );
        assert!(crate::core::state::pg_i64("h", i64::MAX as u64 + 1).is_err());
        assert!(crate::core::state::pg_next_sequence_i64(u64::MAX).is_err());
        assert!(crate::core::state::pg_next_sequence_i64(i64::MAX as u64).is_err());
        assert_eq!(resolve_min_block_time_secs(None, false), 12);
        assert_eq!(resolve_min_block_time_secs(None, true), 12);
        assert_eq!(resolve_min_block_time_secs(Some("1"), true), 12);
        assert_eq!(resolve_min_block_time_secs(Some("0"), true), 12);
        assert_eq!(resolve_min_block_time_secs(Some("6"), true), 12);
        assert_eq!(resolve_min_block_time_secs(Some("1"), false), 1);
        assert_eq!(resolve_min_block_time_secs(Some("120"), true), 120);
        assert_eq!(resolve_min_block_time_secs(Some("junk"), true), 12);
        // A block 1s after its parent is rejected at the default;
        // exactly parent+12 is the earliest valid timestamp, so
        // era-0 emission is bounded to 5 ZRAX per >=12s.
        let tip = 1_700_000_000;
        assert!(validate_proposal_timestamp(tip + 1, tip, tip + 1, 12).is_err());
        assert!(validate_proposal_timestamp(tip + 11, tip, tip + 11, 12).is_err());
        assert!(validate_proposal_timestamp(tip + 12, tip, tip + 12, 12).is_ok());
        // Even a future-dated proposal cannot beat the bound for
        // long: drift cap keeps it within 60s of wall clock.
        assert!(validate_proposal_timestamp(tip + 12, tip, tip - 100, 12).is_err());
    }

    #[test]
    fn batch22_min_validator_stake_default_and_production_floor() {
        assert_eq!(
            resolve_min_validator_stake(None, false),
            1_000_000_000_000_000
        );
        // 1 ZRAX in production is clamped up to 1000 ZRAX.
        assert_eq!(
            resolve_min_validator_stake(Some("1000000000000"), true),
            1_000_000_000_000_000
        );
        assert_eq!(resolve_min_validator_stake(Some("1000"), false), 1_000);
    }

    #[test]
    fn batch22_single_staker_cannot_discard_static_set() {
        let static_set = vec![
            "nusa1static_a".to_string(),
            "nusa1static_b".to_string(),
            "nusa1static_c".to_string(),
        ];
        // Attacker stakes exactly the new minimum (1000 ZRAX).
        let stakes = vec![stake_row("nusa1attacker", DEFAULT_MIN_VALIDATOR_STAKE)];
        let (set, weights, _) =
            select_top_n_validators(&stakes, &static_set, DEFAULT_MIN_VALIDATOR_STAKE, 50);
        assert_eq!(set.len(), 4, "static set must survive 1 staker: {:?}", set);
        for v in &static_set {
            assert!(set.contains(v));
        }
        assert!(set.contains(&"nusa1attacker".to_string()));
        // Attacker weight capped at 1/3 of effective total even
        // though static validators only carry base weight.
        let total: u128 = weights.values().sum();
        assert!(weights["nusa1attacker"] * 3 <= total);
        // 1 ZRAX staker is not even eligible at the new default.
        let stakes = vec![stake_row("nusa1attacker", 1_000_000_000_000)];
        let (set, _, _) =
            select_top_n_validators(&stakes, &static_set, DEFAULT_MIN_VALIDATOR_STAKE, 50);
        assert_eq!(set, static_set);
        // Replacement only at >=4 stakers and >= static count.
        let stakes: Vec<ValidatorStake> = (0..4)
            .map(|i| stake_row(&format!("nusa1staker{}", i), DEFAULT_MIN_VALIDATOR_STAKE))
            .collect();
        let (set, _, _) =
            select_top_n_validators(&stakes, &static_set, DEFAULT_MIN_VALIDATOR_STAKE, 50);
        assert_eq!(set.len(), 4);
        assert!(!set.contains(&"nusa1static_a".to_string()));
        // 4 stakers do not replace a larger static set.
        let big_static: Vec<String> = (0..10).map(|i| format!("nusa1static{}", i)).collect();
        let (set, _, _) =
            select_top_n_validators(&stakes, &big_static, DEFAULT_MIN_VALIDATOR_STAKE, 50);
        assert_eq!(set.len(), 14);
    }

    #[test]
    fn batch22_config_hash_detects_parameter_mismatch() {
        let state = Arc::new(WorldState::new_in_memory());
        let node = mk_node(state, vec![val_addr(1), val_addr(2)], None, "cfg");
        let base = node.config().clone();
        let no_env = |_: &str| -> Option<String> { None };
        let h = base.config_hash_with(&no_env);
        assert_eq!(h, base.clone().config_hash_with(&no_env));
        // Each bound parameter changes the hash.
        let mut other = base.clone();
        other.min_block_time_secs = 6;
        assert_ne!(h, other.config_hash_with(&no_env));
        let mut other = base.clone();
        other.epoch_blocks = 50;
        assert_ne!(h, other.config_hash_with(&no_env));
        let mut other = base.clone();
        other.min_validator_stake = 1_000_000_000_000;
        assert_ne!(h, other.config_hash_with(&no_env));
        let mut other = base.clone();
        other.validators = vec![val_addr(2), val_addr(1)];
        assert_ne!(h, other.config_hash_with(&no_env));
        // Env-bound parameters: governance quorum, executor, UBI.
        let env = |k: &str| -> Option<String> {
            match k {
                "GOVERNANCE_QUORUM" => Some("5".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        let env = |k: &str| -> Option<String> {
            match k {
                "NUSA_EXECUTOR_MODE" => Some("parallel".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        // Batch 23: UBI operator-verify is the default, so an
        // explicit opt-out ("false", dev only) is what changes
        // the hash; "true" normalizes to the default.
        let env = |k: &str| -> Option<String> {
            match k {
                "UBI_REQUIRE_OPERATOR_VERIFY" => Some("false".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        // Production clamps the opt-out back to the default.
        // (Batch 30: production also raises governance defaults,
        // so a mainnet hash legitimately differs from dev `h`;
        // compare against the production-default hash instead.)
        let prod_env = |k: &str| -> Option<String> {
            match k {
                "NUSA_NETWORK" => Some("mainnet".to_string()),
                _ => None,
            }
        };
        let h_prod = base.config_hash_with(&prod_env);
        assert_ne!(h, h_prod);
        let env = |k: &str| -> Option<String> {
            match k {
                "UBI_REQUIRE_OPERATOR_VERIFY" => Some("false".to_string()),
                "NUSA_NETWORK" => Some("mainnet".to_string()),
                _ => None,
            }
        };
        assert_eq!(h_prod, base.config_hash_with(&env));
        // Batch 30: governance quorum below the production
        // floor clamps to the production default; min voter
        // balance 0 clamps up; zero-period opt-in is ignored
        // in production. All normalize to h_prod.
        let env = |k: &str| -> Option<String> {
            match k {
                "GOVERNANCE_QUORUM" => Some("1".to_string()),
                "GOVERNANCE_MIN_VOTER_BALANCE" => Some("0".to_string()),
                "GOVERNANCE_ALLOW_ZERO_PERIOD" => Some("1".to_string()),
                "NUSA_NETWORK" => Some("mainnet".to_string()),
                _ => None,
            }
        };
        assert_eq!(h_prod, base.config_hash_with(&env));
        let env = |k: &str| -> Option<String> {
            match k {
                "GOVERNANCE_MIN_VOTER_BALANCE" => Some("0".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        // Batch 25: oracle quorum/set/staleness are bound; the
        // production floor clamps a lowered quorum back to 3.
        let env = |k: &str| -> Option<String> {
            match k {
                "ORACLE_MIN_SUBMITTERS" => Some("5".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        let env = |k: &str| -> Option<String> {
            match k {
                "ORACLE_ADDRESSES" => Some("nusa1ora,nusa1orb,nusa1orc".to_string()),
                _ => None,
            }
        };
        assert_ne!(h, base.config_hash_with(&env));
        let env = |k: &str| -> Option<String> {
            match k {
                "ORACLE_MIN_SUBMITTERS" => Some("1".to_string()),
                "NUSA_NETWORK" => Some("mainnet".to_string()),
                _ => None,
            }
        };
        assert_eq!(h_prod, base.config_hash_with(&env));
        // Aliases/defaults normalize identically.
        let env = |k: &str| -> Option<String> {
            match k {
                "NUSA_EXECUTOR_MODE" => Some("seq".to_string()),
                "GOVERNANCE_QUORUM" => Some("1".to_string()),
                "UBI_REQUIRE_OPERATOR_VERIFY" => Some("true".to_string()),
                _ => None,
            }
        };
        assert_eq!(h, base.config_hash_with(&env));
        // Batch 48: every newly bound env changes the hash.
        for (k, v) in [
            ("OPERATOR_ADDRESSES", "nusa1op"),
            ("NUSA_REQUIRE_PQ", "true"),
            ("NUSA_ENABLE_EXPERIMENTAL_ZK", "true"),
            ("SHIELDED_DENOMINATION_BASE_UNITS", "2000000000000"),
            ("UNJAIL_COOLDOWN_BLOCKS", "60"),
            ("UNBONDING_BLOCKS", "300"),
            ("SLASH_PERCENT", "60"),
            ("UNSUSPEND_COOLDOWN_BLOCKS", "2000"),
            ("LIVENESS_WINDOW_BLOCKS", "200"),
            ("LIVENESS_MAX_MISSED_PCT", "40"),
            ("BRIDGE_THRESHOLD", "3"),
            ("MAX_DAILY_BRIDGE_OUTFLOW", "2000000"),
            ("GOVERNANCE_MIN_PROPOSER_BALANCE", "2000000000000"),
            ("ORACLE_DEVIATION_MIN_OBSERVATIONS", "3"),
            ("ORACLE_CRASH_BAND_PCT", "2"),
            // Batch 63: rollup history retention (resolved values;
            // "1" clamps up to the 7-day floor, still != off).
            ("ROLLUP_HISTORY_RETENTION_SECS", "1"),
            ("ROLLUP_HISTORY_MAX_RETAINED_BATCHES", "1000"),
        ] {
            let env = |key: &str| -> Option<String> {
                if key == k {
                    Some(v.to_string())
                } else {
                    None
                }
            };
            assert_ne!(h, base.config_hash_with(&env), "{}", k);
        }
    }

    #[tokio::test]
    async fn c1_9_and_h1_1_proposal_timestamp_and_empty_state_hash_rejected() {
        let now = chrono::Utc::now().timestamp().max(1_000);
        assert!(validate_proposal_timestamp(0, 0, now, 1).is_err());
        assert!(validate_proposal_timestamp(-5, 0, now, 1).is_err());
        assert!(validate_proposal_timestamp(100, 100, now, 1).is_err());
        assert!(validate_proposal_timestamp(99, 100, now, 1).is_err());
        assert!(
            validate_proposal_timestamp(now + MAX_PROPOSAL_TIME_DRIFT_SECS + 10, 0, now, 1)
                .is_err()
        );
        assert!(validate_proposal_timestamp(now, 100, now, 1).is_ok());

        let state = Arc::new(WorldState::new_in_memory());
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let node = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "node-1");
        let tip = state.latest_block().await.unwrap();
        // Legacy/empty state hash proposal signed by valid proposer (val_key(2)) must be rejected.
        let mut block = Block::new(1, tip.hash.clone(), val_addr(2));
        block.timestamp = now;
        block.hash = block.calculate_hash();
        let empty_hash_prop = sign_proposal_v3(
            &val_key(2),
            1,
            0,
            &tip.hash,
            &block.hash,
            now,
            Vec::new(),
            Vec::new(),
            String::new(),
            String::new(),
            None,
            Vec::new(),
            None,
        );
        node.on_proposal(empty_hash_prop).await;
        assert!(
            node.consensus.lock().await.proposal.is_none(),
            "proposal with empty module_state_hash must be rejected"
        );
    }

    #[tokio::test]
    async fn high_tps_parallel_batch_verify_and_execute_1000_txs() {
        const N: usize = 1_000;
        let state = Arc::new(WorldState::new_in_memory());
        let sender = val_key(77);
        let sender_addr = val_addr(77);
        let recipient_addr = val_addr(78);
        state
            .create_account(sender_addr.clone(), 1_000_000_000)
            .await;
        state.create_account(recipient_addr.clone(), 0).await;

        let raw_txs: Vec<String> = (0..N as u64)
            .map(|seq| {
                let tx = sign_nusa_tx(
                    &sender,
                    recipient_addr.clone(),
                    10,
                    1,
                    seq,
                    Vec::new(),
                    NUSA_CHAIN_ID,
                );
                format!("0x{}", hex::encode(tx.encode_signed()))
            })
            .collect();

        let t0 = Instant::now();
        let verified_txs = P2pNode::validate_block_signatures(&raw_txs, &[])
            .expect("1000 txs must pass parallel batch verification");
        let verify_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let receipts = crate::core::module_log::execute_block_effects(
            &state,
            None,
            &verified_txs,
            &[],
            1,
            1_700_000_001,
        )
        .await
        .expect("1000-tx block execution must succeed");
        let total_elapsed = t0.elapsed();

        assert_eq!(receipts.tx_receipts.len(), N);
        assert!(receipts.tx_receipts.iter().all(|r| r.status));
        assert_eq!(state.get_balance(&recipient_addr).await, Some(10_000));
        assert_eq!(
            state.get_balance(&sender_addr).await,
            Some(1_000_000_000 - (N as u128) * 11)
        );
        assert_eq!(state.get_sequence(&sender_addr).await, Some(N as u64));

        let verify_tps = N as f64 / verify_elapsed.as_secs_f64().max(1e-9);
        let exec_tps = N as f64 / t1.elapsed().as_secs_f64().max(1e-9);
        let end_to_end_tps = N as f64 / total_elapsed.as_secs_f64().max(1e-9);
        println!(
            "High-TPS 1000-tx batch: verify={:.0} tx/s ({:.2?}), exec={:.0} tx/s, combined={:.0} tx/s",
            verify_tps, verify_elapsed, exec_tps, end_to_end_tps
        );
    }

    #[tokio::test]
    async fn fast_sync_certified_snapshot_quorum_and_chunks() {
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let src_state = Arc::new(WorldState::new_in_memory());
        let src_node = mk_node(src_state.clone(), vals.clone(), Some(val_key(1)), "node-1");

        src_state
            .create_account("nusa1user".to_string(), 75_000)
            .await;
        src_state
            .save_module_state("dex", &serde_json::json!({"tvl": "75000"}))
            .await
            .unwrap();
        let tip = src_state.latest_block().await.unwrap();
        let state_hash = src_state.module_state_hash().await.unwrap();
        let mut block = Block::new(1, tip.hash.clone(), vals[0].clone());
        block.timestamp = 1_700_000_001;
        block.set_module_state_hashes(state_hash.clone(), state_hash.clone());
        src_state
            .insert_block(1, &block.hash, &tip.hash, block.timestamp, 0)
            .await
            .unwrap();

        // The fixture now contains the full state-bound certified header.
        let v1 = sign_vote_with_state_hash(
            &val_key(1),
            VotePhase::Precommit,
            1,
            0,
            &block.hash,
            &state_hash,
        );
        let v2 = sign_vote_with_state_hash(
            &val_key(2),
            VotePhase::Precommit,
            1,
            0,
            &block.hash,
            &state_hash,
        );
        let v3 = sign_vote_with_state_hash(
            &val_key(3),
            VotePhase::Precommit,
            1,
            0,
            &block.hash,
            &state_hash,
        );
        let payload = BlockPayload {
            height: 1,
            hash: block.hash.clone(),
            prev_hash: tip.hash,
            timestamp: block.timestamp,
            proposer: vals[0].clone(),
            block_proposer: None,
            round: 0,
            txs: Vec::new(),
            precommits: vec![v1.clone(), v2.clone(), v3],
            module_ops: Vec::new(),
            module_state_hash_prev: state_hash.clone(),
            module_state_hash: String::new(),
            module_state_hash_post: state_hash.clone(),
            last_commit_signers: Vec::new(),
            last_commit_votes: Vec::new(),
        };
        src_state
            .save_block_payload(1, &serde_json::to_value(&payload).unwrap())
            .await
            .unwrap();

        // Both P2P and RPC certified export use this path. An export must
        // not join an uncommitted speculative transaction on the same state.
        let exec = execution_guard().await;
        let tx = src_state.begin_ambient_tx_guard().await.unwrap();
        src_state.set_balance("nusa1user", 999_999).await;
        let exporting = src_node.export_certified_snapshot();
        tokio::pin!(exporting);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut exporting)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        drop(exec);
        let snap = tokio::time::timeout(Duration::from_secs(10), &mut exporting)
            .await
            .expect("certified snapshot export must resume after rollback")
            .unwrap();
        assert_eq!(snap.module_state_hash_post, state_hash);
        assert_eq!(
            snap.accounts
                .iter()
                .find(|a| a.address == "nusa1user")
                .unwrap()
                .balance,
            "75000"
        );
        let chunks = split_snapshot_chunks(&snap).unwrap();
        assert!(!chunks.is_empty());

        let mut assembler = SnapshotAssembler::default();
        let mut reassembled = None;
        for (chunk_idx, total_chunks, total_hash, data_hex) in chunks {
            let data = hex::decode(data_hex.trim_start_matches("0x")).unwrap();
            reassembled = assembler
                .ingest(
                    snap.height,
                    snap.block_hash.clone(),
                    snap.module_state_hash_post.clone(),
                    chunk_idx,
                    total_chunks,
                    total_hash,
                    data,
                )
                .unwrap();
        }
        let reassembled = reassembled.expect("chunks must reassemble");

        // A valid wire payload with false outer metadata is rejected.
        let mut mismatched = SnapshotAssembler::default();
        let mut last = Ok(None);
        for (idx, total, hash, data_hex) in split_snapshot_chunks(&snap).unwrap() {
            last = mismatched.ingest(
                snap.height + 1,
                snap.block_hash.clone(),
                snap.module_state_hash_post.clone(),
                idx,
                total,
                hash,
                hex::decode(data_hex.trim_start_matches("0x")).unwrap(),
            );
        }
        assert!(last.unwrap_err().contains("envelope does not match"));

        // Completing a requested transfer does not release its global
        // slot until the caller has finished importing the snapshot.
        assert!(src_node.reserve_snapshot_request(999).await);
        let mut completed = None;
        for (idx, total, hash, data_hex) in split_snapshot_chunks(&snap).unwrap() {
            completed = src_node
                .accept_requested_snapshot_chunk(
                    999,
                    snap.height,
                    snap.block_hash.clone(),
                    snap.module_state_hash_post.clone(),
                    idx,
                    total,
                    hash,
                    &data_hex,
                )
                .await
                .unwrap();
        }
        let (_, slot) = completed.expect("requested snapshot completed");
        assert_eq!(
            src_node.snapshot_receive_slots.available_permits(),
            MAX_INBOUND_SNAPSHOT_TRANSFERS - 1
        );
        drop(slot);
        assert_eq!(
            src_node.snapshot_receive_slots.available_permits(),
            MAX_INBOUND_SNAPSHOT_TRANSFERS
        );

        // Fresh node verifies +2/3 precommits + module_state_hash_post and imports cleanly.
        let dst_state = Arc::new(WorldState::new_in_memory());
        let dst_node = mk_node(dst_state.clone(), vals.clone(), None, "sync-node");
        dst_node
            .import_certified_snapshot(&reassembled)
            .await
            .unwrap();
        assert_eq!(dst_state.get_balance("nusa1user").await, Some(75_000));
        assert_eq!(dst_state.latest_block().await.unwrap().height, 1);

        // An authentic epoch-zero certificate and valid backup MAC do not
        // authorize injecting a future epoch record that is outside the
        // certified state-root commitment.
        let mut forged_epoch = reassembled.clone();
        forged_epoch
            .validator_epochs
            .push(crate::core::state::ExportedValidatorEpoch {
                epoch: 1,
                validators: vals.clone(),
                weights: vals.iter().map(|v| (v.clone(), "1".to_string())).collect(),
                suspended: Vec::new(),
                effective_height: 100,
            });
        forged_epoch.apply_snapshot_mac().unwrap();
        let epoch_dst = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vals.clone(),
            None,
            "epoch-forgery-node",
        );
        let err = epoch_dst
            .import_certified_snapshot(&forged_epoch)
            .await
            .unwrap_err();
        assert!(err.contains("future authority"));
        assert_eq!(epoch_dst.state.latest_block().await.unwrap().height, 0);
        assert!(epoch_dst
            .state
            .load_validator_epoch(1)
            .await
            .unwrap()
            .is_none());

        // Exactly two thirds (2 of 3 precommits) MUST be rejected.
        let mut weak = reassembled.clone();
        weak.precommits = vec![
            serde_json::to_value(v1).unwrap(),
            serde_json::to_value(v2).unwrap(),
        ];
        weak.apply_snapshot_mac().unwrap();
        let dst_weak = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vals.clone(),
            None,
            "weak-node",
        );
        assert!(dst_weak.import_certified_snapshot(&weak).await.is_err());

        // Corrupted module_state_hash_post MUST be rejected even with +2/3 precommits.
        let mut bad_hash = reassembled.clone();
        bad_hash.module_state_hash_post = "0xdeadbeef".to_string();
        bad_hash.apply_snapshot_mac().unwrap();
        assert!(dst_weak.import_certified_snapshot(&bad_hash).await.is_err());

        // Even an authorized snapshot-MAC holder cannot omit the header
        // or alter the timestamp while reusing the original certificate.
        let mut missing_header = reassembled.clone();
        missing_header.proposer.clear();
        missing_header.apply_snapshot_mac().unwrap();
        let err = dst_weak
            .import_certified_snapshot(&missing_header)
            .await
            .unwrap_err();
        assert!(err.contains("complete certified block header"));
        let mut changed_header = reassembled.clone();
        changed_header.timestamp += 1;
        changed_header.apply_snapshot_mac().unwrap();
        let err = dst_weak
            .import_certified_snapshot(&changed_header)
            .await
            .unwrap_err();
        assert!(err.contains("block_hash commitment mismatch"));

        // A mathematically valid static-set certificate for a future
        // epoch cannot bootstrap its own validator trust.
        let mut future = reassembled.clone();
        future.height = 100;
        future.block_hash = Block::compute_hash_from_parts(
            future.height as u128,
            future.timestamp,
            &future.prev_hash,
            &future.proposer,
            0,
            0,
            &[],
            &[],
            &future.module_state_hash_prev,
            &future.module_state_hash_post,
            &[],
        );
        future.precommits = [1u8, 2u8, 3u8]
            .iter()
            .map(|&idx| {
                serde_json::to_value(sign_vote_with_state_hash(
                    &val_key(idx),
                    VotePhase::Precommit,
                    future.height,
                    0,
                    &future.block_hash,
                    &future.module_state_hash_post,
                ))
                .unwrap()
            })
            .collect();
        future.apply_snapshot_mac().unwrap();
        let err = dst_weak
            .import_certified_snapshot(&future)
            .await
            .unwrap_err();
        assert!(err.contains("not locally committed"));
        assert_eq!(dst_weak.state.latest_block().await.unwrap().height, 0);
    }

    #[test]
    fn signed_evm_proposal_enforces_aggregate_gas() {
        use crate::core::nusa_tx::wallet_v3_tests::signed_v3_with_gas;
        let chain_id = crate::core::nusa_tx::active_chain_id();
        let first = signed_v3_with_gas(0, chain_id, 0, 20_000_000);
        let second = signed_v3_with_gas(2, chain_id, 1, 10_000_000);
        let third = signed_v3_with_gas(0, chain_id, 2, 21_000);
        let raw: Vec<String> = [first, second, third]
            .iter()
            .map(|tx| format!("0x{}", hex::encode(tx.encode_signed())))
            .collect();
        assert!(P2pNode::validate_block_signatures(&raw[..2], &[]).is_ok());
        let err = P2pNode::validate_block_signatures(&raw, &[]).unwrap_err();
        assert!(err.contains("EVM block gas reservation"));
    }

    #[tokio::test]
    async fn dev_producer_leaves_over_budget_transaction_queued() {
        use crate::core::nusa_tx::wallet_v3_tests::signed_v3_with_gas;
        let state = Arc::new(WorldState::new_in_memory());
        let pool = Arc::new(Mempool::new(10));
        let chain_id = crate::core::nusa_tx::active_chain_id();
        let first = signed_v3_with_gas(0, chain_id, 0, 20_000_000);
        let second = signed_v3_with_gas(2, chain_id, 1, 20_000_000);
        state
            .create_account(first.from.clone(), 2_000_000_000_000)
            .await;
        let validator = val_addr(8);
        let from = first.from.clone();
        pool.add_transaction(first).await.unwrap();
        pool.add_transaction(second.clone()).await.unwrap();
        let producer = crate::consensus::BlockProducer::new(
            pool.clone(),
            state.clone(),
            validator,
            12_000,
            true,
        );
        assert!(producer.produce_once().await);
        assert_eq!(state.latest_block().await.unwrap().height, 1);
        assert_eq!(state.get_sequence(&from).await, Some(1));
        let pending = pool.peek_transactions(10).await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].hash, second.hash);
    }

    #[test]
    fn snapshot_chunk_rejects_conflicting_metadata_and_duplicates() {
        let mut assembler = SnapshotAssembler::default();
        let transfer_hash = format!("0x{}", "ab".repeat(32));
        let chunk = vec![1u8; SNAPSHOT_CHUNK_BYTES];
        assert!(assembler
            .ingest(
                1,
                "block".to_string(),
                "root".to_string(),
                0,
                2,
                transfer_hash.clone(),
                chunk.clone(),
            )
            .unwrap()
            .is_none());
        assert!(assembler
            .ingest(
                1,
                "block".to_string(),
                "root".to_string(),
                0,
                2,
                transfer_hash.clone(),
                chunk.clone(),
            )
            .unwrap()
            .is_none());
        let err = assembler
            .ingest(
                1,
                "block".to_string(),
                "changed-root".to_string(),
                0,
                2,
                transfer_hash.clone(),
                chunk,
            )
            .unwrap_err();
        assert!(err.contains("inconsistent"));
        let err = assembler
            .ingest(
                1,
                "block".to_string(),
                "root".to_string(),
                0,
                2,
                transfer_hash,
                vec![2u8; SNAPSHOT_CHUNK_BYTES],
            )
            .unwrap_err();
        assert!(err.contains("conflicting duplicate"));
    }

    #[tokio::test]
    async fn snapshot_request_slots_reject_unsolicited_and_expire() {
        let node = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vec![val_addr(1)],
            None,
            "snapshot-budget",
        );
        assert!(node
            .accept_requested_snapshot_chunk(
                999,
                1,
                "block".into(),
                "root".into(),
                0,
                1,
                "hash".into(),
                "not-even-hex",
            )
            .await
            .unwrap()
            .is_none());
        assert!(node.snapshot_assemblers.lock().await.is_empty());
        for conn in 0..MAX_INBOUND_SNAPSHOT_TRANSFERS as u64 {
            assert!(node.reserve_snapshot_request(conn).await);
        }
        assert!(!node.reserve_snapshot_request(999).await);
        assert!(!node.reserve_snapshot_request(0).await);
        node.snapshot_assemblers
            .lock()
            .await
            .get_mut(&0)
            .unwrap()
            .requested_at = Instant::now() - SNAPSHOT_REQUEST_TTL;
        assert!(node.reserve_snapshot_request(999).await);
        assert_eq!(
            node.snapshot_assemblers.lock().await.len(),
            MAX_INBOUND_SNAPSHOT_TRANSFERS
        );
    }

    #[test]
    fn validator_block_hash_matches_incremental_hash_and_binds_order() {
        let sender = val_key(4);
        let first = sign_nusa_tx(&sender, val_addr(5), 1, 1, 0, Vec::new(), NUSA_CHAIN_ID);
        let second = sign_nusa_tx(&sender, val_addr(6), 2, 1, 1, vec![1, 2], NUSA_CHAIN_ID);
        let pq_sk = zrax_pq_signatures::ml_dsa_44::SecretKey::from_bytes(&[11; 32]).unwrap();
        let pq_pk = pq_sk.public_key();
        let hybrid = crate::core::nusa_tx::sign_nusa_tx_pq(
            &sender,
            &pq_pk,
            &pq_sk,
            val_addr(6),
            3,
            1,
            2,
            vec![3],
            NUSA_CHAIN_ID,
        )
        .unwrap();
        let evm = crate::core::nusa_tx::wallet_v3_tests::signed_v3_with_gas(
            2,
            NUSA_CHAIN_ID,
            0,
            crate::core::nusa_tx::ETH_TRANSFER_GAS,
        );
        let txs = [first, second, hybrid, evm];
        let op_a = ModuleOp {
            path: "/token/create".into(),
            query: String::new(),
            body: "{}".into(),
            signer: val_addr(4),
            pubkey: "test-pubkey".into(),
            nonce: 1,
            timestamp: 1_700_000_001,
            signature: "test-signature".into(),
            chain_id: NUSA_CHAIN_ID,
            pq_pubkey: None,
            pq_signature: None,
        };
        let mut op_b = op_a.clone();
        op_b.nonce = 2;
        op_b.body = "{\"x\":1}".into();
        let ops = [op_a, op_b];
        let signers = [val_addr(7), val_addr(2), val_addr(7)];
        let height = 2;
        let ts = 1_700_000_003;
        let parent = "0xparent";
        let proposer = val_addr(1);
        let legacy =
            |txs: &[NusaTxV1], ops: &[ModuleOp], prev: &str, post: &str, signers: &[String]| {
                let mut block = Block::new(height as u128, parent.into(), proposer.clone());
                block.timestamp = ts;
                block.hash = block.calculate_hash();
                for tx in txs {
                    block.add_transaction(tx.clone());
                }
                for op in ops {
                    block.add_module_op(op.id());
                }
                block.set_module_state_hashes(prev.into(), post.into());
                if !signers.is_empty() {
                    block.set_last_commit_signers(signers.to_vec());
                }
                assert!(block.verify());
                block.hash
            };
        let optimized =
            |txs: &[NusaTxV1], ops: &[ModuleOp], prev: &str, post: &str, signers: &[String]| {
                P2pNode::validator_block_hash(
                    height, ts, parent, &proposer, txs, ops, prev, post, signers,
                )
            };
        // Include empty/legacy, module-only, transaction-only and mixed
        // Ed25519/ML-DSA/EVM contents. Exercise every prefix and root/signer
        // combination rather than a single illustrative happy path.
        for tx_count in 0..=txs.len() {
            for op_count in 0..=ops.len() {
                for (prev, post, signers) in [
                    ("", "", &[][..]),
                    ("0xprev", "", &signers[..1]),
                    ("", "0xpost", &signers[..2]),
                    ("0xprev", "0xpost", &signers[..]),
                ] {
                    let t = &txs[..tx_count];
                    let o = &ops[..op_count];
                    assert_eq!(
                        optimized(t, o, prev, post, signers),
                        legacy(t, o, prev, post, signers)
                    );
                }
            }
        }
        let committed = optimized(&txs, &ops, "0xprev", "0xpost", &signers);
        let mut reordered = txs.clone();
        reordered.swap(0, 1);
        assert_ne!(
            committed,
            optimized(&reordered, &ops, "0xprev", "0xpost", &signers)
        );
        assert_ne!(
            committed,
            optimized(
                &txs,
                &[ops[1].clone(), ops[0].clone()],
                "0xprev",
                "0xpost",
                &signers
            )
        );
        assert_ne!(
            committed,
            optimized(&txs, &ops, "0xprev", "0xwrong", &signers)
        );
        assert_ne!(
            committed,
            optimized(&txs, &ops, "0xprev", "0xpost", &signers[..1])
        );
    }

    #[tokio::test]
    async fn broadcast_shares_wire_bytes_and_does_not_reflect_ingress() {
        let node = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vec![val_addr(1)],
            None,
            "shared-gossip-frame",
        );
        let (tx1, mut rx1) = mpsc::channel(1);
        let (tx2, mut rx2) = mpsc::channel(1);
        let (tx3, mut rx3) = mpsc::channel(1);
        let (slow_tx, mut slow_rx) = mpsc::channel(1);
        assert!(slow_tx
            .try_send(PeerFrame::from("prior".to_string()))
            .is_ok());
        node.peers
            .lock()
            .await
            .extend([(1, tx1), (2, tx2), (3, tx3), (4, slow_tx)]);

        // Include a newline in the JSON string to exercise escaping; the
        // framing delimiter must remain a single literal final newline.
        let msg = P2pMessage::Tx {
            raw: "0x00\n00".into(),
        };
        let expected = serde_json::to_string(&msg).unwrap();
        node.broadcast_except(&msg, Some(1)).await;
        assert!(matches!(
            rx1.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let a = rx2.try_recv().unwrap();
        let b = rx3.try_recv().unwrap();
        assert!(
            Arc::ptr_eq(&a.line, &b.line),
            "payload must not be copied per peer"
        );
        assert_eq!(a.line.as_str(), format!("{expected}\n"));
        assert_eq!(slow_rx.try_recv().unwrap().line.as_str(), "prior\n");
        assert!(matches!(
            slow_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let mut reader = BufReader::new(a.line.as_bytes());
        assert_eq!(
            read_bounded_line(&mut reader, expected.len(), Duration::from_secs(1))
                .await
                .unwrap(),
            Some(expected),
        );
        assert!(read_bounded_line(&mut reader, 1, Duration::from_secs(1))
            .await
            .unwrap()
            .is_none());

        // Local/consensus traffic still reaches every connection.
        let local = P2pMessage::GetPeers;
        node.broadcast(&local).await;
        let first = rx1.try_recv().unwrap();
        for other in [
            rx2.try_recv().unwrap(),
            rx3.try_recv().unwrap(),
            slow_rx.try_recv().unwrap(),
        ] {
            assert!(Arc::ptr_eq(&first.line, &other.line));
        }
    }

    #[tokio::test]
    async fn p2p_duplicate_tx_is_rejected_before_execution_guard_and_fresh_tx_is_verified() {
        let state = Arc::new(WorldState::new_in_memory());
        let node = mk_node(state.clone(), vec![val_addr(1)], None, "pending-tx-gossip");
        let sender = val_key(8);
        state.set_balance(&val_addr(8), 100).await;
        let tx = sign_nusa_tx(&sender, val_addr(9), 10, 1, 0, Vec::new(), NUSA_CHAIN_ID);
        let raw = format!("0x{}", hex::encode(tx.encode_signed()));
        let (source, mut source_rx) = mpsc::channel(2);
        let (other, mut other_rx) = mpsc::channel(2);
        node.peers.lock().await.extend([(1, source), (2, other)]);

        node.on_tx(1, raw.clone()).await;
        assert_eq!(node.mempool.size().await, 1);
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            other_rx.try_recv().unwrap().line.as_str(),
            format!(
                "{}\n",
                serde_json::to_string(&P2pMessage::Tx { raw: raw.clone() }).unwrap()
            ),
        );

        // Native hashes exclude signature bytes. A malformed-signature twin
        // of a genuine pending transaction must only be rejected, never
        // gain verification status or be relayed as a verified transaction.
        let mut tampered = tx.clone();
        tampered.signature[0] ^= 1;
        let invalid_raw = format!("0x{}", hex::encode(tampered.encode_signed()));
        assert_eq!(
            NusaTxV1::decode_raw(&tampered.encode_signed())
                .unwrap()
                .hash,
            tx.hash
        );
        {
            let _guard = execution_guard().await;
            tokio::time::timeout(Duration::from_secs(1), node.on_tx(2, raw))
                .await
                .expect("pending duplicate should not wait for the execution guard");
            tokio::time::timeout(Duration::from_secs(1), node.on_tx(2, invalid_raw.clone()))
                .await
                .expect("pending duplicate hash is an early rejection only");
        }
        assert_eq!(node.mempool.size().await, 1);
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            other_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        // Removal clears the duplicate index: the malformed twin must now
        // take the normal path and fail signature validation.
        node.mempool.remove_transaction(&tx.hash).await;
        node.on_tx(2, invalid_raw).await;
        assert_eq!(node.mempool.size().await, 0);
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            other_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn p2p_duplicate_module_op_is_rejected_before_execution_guard() {
        let node = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vec![val_addr(1)],
            None,
            "pending-module-gossip",
        );
        let signer = val_key(10);
        let path = "/token/create";
        let body = serde_json::json!({"creator": val_addr(10), "name": "test"}).to_string();
        let now = chrono::Utc::now().timestamp();
        let hdrs: HashMap<String, String> =
            auth::sign_request(&signer, "POST", path, body.as_bytes(), 1, now)
                .into_iter()
                .collect();
        let op = ModuleOp {
            path: path.into(),
            query: String::new(),
            body,
            signer: hdrs[auth::HEADER_SIGNER].clone(),
            pubkey: hdrs[auth::HEADER_PUBKEY].clone(),
            nonce: 1,
            timestamp: now,
            signature: hdrs[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: hdrs.get(auth::HEADER_PQ_PUBKEY).cloned(),
            pq_signature: hdrs.get(auth::HEADER_PQ_SIGNATURE).cloned(),
        };
        assert!(op.verify(Some((now, node.config.auth_window_secs))).is_ok());
        let id = op.id();
        let (source, mut source_rx) = mpsc::channel(2);
        let (other, mut other_rx) = mpsc::channel(2);
        node.peers.lock().await.extend([(1, source), (2, other)]);
        let mut notified = Box::pin(node.consensus_notify.notified());
        notified.as_mut().enable();
        node.on_module_op(1, op.clone()).await;
        tokio::time::timeout(Duration::from_millis(100), notified)
            .await
            .unwrap();
        assert!(node.module_mempool().contains_pending_id(&id).await);
        assert_eq!(node.module_mempool().size().await, 1);
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            other_rx.try_recv().unwrap().line.as_str(),
            format!(
                "{}\n",
                serde_json::to_string(&P2pMessage::ModuleOp { op: op.clone() }).unwrap()
            ),
        );

        let mut notified = Box::pin(node.consensus_notify.notified());
        notified.as_mut().enable();
        {
            let _guard = execution_guard().await;
            tokio::time::timeout(Duration::from_secs(1), node.on_module_op(2, op.clone()))
                .await
                .expect("pending duplicate should not wait for the execution guard");
        }
        // Duplicate gossip must not wake consensus nor echo.
        assert!(tokio::time::timeout(Duration::from_millis(10), notified)
            .await
            .is_err());
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            other_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        node.module_mempool().remove_pending(&[op.clone()]).await;
        assert!(!node.module_mempool().contains_pending_id(&id).await);
        let mut tampered = op;
        tampered.signature = "invalid".into();
        node.on_module_op(2, tampered).await;
        assert_eq!(node.module_mempool().size().await, 0);
        assert!(matches!(
            source_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            other_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn queued_sync_frames_hold_bounded_slots_and_release_on_drain_or_rejection() {
        let node = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vec![val_addr(1)],
            None,
            "sync-response-budget",
        );
        let (tx, mut rx) = mpsc::channel(1);
        node.peers.lock().await.insert(1, tx);
        let slots = &node.sync_response_slots;
        let now = Instant::now();
        let mut budget = SyncResponseBudget::default();
        let permit = budget.try_admit(now, slots).unwrap();
        assert!(
            node.queue_serialized_peer_frame(1, "{}".into(), Some(permit))
                .await
        );
        // One peer cannot retain two queued/in-flight responses even when
        // its cooldown has elapsed. Other peers may consume remaining slots.
        assert!(budget
            .try_admit(now + SYNC_REQUEST_COOLDOWN, slots)
            .is_none());
        let remaining: Vec<_> = (1..MAX_OUTBOUND_SYNC_RESPONSES)
            .map(|_| SyncResponseBudget::default().try_admit(now, slots).unwrap())
            .collect();
        assert_eq!(slots.available_permits(), 0);
        let mut waiting = SyncResponseBudget::default();
        assert!(waiting.try_admit(now, slots).is_none());
        // A rejected queue or drained frame releases its permit; no global
        // counter is leaked, even if a peer disconnects before queueing.
        drop(rx.recv().await.unwrap());
        assert_eq!(slots.available_permits(), 1);
        assert!(budget.try_admit(now, slots).is_none());
        assert!(waiting.try_admit(now, slots).is_none());
        let dropped = waiting
            .try_admit(now + SYNC_REQUEST_COOLDOWN, slots)
            .unwrap();
        assert!(
            !node
                .queue_serialized_peer_frame(999, "{}".into(), Some(dropped))
                .await
        );
        assert_eq!(slots.available_permits(), 1);
        let retry = budget
            .try_admit(now + SYNC_REQUEST_COOLDOWN, slots)
            .unwrap();
        assert!(
            node.queue_serialized_peer_frame(1, "{}".into(), Some(retry))
                .await
        );
        drop(remaining);
        let full_queue = SyncResponseBudget::default().try_admit(now, slots).unwrap();
        assert!(
            !node
                .queue_serialized_peer_frame(1, "{}".into(), Some(full_queue))
                .await
        );
        assert_eq!(slots.available_permits(), MAX_OUTBOUND_SYNC_RESPONSES - 1);
        drop(rx);
        assert_eq!(slots.available_permits(), MAX_OUTBOUND_SYNC_RESPONSES);
        assert_eq!(
            node.snapshot_export_slots.available_permits(),
            MAX_OUTBOUND_SNAPSHOT_TRANSFERS
        );
    }

    #[tokio::test]
    async fn queued_snapshot_frames_hold_export_slot_until_drained() {
        let node = mk_node(
            Arc::new(WorldState::new_in_memory()),
            vec![val_addr(1)],
            None,
            "snapshot-export-budget",
        );
        let (tx, mut rx) = mpsc::channel(1);
        node.peers.lock().await.insert(1, tx);
        let slot = Arc::new(node.try_snapshot_export_slot().unwrap());
        assert!(
            node.queue_peer_frame(
                1,
                &P2pMessage::GetSnapshot { height: Some(1) },
                Some(slot.clone()),
            )
            .await
        );
        drop(slot);
        assert_eq!(
            node.snapshot_export_slots.available_permits(),
            MAX_OUTBOUND_SNAPSHOT_TRANSFERS - 1
        );
        drop(rx.recv().await.unwrap());
        assert_eq!(
            node.snapshot_export_slots.available_permits(),
            MAX_OUTBOUND_SNAPSHOT_TRANSFERS
        );
    }

    #[test]
    fn snapshot_wire_writer_refuses_bytes_beyond_cap() {
        use std::io::Write;
        let mut writer = SnapshotWireBuffer(vec![0; MAX_SNAPSHOT_WIRE_BYTES - 1]);
        assert!(writer.write_all(&[1, 2]).is_err());
        assert_eq!(writer.0.len(), MAX_SNAPSHOT_WIRE_BYTES - 1);
        writer.write_all(&[1]).unwrap();
        assert_eq!(writer.0.len(), MAX_SNAPSHOT_WIRE_BYTES);
        assert!(writer.write_all(&[2]).is_err());
    }

    #[tokio::test]
    async fn snapshot_quorum_rejects_missing_or_invalid_local_epoch() {
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let state = Arc::new(WorldState::new_in_memory());
        let mut node = mk_node(state.clone(), vals.clone(), None, "snapshot-epoch-test");
        node.config.epoch_blocks = 2;
        assert!(node.active_set_and_weights(1).await.is_ok());
        let err = node.active_set_and_weights(2).await.unwrap_err();
        assert!(err.contains("not locally committed"));

        // Legacy empty weights may not silently become equal votes.
        state
            .save_validator_epoch(1, &vals, &HashMap::new(), &[], 2)
            .await
            .unwrap();
        let tip = state.latest_block().await.unwrap();
        state
            .insert_block(1, "0xepoch-boundary", &tip.hash, 1_700_000_001, 0)
            .await
            .unwrap();
        assert!(node.active_set_and_weights(2).await.is_err());

        let weights: ValidatorWeights = vals.iter().map(|v| (v.clone(), 10u128)).collect();
        let mut partial = weights.clone();
        partial.remove(&vals[2]);
        let mut zero = weights.clone();
        zero.insert(vals[2].clone(), 0);
        let mut overflow = weights.clone();
        overflow.insert(vals[0].clone(), u128::MAX);
        for invalid in [partial, zero, overflow] {
            state
                .save_validator_epoch(1, &vals, &invalid, &[], 2)
                .await
                .unwrap();
            assert!(node.active_set_and_weights(2).await.is_err());
        }
        let duplicate = vec![vals[0].clone(), vals[0].clone(), vals[1].clone()];
        state
            .save_validator_epoch(1, &duplicate, &weights, &[], 2)
            .await
            .unwrap();
        assert!(node.active_set_and_weights(2).await.is_err());
        state
            .save_validator_epoch(1, &vals, &weights, &vals, 2)
            .await
            .unwrap();
        assert!(node.active_set_and_weights(2).await.is_err());
        state
            .save_validator_epoch(1, &vals, &weights, &[], 3)
            .await
            .unwrap();
        assert!(node.active_set_and_weights(2).await.is_err());

        state
            .save_validator_epoch(1, &vals, &weights, &[], 2)
            .await
            .unwrap();
        let (active, saved_weights, suspended) = node.active_set_and_weights(2).await.unwrap();
        assert_eq!(active, vals);
        assert_eq!(saved_weights, Some(weights));
        assert!(suspended.is_empty());
    }

    #[tokio::test]
    async fn consensus_refuses_uncommitted_epoch_and_waits_for_rollback() {
        let vals = vec![val_addr(1), val_addr(2), val_addr(3)];
        let state = Arc::new(WorldState::new_in_memory());
        let mut node = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "epoch-guard");
        node.config.epoch_blocks = 2;
        let tip = state.latest_block().await.unwrap();
        let now = chrono::Utc::now().timestamp();
        state
            .insert_block(1, "0xepoch-boundary", &tip.hash, now - 12, 0)
            .await
            .unwrap();
        node.consensus.lock().await.height = 2;
        let prev = state.latest_block().await.unwrap();
        let root = state.module_state_hash().await.unwrap();
        let mut block = Block::new(2, prev.hash.clone(), vals[0].clone());
        block.timestamp = now;
        block.set_module_state_hashes(root.clone(), root.clone());
        let votes: Vec<Vote> = (1..=3)
            .map(|seed| {
                sign_vote_with_state_hash(
                    &val_key(seed),
                    VotePhase::Precommit,
                    2,
                    0,
                    &block.hash,
                    &root,
                )
            })
            .collect();

        // A genuine old static-set certificate is not a valid later
        // epoch certificate until its validator record is committed.
        for vote in &votes {
            node.on_vote(vote.clone()).await;
        }
        assert!(node.consensus.lock().await.precommits.is_empty());
        let payload = BlockPayload {
            height: 2,
            hash: block.hash.clone(),
            prev_hash: prev.hash,
            timestamp: now,
            proposer: vals[0].clone(),
            block_proposer: None,
            round: 0,
            txs: Vec::new(),
            precommits: votes.clone(),
            module_ops: Vec::new(),
            module_state_hash_prev: root.clone(),
            module_state_hash: String::new(),
            module_state_hash_post: root,
            last_commit_signers: Vec::new(),
            last_commit_votes: Vec::new(),
        };
        let err = node.apply_block_payload(payload, true).await.unwrap_err();
        assert!(err.contains("not locally committed"));
        assert_eq!(state.latest_block().await.unwrap().height, 1);

        // An ambient transaction must not appear to authorize votes.
        let weights: ValidatorWeights = vals.iter().map(|v| (v.clone(), 10u128)).collect();
        let exec = execution_guard().await;
        let tx = state.begin_ambient_tx_guard().await.unwrap();
        state
            .save_validator_epoch(1, &vals, &weights, &[], 2)
            .await
            .unwrap();
        let reading = node.active_set_and_weights(2);
        tokio::pin!(reading);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut reading)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        drop(exec);
        let err = tokio::time::timeout(Duration::from_secs(10), &mut reading)
            .await
            .unwrap()
            .unwrap_err();
        assert!(err.contains("not locally committed"));
        state
            .save_validator_epoch(1, &vals, &weights, &[], 2)
            .await
            .unwrap();
        for vote in votes {
            node.on_vote(vote).await;
        }
        assert_eq!(node.consensus.lock().await.precommits.len(), 3);
    }

    #[test]
    fn permissionless_top_n_validator_rotation_sorts_and_excludes_jailed() {
        let mut stakes = Vec::new();
        for i in 0..60u64 {
            stakes.push(ValidatorStake {
                validator: format!("nusa1val{:03}", i),
                stake: 1_000 + (i as u128) * 100,
                status: if i == 59 {
                    "suspended".to_string()
                } else {
                    "active".to_string()
                },
                updated_height: 1,
                suspended_at_height: if i == 59 { Some(1) } else { None },
                jailed: i == 58,
                jailed_at_height: if i == 58 { Some(1) } else { None },
                signed_blocks_window: 0,
                missed_blocks_window: 0,
            });
        }
        // Add tie-breaker pair with identical stake (highest stake 20_000).
        stakes.push(ValidatorStake {
            validator: "nusa1tie_b".to_string(),
            stake: 20_000,
            status: "active".to_string(),
            updated_height: 1,
            suspended_at_height: None,
            jailed: false,
            jailed_at_height: None,
            signed_blocks_window: 0,
            missed_blocks_window: 0,
        });
        stakes.push(ValidatorStake {
            validator: "nusa1tie_a".to_string(),
            stake: 20_000,
            status: "active".to_string(),
            updated_height: 1,
            suspended_at_height: None,
            jailed: false,
            jailed_at_height: None,
            signed_blocks_window: 0,
            missed_blocks_window: 0,
        });

        let static_genesis = vec!["nusa1static_unbonded".to_string()];
        let (set, weights, excluded) = select_top_n_validators(&stakes, &static_genesis, 1_000, 50);

        assert_eq!(set.len(), 50);
        // Tie-breaker puts nusa1tie_a before nusa1tie_b.
        assert_eq!(set[0], "nusa1tie_a");
        assert_eq!(set[1], "nusa1tie_b");
        // Highest remaining non-jailed, non-suspended validator is 057 (058 jailed, 059 suspended).
        assert_eq!(set[2], "nusa1val057");
        assert!(!set.contains(&"nusa1val058".to_string()));
        assert!(!set.contains(&"nusa1val059".to_string()));
        // Static unbonded genesis validator is not kept once permissionless stakers exist.
        assert!(!set.contains(&"nusa1static_unbonded".to_string()));
        assert!(excluded.contains("nusa1val058"));
        assert!(excluded.contains("nusa1val059"));
        assert_eq!(weights.get("nusa1tie_a"), Some(&20_000));
    }

    #[test]
    fn gossip_budget_bounds_count_and_bytes_and_resets() {
        let start = Instant::now();
        let mut budget = GossipBudget::new(start);
        assert!(budget.admit(start, MAX_GOSSIP_BYTES));
        assert!(!budget.admit(start, 1));
        let next = start + GOSSIP_WINDOW;
        assert!(budget.admit(next, 1));
        for _ in 1..MAX_GOSSIP_MESSAGES {
            assert!(budget.admit(next, 1));
        }
        assert!(!budget.admit(next, 1));
        assert!(budget.admit(next + GOSSIP_WINDOW, 1));
    }

    #[tokio::test]
    async fn pex_rate_limit_caps_sentry_isolation_and_peer_scoring() {
        let mut cfg = ConsensusConfig {
            validators: vec![val_addr(1)],
            signing_key: None,
            listen: Some("0.0.0.0:30303".parse().unwrap()),
            peers: Vec::new(),
            seed_peers: (1..=40)
                .map(|i| format!("198.51.100.{}:30303", i).parse().unwrap())
                .collect(),
            private_peers: vec!["10.0.0.5:30303".parse().unwrap()],
            sentry_mode: true,
            private_peers_only: false,
            advertise_addr: Some("203.0.113.10:30303".parse().unwrap()),
            max_active_validators: 50,
            node_id: "sentry-1".to_string(),
            round_timeout: Duration::from_secs(5),
            auth_window_secs: 300,
            epoch_blocks: 100,
            min_validator_stake: 1_000,
            min_block_time_secs: 1,
            tamper_post_state_hash: false,
            max_peers: MAX_P2P_PEERS,
            max_peers_per_ip: MAX_P2P_PEERS_PER_IP,
        };
        let state = Arc::new(WorldState::new_in_memory());
        let node = P2pNode::new(cfg.clone(), state.clone(), Arc::new(Mempool::new(100)));

        let peer_ip: IpAddr = "192.0.2.50".parse().unwrap();
        let now = Instant::now();
        let list = node.handle_get_peers(1, peer_ip, now).await.unwrap();
        // Capped at MAX_PEX_PEERS_PER_RESPONSE (32) and never leaks private_peers.
        assert_eq!(list.len(), MAX_PEX_PEERS_PER_RESPONSE);
        assert!(!list.iter().any(|a| a.contains("10.0.0.5")));

        // Immediate repeat GetPeers inside cooldown is denied and penalized.
        assert!(node
            .handle_get_peers(1, peer_ip, now + Duration::from_secs(1))
            .await
            .is_none());
        // After cooldown passes, GetPeers succeeds again.
        assert!(node
            .handle_get_peers(1, peer_ip, now + Duration::from_secs(PEX_COOLDOWN_SECS + 1))
            .await
            .is_some());

        // Oversized Peers response (>32) rejected and penalized.
        let too_many: Vec<String> = (1..=33).map(|i| format!("203.0.114.{}:30303", i)).collect();
        assert!(node.handle_peers_response(peer_ip, too_many).await.is_err());

        // Peer scoring bans after repeated invalid frames, while private peer is protected.
        let priv_ip: IpAddr = "10.0.0.5".parse().unwrap();
        for _ in 0..4 {
            assert!(
                !node
                    .penalize_peer(priv_ip, PEER_INVALID_FRAME_PENALTY)
                    .await
            );
            node.penalize_peer(peer_ip, PEER_INVALID_FRAME_PENALTY)
                .await;
        }
        assert!(!node.accept_inbound_ip(peer_ip).await);
        assert!(node.accept_inbound_ip(priv_ip).await);

        // private_peers_only rejects public IPs immediately.
        cfg.private_peers_only = true;
        let priv_only_node = P2pNode::new(cfg, state, Arc::new(Mempool::new(100)));
        assert!(
            !priv_only_node
                .accept_inbound_ip("192.0.2.99".parse().unwrap())
                .await
        );
        assert!(priv_only_node.accept_inbound_ip(priv_ip).await);
    }

    #[tokio::test]
    async fn deterministic_last_commit_liveness_and_snapshot_anti_rollback_binding() {
        let vals = vec![val_addr(1), val_addr(2), val_addr(3), val_addr(4)];

        // Two independent nodes receive different +2/3 precommit subsets locally for h1,
        // yet h2 commits the same canonical sorted `last_commit_signers` -> identical module_state_hash!
        let run_node = |subset_indices: [u8; 3]| {
            let vals = vals.clone();
            async move {
                let state = Arc::new(WorldState::new_in_memory());
                for v in &vals {
                    state.create_account(v.clone(), 10_000).await;
                    state.validator_stake_apply(v, 5_000, 0).await.unwrap();
                }
                let node = mk_node(state.clone(), vals.clone(), Some(val_key(1)), "n");
                let tip0 = state.latest_block().await.unwrap();
                let mut b1 = Block::new(1, tip0.hash.clone(), vals[0].clone());
                b1.timestamp = 1_700_000_001;
                let prev_sh1 = state.module_state_hash().await.unwrap();
                let out1 = speculative_execute_with_context(
                    &state,
                    None,
                    None,
                    &[],
                    &[],
                    1,
                    b1.timestamp,
                    Some(&vals[0]),
                    None,
                )
                .await
                .unwrap();
                b1.set_module_state_hashes(prev_sh1.clone(), out1.post_state_hash.clone());
                let precommits1: Vec<Vote> = subset_indices
                    .iter()
                    .map(|&idx| {
                        sign_vote_with_state_hash(
                            &val_key(idx),
                            VotePhase::Precommit,
                            1,
                            0,
                            &b1.hash,
                            &out1.post_state_hash,
                        )
                    })
                    .collect();
                let p1 = BlockPayload {
                    height: 1,
                    hash: b1.hash.clone(),
                    prev_hash: tip0.hash,
                    timestamp: b1.timestamp,
                    proposer: vals[0].clone(),
                    block_proposer: None,
                    round: 0,
                    txs: Vec::new(),
                    precommits: precommits1,
                    module_ops: Vec::new(),
                    module_state_hash_prev: prev_sh1,
                    module_state_hash: String::new(),
                    module_state_hash_post: out1.post_state_hash.clone(),
                    last_commit_signers: Vec::new(),
                    last_commit_votes: Vec::new(),
                };
                node.apply_block_payload(p1, true).await.unwrap();

                // Both nodes share identical canonical sorted last_commit_signers for h2
                let mut canonical_signers = vec![vals[0].clone(), vals[1].clone(), vals[2].clone()];
                canonical_signers.sort();
                let signers_set: HashSet<String> = canonical_signers.iter().cloned().collect();
                let mut b2 = Block::new(2, b1.hash.clone(), vals[1].clone());
                b2.timestamp = 1_700_000_002;
                let prev_sh2 = state.module_state_hash().await.unwrap();
                let out2 = speculative_execute_with_context(
                    &state,
                    None,
                    None,
                    &[],
                    &[],
                    2,
                    b2.timestamp,
                    Some(&vals[1]),
                    Some((&vals, &signers_set)),
                )
                .await
                .unwrap();
                b2.set_module_state_hashes(prev_sh2.clone(), out2.post_state_hash.clone());
                b2.set_last_commit_signers(canonical_signers.clone());
                let precommits2: Vec<Vote> = [1u8, 2u8, 3u8]
                    .iter()
                    .map(|&idx| {
                        sign_vote_with_state_hash(
                            &val_key(idx),
                            VotePhase::Precommit,
                            2,
                            0,
                            &b2.hash,
                            &out2.post_state_hash,
                        )
                    })
                    .collect();
                let p2 = BlockPayload {
                    height: 2,
                    hash: b2.hash.clone(),
                    prev_hash: b1.hash.clone(),
                    timestamp: b2.timestamp,
                    proposer: vals[1].clone(),
                    block_proposer: None,
                    round: 0,
                    txs: Vec::new(),
                    precommits: precommits2,
                    module_ops: Vec::new(),
                    module_state_hash_prev: prev_sh2,
                    module_state_hash: String::new(),
                    module_state_hash_post: out2.post_state_hash.clone(),
                    last_commit_signers: canonical_signers,
                    // Batch 20: carried prev precommits backing the
                    // canonical signer list (node B's local h1 subset
                    // differs; verification uses these signatures).
                    last_commit_votes: [1u8, 2u8, 3u8]
                        .iter()
                        .map(|&idx| {
                            sign_vote_with_state_hash(
                                &val_key(idx),
                                VotePhase::Precommit,
                                1,
                                0,
                                &b1.hash,
                                &out1.post_state_hash,
                            )
                        })
                        .collect(),
                };
                node.apply_block_payload(p2, true).await.unwrap();
                let state_for_hash = Arc::clone(&state);
                let final_hash = state_for_hash.module_state_hash().await.unwrap();
                (state, node, final_hash)
            }
        };

        let (state_a, node_a, hash_a) = run_node([1, 2, 3]).await;
        let (_state_b, _node_b, hash_b) = run_node([1, 2, 4]).await;
        assert_eq!(hash_a, hash_b, "module_state_hash must be 100% deterministic across differing precommit arrival subsets");

        // Export certified snapshot from node_a at h2 and test strict binding & anti-rollback.
        let snap = node_a.export_certified_snapshot().await.unwrap();
        assert_eq!(snap.height, 2);
        assert_eq!(snap.proposer, vals[1]);

        // Unbound legacy precommits (without state_hash) must be rejected.
        let mut unbound_snap = snap.clone();
        unbound_snap.precommits = vec![
            serde_json::to_value(sign_vote(
                &val_key(1),
                VotePhase::Precommit,
                2,
                0,
                &snap.block_hash,
            ))
            .unwrap(),
            serde_json::to_value(sign_vote(
                &val_key(2),
                VotePhase::Precommit,
                2,
                0,
                &snap.block_hash,
            ))
            .unwrap(),
            serde_json::to_value(sign_vote(
                &val_key(3),
                VotePhase::Precommit,
                2,
                0,
                &snap.block_hash,
            ))
            .unwrap(),
        ];
        let fresh = Arc::new(mk_node(
            Arc::new(WorldState::new_in_memory()),
            vals.clone(),
            None,
            "fresh",
        ));
        assert!(fresh
            .import_certified_snapshot(&unbound_snap)
            .await
            .is_err());

        // Exercise the RPC import path and direct P2P import concurrently.
        // Hold apply_lock while polling both futures so the test cannot
        // accidentally run the imports sequentially on the memory backend.
        let state = fresh.state.clone();
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(crate::consensus::BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = crate::rpc::server::RpcServer::new_with_state(state, mempool, producer);
        server.set_p2p(fresh.clone()).await;
        let held_apply = fresh.apply_lock.lock().await;
        let rpc_import = server.import_state_snapshot_reply(&snap);
        let peer_import = fresh.import_certified_snapshot(&snap);
        tokio::pin!(rpc_import, peer_import);
        tokio::select! {
            biased;
            _ = &mut rpc_import => panic!("RPC import must wait for apply_lock"),
            _ = tokio::task::yield_now() => {}
        }
        tokio::select! {
            biased;
            _ = &mut peer_import => panic!("peer import must wait for apply_lock"),
            _ = tokio::task::yield_now() => {}
        }
        drop(held_apply);
        let (first, second) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(rpc_import, peer_import)
        })
        .await
        .expect("concurrent snapshot imports must not deadlock");
        assert_ne!(
            first.is_ok(),
            second.is_ok(),
            "exactly one import must succeed"
        );
        // Re-importing same or older height must be rejected (anti-rollback).
        assert!(fresh.import_certified_snapshot(&snap).await.is_err());
        assert_eq!(state_a.latest_block().await.unwrap().height, 2);
    }
}

#[cfg(test)]
mod batch37_sync_payload_tests {
    use super::*;

    fn payload_json(height: u64) -> serde_json::Value {
        serde_json::json!({
            "height": height,
            "hash": format!("0xhash{}", height),
            "prev_hash": "0xprev",
            "timestamp": 1,
            "proposer": "nusa1proposer",
            "round": 0,
            "txs": [],
            "precommits": [],
        })
    }

    #[test]
    fn sync_payloads_serve_contiguous_prefix_before_corrupt_row() {
        // Batch 37: corrupt stored payload stops the batch
        // (prefix only) and is reported, never silently
        // skipped into a non-contiguous batch.
        let rows = vec![
            (1u128, payload_json(1)),
            (2u128, serde_json::json!({"height": "corrupt"})),
            (3u128, payload_json(3)),
        ];
        let (blocks, corrupt) = parse_sync_payloads(rows);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].height, 1);
        let (height, _err) = corrupt.expect("corruption reported");
        assert_eq!(height, 2);
    }

    #[test]
    fn sync_payloads_height_mismatch_is_corruption() {
        let rows = vec![(5u128, payload_json(6))];
        let (blocks, corrupt) = parse_sync_payloads(rows);
        assert!(blocks.is_empty());
        assert_eq!(corrupt.expect("reported").0, 5);
    }

    #[tokio::test]
    async fn bounded_sync_frame_serves_prefix_and_next_request_uses_same_wire() {
        let state = WorldState::new_in_memory();
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../wallet-app/fixtures/hybrid-v4-interop.json"
        ))
        .unwrap();
        let raw = fixture["rustRaw"].as_str().unwrap();
        let mut blocks = Vec::new();
        for height in 1..=3u64 {
            let mut value = payload_json(height);
            // Serialization shape only: repeated disposable raw bytes do not
            // constitute valid committed blocks. No signing or execution.
            value["txs"] = serde_json::json!(vec![raw; 402]);
            state
                .save_block_payload(height as u128, &value)
                .await
                .unwrap();
            blocks.push(serde_json::from_value::<BlockPayload>(value).unwrap());
        }
        let (first, issue) = build_sync_frame(&state, 1, MAX_P2P_FRAME_BYTES).await;
        assert!(issue.is_none());
        let first = first.unwrap();
        assert_eq!(
            first,
            serde_json::to_string(&P2pMessage::Blocks {
                blocks: blocks[..2].to_vec()
            })
            .unwrap()
        );
        assert!(first.len() <= MAX_P2P_FRAME_BYTES);
        let frame = PeerFrame::from(first.clone());
        let mut reader = BufReader::new(frame.line.as_bytes());
        assert_eq!(
            read_bounded_line(&mut reader, MAX_P2P_FRAME_BYTES, Duration::from_secs(5))
                .await
                .unwrap(),
            Some(first)
        );
        let (tail, issue) = build_sync_frame(&state, 3, MAX_P2P_FRAME_BYTES).await;
        assert!(issue.is_none());
        assert_eq!(
            tail.unwrap(),
            serde_json::to_string(&P2pMessage::Blocks {
                blocks: blocks[2..].to_vec()
            })
            .unwrap()
        );
    }

    #[tokio::test]
    async fn bounded_sync_frame_stops_at_gap_or_corrupt_row() {
        let state = WorldState::new_in_memory();
        state.save_block_payload(1, &payload_json(1)).await.unwrap();
        state.save_block_payload(3, &payload_json(3)).await.unwrap();
        let (line, issue) = build_sync_frame(&state, 1, MAX_P2P_FRAME_BYTES).await;
        assert!(issue.is_none());
        assert_eq!(
            line.unwrap(),
            serde_json::to_string(&P2pMessage::Blocks {
                blocks: vec![serde_json::from_value(payload_json(1)).unwrap()]
            })
            .unwrap()
        );
        state.save_block_payload(2, &payload_json(9)).await.unwrap();
        let (line, issue) = build_sync_frame(&state, 1, MAX_P2P_FRAME_BYTES).await;
        assert!(line.is_some());
        assert_eq!(issue.unwrap().0, 2);
        let (line, issue) = build_sync_frame(&state, 2, MAX_P2P_FRAME_BYTES).await;
        assert!(line.is_none());
        assert_eq!(issue.unwrap().0, 2);
    }

    #[tokio::test]
    async fn bounded_sync_frame_exact_cap_and_count() {
        let state = WorldState::new_in_memory();
        for height in 1..=101u64 {
            state
                .save_block_payload(height as u128, &payload_json(height))
                .await
                .unwrap();
        }
        let one = serde_json::to_string(&P2pMessage::Blocks {
            blocks: vec![serde_json::from_value(payload_json(1)).unwrap()],
        })
        .unwrap();
        let (line, issue) = build_sync_frame(&state, 1, one.len()).await;
        assert!(issue.is_none());
        assert_eq!(line, Some(one.clone()));
        let (line, issue) = build_sync_frame(&state, 1, one.len() - 1).await;
        assert!(line.is_none());
        assert_eq!(issue.unwrap().0, 1);
        let (line, issue) = build_sync_frame(&state, 1, MAX_P2P_FRAME_BYTES).await;
        assert!(issue.is_none());
        let P2pMessage::Blocks { blocks } = serde_json::from_str(&line.unwrap()).unwrap() else {
            panic!("expected blocks")
        };
        assert_eq!(blocks.len(), MAX_SYNC_BLOCKS_PER_MSG);
        assert_eq!(blocks.last().unwrap().height, 100);
    }

    #[test]
    fn sync_payloads_all_intact_no_corruption() {
        let rows = vec![(1u128, payload_json(1)), (2u128, payload_json(2))];
        let (blocks, corrupt) = parse_sync_payloads(rows);
        assert_eq!(blocks.len(), 2);
        assert!(corrupt.is_none());
    }
}
