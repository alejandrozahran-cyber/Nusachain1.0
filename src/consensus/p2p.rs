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
//! Consensus: Tendermint-style BFT — deterministic stake-weighted
//! proposer per (height, round) (round-robin in equal-weight mode),
//! prevote then precommit, Tendermint locking with proof-of-lock
//! carriage, block finalized only with a >2/3-weight precommit
//! quorum (ceil(2n/3) count in equal-weight mode), round timeout =
//! view change to the next proposer. It is NOT TurboBFT (the orphaned
//! Go turbobft.go simulation is not used).
//!
//! Env config:
//! - VALIDATORS="nusa1...,nusa1...,nusa1..." ordered validator set.
//!   Non-empty enables consensus mode (old single producer disabled).
//! - VALIDATOR_PRIVKEY=<hex32> this node's validator key (omit for a
//!   sync-only / non-validator node).
//! - P2P_LISTEN=127.0.0.1:30301, P2P_PEERS=127.0.0.1:30302,...
//! - NODE_ID=<name> (default: validator address or "node").
//! - CONSENSUS_ROUND_TIMEOUT_MS (default 3000).
//! - BLOCK_BATCH_WINDOW_MS (default 5), BLOCK_MAX_MODULE_OPS
//!   (default 500), BLOCK_MAX_TXS (default 500): proposer batching.
//!
//! Phase 5: proposals (v3) commit to the post-execution module
//! state hash; validators speculatively execute txs+ops and only
//! prevote on an exact hash match (mismatch = no vote, round
//! timeout/view-change to the next proposer). Phase 6: speculative
//! execution and block apply run in one ambient Postgres
//! transaction (always rolled back for speculation; commit-or-
//! nothing for apply, crash-safe). Pending module ops/receipts
//! persist in Postgres and recovered ops are re-gossiped. Validator
//! set = static VALIDATORS plus staked >= MIN_VALIDATOR_STAKE
//! (default 1 NUSA = 1_000_000_000_000 units), suspended excluded,
//! taking effect at EPOCH_BLOCKS boundaries (default 100).
//! Phase 6: quorum is stake-weighted (`bft::vote_tally`, threshold
//! floor(2*total/3)+1) using weights + suspended set snapshotted
//! into `validator_epochs` at each epoch boundary — never live
//! stakes mid-epoch. Epoch 0 and all-equal weights fall back to
//! the phase 3-5 ceil(2n/3) count quorum. `GET /p2p/status`
//! exposes `validator_weights`, `suspended_validators`,
//! `weighted_quorum`, `total_weight`, `quorum_threshold_weight`.
//! Phase 7: event-driven consensus loop (proposal/vote/op arrival
//! wakes the tick immediately; the old fixed 200 ms tick advanced at
//! most one phase per tick and capped sequential finalization near
//! 2/s), proposer batching window + per-block caps, stake-weighted
//! proposer selection from the epoch snapshot, validator-weights
//! hash committed in the proposal signature (v4) and block payload,
//! Tendermint-style locking (see `bft::LockState`): a validator that
//! precommitted a block only prevotes that block or a different
//! block in a higher round carrying a verified polka at a round >=
//! its locked round; proposers re-propose their valid (polka'd)
//! block with the polka attached. Equivocation (two signed messages
//! of the same kind/height/round with different hashes) remains
//! slashable via validator/slash evidence.
//! Test-only: NUSA_TAMPER_POST_STATE_HASH=1 makes this node propose
//! a wrong post-state hash; NUSA_FAIL_APPLY_AT injects apply
//! failures; NUSA_CRASH_APPLY_AT / NUSA_PAUSE_APPLY_AT inject
//! mid-apply crash (see module_log::crash_point).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify};

use crate::consensus::bft::{
    has_weighted_quorum_preverified, proposer_for_weighted, sign_proposal_v4, sign_vote,
    vote_tally, weights_from_stakes, weights_hash, LockState, Proposal, ValidatorWeights,
    Vote, VotePhase,
};
use crate::core::module_log::{
    crash_point, execution_guard, fail_point, is_validator_path, post_state_hash_matches,
    execution_in_progress, speculative_execute, with_block_tx, AdmitOutcome, BatchConfig,
    ModuleDispatch,
    ModuleMempool, ModuleOp, ModuleRestoreHook, TxKind,
};
use crate::core::state::genesis_block_hash;
use crate::core::{Block, Mempool, NusaTxV1, TransactionExecutor, WorldState};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockPayload {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp: i64,
    pub proposer: String,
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
    /// Phase 7: epoch validator-weights hash committed in the
    /// proposal signature; syncing nodes reject a payload whose
    /// weights hash does not match their epoch snapshot. Empty for
    /// pre-phase-7 payloads.
    #[serde(default)]
    pub weights_hash: String,
    /// Phase 7: proof-of-lock round carried by the proposal that
    /// finalized this block (-1 = fresh block).
    #[serde(default = "default_valid_round")]
    pub valid_round: i64,
}

fn default_valid_round() -> i64 {
    -1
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
    },
    Status {
        node_id: String,
        height: u64,
        tip_hash: String,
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
}

#[derive(Clone)]
pub struct ConsensusConfig {
    pub validators: Vec<String>,
    pub signing_key: Option<SigningKey>,
    pub listen: Option<SocketAddr>,
    pub peers: Vec<SocketAddr>,
    pub node_id: String,
    pub round_timeout: Duration,
    /// Freshness window for signed module ops at admission/gossip.
    pub auth_window_secs: i64,
    /// Phase 5: blocks per epoch; validator-set changes take effect
    /// at epoch boundaries. Env EPOCH_BLOCKS, default 100.
    pub epoch_blocks: u64,
    /// Phase 5: minimum locked stake (base units) to join the
    /// active set at an epoch boundary. Env MIN_VALIDATOR_STAKE,
    /// default 1 NUSA.
    pub min_validator_stake: u128,
    /// Phase 5 test-only: propose a wrong post-state hash.
    pub tamper_post_state_hash: bool,
    /// Phase 7 proposer batching window/caps (env, see BatchConfig).
    pub batch: BatchConfig,
}

impl ConsensusConfig {
    pub fn from_env() -> Self {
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
            .and_then(|v| v.trim().parse::<SocketAddr>().ok());
        let peers: Vec<SocketAddr> = std::env::var("P2P_PEERS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
            .collect();
        let my_address = signing_key
            .as_ref()
            .map(|k| NusaTxV1::address_from_pubkey(&k.verifying_key().to_bytes()));
        let node_id = std::env::var("NODE_ID").unwrap_or_else(|_| {
            my_address
                .clone()
                .unwrap_or_else(|| "node".to_string())
        });
        let round_timeout = Duration::from_millis(
            std::env::var("CONSENSUS_ROUND_TIMEOUT_MS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(3000),
        );
        Self {
            validators,
            signing_key,
            listen,
            peers,
            node_id,
            round_timeout,
            auth_window_secs: std::env::var("AUTH_WINDOW_SECS")
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(300),
            epoch_blocks: std::env::var("EPOCH_BLOCKS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(100),
            min_validator_stake: std::env::var("MIN_VALIDATOR_STAKE")
                .ok()
                .and_then(|v| v.trim().parse::<u128>().ok())
                .unwrap_or(1_000_000_000_000),
            tamper_post_state_hash: std::env::var("NUSA_TAMPER_POST_STATE_HASH")
                .map(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false),
            batch: BatchConfig::from_env(),
        }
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
    /// Phase 7 Tendermint locking for the current height.
    lock: LockState,
    /// Phase 7: valid (polka'd) proposal for this height, kept so
    /// we can re-propose it with proof-of-lock if we become
    /// proposer in a later round.
    valid_proposal: Option<Proposal>,
    /// Phase 7: prevotes forming the polka for `valid_proposal`.
    valid_polka: Vec<Vote>,
    /// Phase 7: when pending work was first seen while we are the
    /// proposer (batching window start).
    batch_since: Option<Instant>,
    /// Phase 7 speculative-execution dedupe: (height, block hash,
    /// post-state hash) already verified by speculation on this
    /// node (as proposer or voter). Re-proposals of the identical
    /// block and duplicate gossip skip re-speculation; the tip at
    /// height-1 cannot change underneath a verified block, so the
    /// earlier verification stands.
    verified_block: Option<(u64, String, String)>,
    /// Phase 7: last (height, round, hash) we logged a locking
    /// prevote refusal for (log once per round).
    prevote_blocked_logged: Option<(u64, u64, String)>,
}

impl ConsensusState {
    /// Move to a new height: votes, proposal, locking and batching
    /// state all reset (locking is per-height in Tendermint).
    fn reset_for_height(&mut self, height: u64, round: u64) {
        self.height = height;
        self.round = round;
        self.round_started = Some(Instant::now());
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.sent_prevote_for = None;
        self.sent_precommit_for = None;
        self.lock.reset();
        self.valid_proposal = None;
        self.valid_polka.clear();
        self.batch_since = None;
        // A verified block for exactly this height (speculation ran
        // before the height transition) stays valid.
        if self
            .verified_block
            .as_ref()
            .is_some_and(|(h, _, _)| *h != height)
        {
            self.verified_block = None;
        }
        self.prevote_blocked_logged = None;
    }

    /// Round change within a height: proposal/votes clear, locking
    /// and valid-block state persist across rounds.
    fn reset_for_round(&mut self, round: u64) {
        self.round = round;
        self.round_started = Some(Instant::now());
        self.proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.sent_prevote_for = None;
        self.sent_precommit_for = None;
        self.batch_since = None;
    }
}

pub struct P2pNode {
    config: ConsensusConfig,
    state: Arc<WorldState>,
    mempool: Arc<Mempool>,
    executor: Arc<TransactionExecutor>,
    /// Connected peer writers, keyed by a connection id.
    peers: Mutex<HashMap<u64, mpsc::Sender<String>>>,
    peer_info: Mutex<HashMap<u64, String>>,
    next_conn: Mutex<u64>,
    consensus: Mutex<ConsensusState>,
    /// Serializes block application (finalize vs sync) so heights never race.
    apply_lock: Mutex<()>,
    /// Phase 4: pending module ops + finalized receipts. Replaced by
    /// the RPC server's shared instance via `set_module_runtime`.
    module_mempool: std::sync::Mutex<Arc<ModuleMempool>>,
    /// Phase 4/7: local module handler dispatch (in-process),
    /// injected by the RPC server. Required to apply blocks that
    /// contain module ops.
    module_dispatch: std::sync::Mutex<Option<ModuleDispatch>>,
    /// Phase 5/6: reloads in-memory module handler state after a
    /// speculative/apply transaction rollback. Wired by the RPC
    /// server via `set_module_state_restore_hook`.
    module_restore_hook: std::sync::Mutex<Option<ModuleRestoreHook>>,
    /// Phase 7: wakes the consensus loop immediately on proposal /
    /// vote / tx / module-op arrival and after finalization, instead
    /// of waiting for a fixed tick.
    consensus_notify: Arc<Notify>,
}

impl P2pNode {
    pub fn new(config: ConsensusConfig, state: Arc<WorldState>, mempool: Arc<Mempool>) -> Self {
        let executor = Arc::new(TransactionExecutor::new(state.clone()));
        Self {
            config,
            state,
            mempool,
            executor,
            peers: Mutex::new(HashMap::new()),
            peer_info: Mutex::new(HashMap::new()),
            next_conn: Mutex::new(1),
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
    pub fn set_module_runtime(
        &self,
        mempool: Arc<ModuleMempool>,
        dispatch: ModuleDispatch,
    ) {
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
        self.derive_validator_set_and_weights().await.0
    }

    /// Phase 6: derive set + stake weights + suspended set from
    /// current stake state. Weights come from
    /// `bft::weights_from_stakes` with base weight
    /// MIN_VALIDATOR_STAKE for static validators without a stake
    /// row. This live derivation is used (a) at an epoch boundary,
    /// where the result is snapshotted into `validator_epochs`
    /// inside the boundary block's transaction, and (b) as the
    /// fallback when no epoch row exists. Normal quorum arithmetic
    /// uses the snapshot, never live stakes.
    pub async fn derive_validator_set_and_weights(
        &self,
    ) -> (Vec<String>, ValidatorWeights, HashSet<String>) {
        let stakes = self.state.list_validator_stakes().await.unwrap_or_default();
        let suspended: HashSet<String> = stakes
            .iter()
            .filter(|s| s.status == "suspended")
            .map(|s| s.validator.clone())
            .collect();
        let mut set: Vec<String> = self
            .config
            .validators
            .iter()
            .filter(|v| !suspended.contains(v.as_str()))
            .cloned()
            .collect();
        let mut staked: Vec<&crate::core::state::ValidatorStake> = stakes
            .iter()
            .filter(|s| {
                s.status != "suspended"
                    && s.stake >= self.config.min_validator_stake
                    && !set.contains(&s.validator)
            })
            .collect();
        staked.sort_by(|a, b| a.validator.cmp(&b.validator));
        for s in staked {
            set.push(s.validator.clone());
        }
        if set.is_empty() {
            set = self.config.validators.clone();
        }
        let stake_tuples: Vec<(String, u128, bool)> = stakes
            .iter()
            .map(|s| {
                (
                    s.validator.clone(),
                    s.stake,
                    s.status == "suspended",
                )
            })
            .collect();
        let (weights, suspended) = weights_from_stakes(
            &set,
            &stake_tuples,
            self.config.min_validator_stake,
        );
        (set, weights, suspended)
    }

    /// Phase 5: active validator set for `height`. Epoch 0 is the
    /// static set; later epochs use the set recorded deterministically
    /// when the previous epoch's last block applied, so stake/slash
    /// changes only take effect at epoch boundaries and every node
    /// derives the identical set. Missing epoch row (EPOCH_BLOCKS
    /// changed, or boundary predates phase 5) falls back to deriving
    /// from current stakes.
    pub async fn active_validators(&self, height: u64) -> Vec<String> {
        self.active_set_and_weights(height).await.0
    }

    /// Phase 6: epoch-snapshotted voting weights + suspended set
    /// for `height`. Epoch 0 is equal-weight (`None` weights, empty
    /// suspended: the static set votes as in phase 5, suspension
    /// takes effect from epoch 1). Later epochs read the
    /// `validator_epochs` snapshot recorded at the boundary; a
    /// legacy row without weights yields `None` (equal fallback).
    /// Missing row falls back to live derivation (same fallback as
    /// the active set).
    pub async fn active_validator_weights(
        &self,
        height: u64,
    ) -> (Option<ValidatorWeights>, HashSet<String>) {
        let (_, weights, suspended) = self.active_set_and_weights(height).await;
        (weights, suspended)
    }

    /// Active set + weights + suspended for `height`, from one
    /// epoch-snapshot read so quorum sites never mix a set from one
    /// source with weights from another.
    pub async fn active_set_and_weights(
        &self,
        height: u64,
    ) -> (Vec<String>, Option<ValidatorWeights>, HashSet<String>) {
        let epoch = height / self.config.epoch_blocks.max(1);
        if epoch == 0 {
            return (self.config.validators.clone(), None, HashSet::new());
        }
        match self.state.load_validator_epoch(epoch).await {
            Ok(Some(record)) if !record.validators.is_empty() => {
                let weights = if record.weights.is_empty() {
                    None
                } else {
                    Some(record.weights)
                };
                let suspended: HashSet<String> =
                    record.suspended.into_iter().collect();
                (record.validators, weights, suspended)
            }
            _ => {
                let (set, weights, suspended) =
                    self.derive_validator_set_and_weights().await;
                (set, Some(weights), suspended)
            }
        }
    }

    pub fn module_mempool(&self) -> Arc<ModuleMempool> {
        self.module_mempool.lock().unwrap().clone()
    }

    /// Gossip a signed module op admitted via RPC.
    pub async fn broadcast_module_op(&self, op: &ModuleOp) {
        self.broadcast(&P2pMessage::ModuleOp { op: op.clone() })
            .await;
        self.consensus_notify.notify_waiters();
    }

    pub async fn peer_count(&self) -> usize {
        self.peers.lock().await.len()
    }

    pub async fn status_json(&self) -> serde_json::Value {
        let tip = self.state.latest_block().await;
        let next_height = tip.as_ref().map(|t| t.height as u64 + 1).unwrap_or(1);
        let (active, weights, suspended) =
            self.active_set_and_weights(next_height).await;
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
        let validator_weights: serde_json::Map<String, serde_json::Value> =
            weight_entries
                .into_iter()
                .map(|(addr, w)| (addr.clone(), serde_json::json!(w.to_string())))
                .collect();
        let mut suspended_sorted: Vec<String> = suspended.iter().cloned().collect();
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
            "peers_connected": self.peer_count().await,
            "height": tip.as_ref().map(|t| t.height),
            "tip_hash": tip.as_ref().map(|t| t.hash.clone()),
            "consensus_height": cs.height,
            "round": cs.round,
            "next_proposer": proposer_for_weighted(&active, weights.as_ref(), &suspended, next_height, cs.round),
            "weights_hash": weights_hash(&active, weights.as_ref(), &suspended),
            "locked_block": cs.lock.locked_block,
            "locked_round": cs.lock.locked_round,
            "valid_block": cs.lock.valid_block,
            "valid_round": cs.lock.valid_round,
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
        self.consensus_notify.notify_waiters();
    }

    async fn broadcast(&self, msg: &P2pMessage) {
        let line = match serde_json::to_string(msg) {
            Ok(s) => s,
            Err(_) => return,
        };
        let peers = self.peers.lock().await;
        for tx in peers.values() {
            let _ = tx.try_send(line.clone());
        }
    }

    async fn send_to(&self, conn: u64, msg: &P2pMessage) {
        if let Ok(line) = serde_json::to_string(msg) {
            let peers = self.peers.lock().await;
            if let Some(tx) = peers.get(&conn) {
                let _ = tx.try_send(line);
            }
        }
    }

    pub async fn start(self: Arc<Self>) {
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
                                    let node = node.clone();
                                    tokio::spawn(async move {
                                        node.handle_connection(stream, remote).await;
                                    });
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
        for peer in self.config.peers.clone() {
            let node = self.clone();
            tokio::spawn(async move {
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
        // Consensus loop (phase 7 event-driven): proposal/vote/op
        // arrival and finalization wake the tick immediately; the
        // tick's returned hint bounds the sleep for batching-window
        // and round-timeout checks (100 ms fallback).
        {
            let node = self.clone();
            tokio::spawn(async move {
                loop {
                    let hint = node.consensus_tick().await;
                    tokio::select! {
                        _ = node.consensus_notify.notified() => {}
                        _ = tokio::time::sleep(hint) => {}
                    }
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
                        node.broadcast(&P2pMessage::Status {
                            node_id: node.config.node_id.clone(),
                            height: tip.height as u64,
                            tip_hash: tip.hash,
                        })
                        .await;
                    }
                    // Phase 5: re-gossip pending module ops so ops
                    // recovered after a restart (or admitted while
                    // peers were down) reach proposers. Receivers
                    // dedupe by op id. Phase 7: only ops pending
                    // for at least 2 s — fresh ops were already
                    // gossiped at admission, and re-gossiping them
                    // under load just makes every peer re-verify
                    // signatures and re-check nonces in Postgres.
                    let now = chrono::Utc::now().timestamp();
                    for op in node.module_mempool().peek(100).await {
                        if now - op.timestamp >= 2 {
                            node.broadcast(&P2pMessage::ModuleOp { op }).await;
                        }
                    }
                }
            });
        }
    }

    async fn hello_msg(&self) -> P2pMessage {
        let tip = self.state.latest_block().await;
        P2pMessage::Hello {
            node_id: self.config.node_id.clone(),
            genesis_hash: genesis_block_hash(),
            height: tip.as_ref().map(|t| t.height as u64).unwrap_or(0),
            tip_hash: tip.map(|t| t.hash).unwrap_or_default(),
            validator: self.config.my_address(),
        }
    }

    async fn handle_connection(self: Arc<Self>, stream: TcpStream, remote: SocketAddr) {
        let conn_id = {
            let mut next = self.next_conn.lock().await;
            let id = *next;
            *next += 1;
            id
        };
        let (read_half, mut write_half) = stream.into_split();
        let (tx, mut rx) = mpsc::channel::<String>(256);
        self.peers.lock().await.insert(conn_id, tx);
        let writer = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                if write_half.write_all(line.as_bytes()).await.is_err()
                    || write_half.write_all(b"\n").await.is_err()
                {
                    break;
                }
            }
        });
        self.send_to(conn_id, &self.hello_msg().await).await;

        let mut lines = BufReader::new(read_half).lines();
        let mut handshaked = false;
        while let Ok(Some(line)) = lines.next_line().await {
            if line.trim().is_empty() {
                continue;
            }
            let msg: P2pMessage = match serde_json::from_str(&line) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("⚠️ P2P bad message from {}: {}", remote, e);
                    continue;
                }
            };
            match msg {
                P2pMessage::Hello {
                    node_id,
                    genesis_hash,
                    height,
                    tip_hash,
                    validator,
                } => {
                    if genesis_hash != genesis_block_hash() {
                        eprintln!(
                            "⛔ P2P rejecting peer {} ({}) from {}: genesis mismatch (peer {} != ours {})",
                            node_id,
                            validator.as_deref().unwrap_or("-"),
                            remote,
                            genesis_hash,
                            genesis_block_hash()
                        );
                        break;
                    }
                    handshaked = true;
                    self.peer_info
                        .lock()
                        .await
                        .insert(conn_id, node_id.clone());
                    println!(
                        "🌐 P2P peer connected: {} validator={:?} height={} tip={}",
                        node_id, validator, height, tip_hash
                    );
                    self.maybe_request_sync(conn_id, height).await;
                }
                _ if !handshaked => {
                    eprintln!("⚠️ P2P message before hello from {}; ignoring", remote);
                }
                P2pMessage::Status { height, .. } => {
                    self.maybe_request_sync(conn_id, height).await;
                }
                P2pMessage::Tx { raw } => {
                    self.on_tx(raw).await;
                }
                P2pMessage::ModuleOp { op } => {
                    self.on_module_op(op).await;
                }
                P2pMessage::Proposal { proposal } => {
                    self.on_proposal(proposal).await;
                }
                P2pMessage::Vote { vote } => {
                    self.on_vote(vote).await;
                }
                P2pMessage::GetBlocks { from_height } => {
                    let blocks = self
                        .state
                        .load_block_payloads(from_height as u128, 100)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|(_, v)| serde_json::from_value::<BlockPayload>(v).ok())
                        .collect::<Vec<_>>();
                    if !blocks.is_empty() {
                        self.send_to(conn_id, &P2pMessage::Blocks { blocks })
                            .await;
                    }
                }
                P2pMessage::Blocks { blocks } => {
                    for payload in blocks {
                        if let Err(e) = self.apply_block_payload(payload, true).await {
                            eprintln!("⚠️ P2P sync apply failed: {}", e);
                            break;
                        }
                    }
                    self.consensus_notify.notify_waiters();
                }
            }
        }
        self.peers.lock().await.remove(&conn_id);
        self.peer_info.lock().await.remove(&conn_id);
        writer.abort();
    }

    async fn maybe_request_sync(&self, conn: u64, peer_height: u64) {
        if let Some(tip) = self.state.latest_block().await {
            if peer_height as u128 > tip.height {
                self.send_to(
                    conn,
                    &P2pMessage::GetBlocks {
                        from_height: (tip.height + 1) as u64,
                    },
                )
                .await;
            }
        }
    }

    async fn on_tx(&self, raw: String) {
        let bytes = match hex::decode(raw.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(_) => return,
        };
        let tx = match NusaTxV1::decode_raw(&bytes) {
            Ok(tx) => tx,
            Err(_) => return,
        };
        if tx.verify_signature().is_err() {
            return;
        }
        // Only rebroadcast newly admitted txs (loop prevention).
        if self.mempool.add_transaction(tx).await.is_ok() {
            self.broadcast(&P2pMessage::Tx { raw }).await;
            self.consensus_notify.notify_waiters();
        }
    }

    /// Phase 4 gossip admission: same checks as fresh RPC submission
    /// (signature, actor, freshness window, nonce not yet claimed),
    /// then dedupe into the pending queue and rebroadcast if new.
    async fn on_module_op(&self, op: ModuleOp) {
        let now = chrono::Utc::now().timestamp();
        if let Err(e) = op.verify(Some((now, self.config.auth_window_secs))) {
            eprintln!("⚠️ Rejecting gossiped module op {}: {}", op.id(), e);
            return;
        }
        match self.state.auth_nonce_claimed(&op.signer, op.nonce).await {
            Ok(false) => {}
            Ok(true) => return, // already finalized in the log
            Err(e) => {
                eprintln!("⚠️ Module op nonce check failed: {}", e);
                return;
            }
        }
        let mempool = self.module_mempool();
        if matches!(mempool.admit(op.clone()).await, AdmitOutcome::New) {
            self.broadcast(&P2pMessage::ModuleOp { op }).await;
            self.consensus_notify.notify_waiters();
        }
    }

    async fn on_proposal(&self, proposal: Proposal) {
        let (active, weights, suspended) =
            self.active_set_and_weights(proposal.height).await;
        if let Err(e) =
            proposal.verify_proposal_weighted(&active, weights.as_ref(), &suspended)
        {
            eprintln!("⚠️ Rejecting proposal h{} r{}: {}", proposal.height, proposal.round, e);
            return;
        }
        // Phase 7: hold the execution guard for the whole
        // validation. Tip and prev-state-hash reads must not join
        // another proposal's ambient speculative transaction
        // (they would observe uncommitted state and reject honest
        // proposals as diverged), and speculation was already
        // serialized by this guard.
        let _exec_guard = execution_guard().await;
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
        if proposal.prev_hash != tip.hash {
            eprintln!(
                "⚠️ Rejecting proposal h{}: prev_hash {} != tip {}",
                proposal.height, proposal.prev_hash, tip.hash
            );
            return;
        }
        // Phase 7 proof-of-lock: a re-proposed valid block must
        // carry a verified prevote quorum (polka) for this exact
        // block at valid_round < round. An invalid or missing polka
        // on a claimed valid_round rejects the proposal outright —
        // locked validators rely on this proof to prevote it.
        if proposal.valid_round >= 0 {
            if proposal.valid_round >= proposal.round as i64 {
                eprintln!(
                    "⚠️ Rejecting proposal h{} r{}: valid_round {} not below round",
                    proposal.height, proposal.round, proposal.valid_round
                );
                return;
            }
            let tally = vote_tally(
                &proposal.polka,
                &active,
                weights.as_ref(),
                &suspended,
                VotePhase::Prevote,
                proposal.height,
                proposal.valid_round as u64,
                &proposal.block_hash,
            );
            if !tally.quorum_reached {
                eprintln!(
                    "⚠️ Rejecting proposal h{} r{}: proof-of-lock polka at round {} is not a prevote quorum (weight {}/{})",
                    proposal.height, proposal.round, proposal.valid_round,
                    tally.weight, tally.total_weight
                );
                return;
            }
        }
        // Phase 4: validate module ops (signature + actor; timestamp
        // bounded relative to the proposal timestamp so finalized
        // entries stay valid but stale signed intents cannot be
        // injected by a proposer long after signing), reject duplicate
        // (signer, nonce) inside one proposal, and check the committed
        // parent module state hash against our own state.
        {
            let mut seen_nonces = HashSet::new();
            for op in &proposal.module_ops {
                if let Err(e) = op.verify(None) {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: module op {} invalid: {}",
                        proposal.height,
                        op.id(),
                        e
                    );
                    return;
                }
                let age = proposal.timestamp - op.timestamp;
                if age < -self.config.auth_window_secs
                    || age > self.config.auth_window_secs + 900
                {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: module op {} timestamp {} too far from proposal timestamp {}",
                        proposal.height,
                        op.id(),
                        op.timestamp,
                        proposal.timestamp
                    );
                    return;
                }
                if !seen_nonces.insert((op.signer.clone(), op.nonce)) {
                    eprintln!(
                        "⚠️ Rejecting proposal h{}: duplicate module nonce {} for {}",
                        proposal.height, op.nonce, op.signer
                    );
                    return;
                }
            }
            if !proposal.module_state_hash_prev.is_empty() {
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
        }
        // Validate txs decode + signatures + block hash recomputation.
        match Self::recompute_block_hash(&proposal) {
            Ok(hash) if hash == proposal.block_hash => {}
            Ok(hash) => {
                eprintln!(
                    "⚠️ Rejecting proposal h{}: block_hash mismatch {} != {}",
                    proposal.height, proposal.block_hash, hash
                );
                return;
            }
            Err(e) => {
                eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
                return;
            }
        }
        // Phase 5 pre-execution commitment: speculatively execute
        // txs+ops on a snapshot and only accept (hence prevote) if
        // the computed post-state hash exactly matches the hash
        // committed in the proposal signature. Mismatch: no vote;
        // the round times out and view-changes to the next proposer,
        // so an honest proposer finalizes the same ops next round.
        if !proposal.module_state_hash_post.is_empty() {
            let mut txs = Vec::new();
            for raw in &proposal.txs {
                match hex::decode(raw.trim_start_matches("0x"))
                    .map_err(|_| "bad tx hex".to_string())
                    .and_then(|bytes| NusaTxV1::decode_raw(&bytes))
                {
                    Ok(tx) => txs.push(tx),
                    Err(e) => {
                        eprintln!("⚠️ Rejecting proposal h{}: {}", proposal.height, e);
                        return;
                    }
                }
            }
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
            // Phase 7 dedupe: identical block already verified by
            // speculation on this node (we proposed it, or it is a
            // re-proposal/duplicate of a verified block). The tip
            // at height-1 is unchanged, so re-speculating would
            // recompute the same post-state hash.
            {
                let cs = self.consensus.lock().await;
                if cs.verified_block.as_ref().is_some_and(|(h, hash, post)| {
                    *h == proposal.height
                        && hash == &proposal.block_hash
                        && post == &proposal.module_state_hash_post
                }) {
                    drop(cs);
                    self.store_proposal(proposal).await;
                    return;
                }
            }
            match speculative_execute(
                &self.state,
                dispatch.as_ref(),
                self.restore_hook().as_ref(),
                &txs,
                &proposal.module_ops,
                proposal.height,
                proposal.timestamp,
            )
            .await
            {
                Ok(outcome)
                    if post_state_hash_matches(
                        &proposal.module_state_hash_post,
                        &outcome.post_state_hash,
                    ) =>
                {
                    let mut cs = self.consensus.lock().await;
                    cs.verified_block = Some((
                        proposal.height,
                        proposal.block_hash.clone(),
                        proposal.module_state_hash_post.clone(),
                    ));
                }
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
        self.store_proposal(proposal).await;
    }

    /// Store a validated proposal in consensus state and wake the
    /// consensus loop. Conflicting proposals in the same round keep
    /// the first seen, except that our locked block replaces a
    /// conflicting first-seen proposal (we could not prevote the
    /// conflicting one anyway while locked).
    async fn store_proposal(&self, proposal: Proposal) {
        let mut cs = self.consensus.lock().await;
        if cs.height != proposal.height {
            cs.reset_for_height(proposal.height, proposal.round);
        }
        if proposal.round < cs.round {
            return;
        }
        if proposal.round > cs.round {
            cs.reset_for_round(proposal.round);
        }
        // A verified polka makes this our valid block for later
        // rounds (proof-of-lock was checked in on_proposal).
        if proposal.valid_round >= 0
            && proposal.valid_round >= cs.lock.valid_round
        {
            cs.lock.valid_block = Some(proposal.block_hash.clone());
            cs.lock.valid_round = proposal.valid_round;
            cs.valid_proposal = Some(proposal.clone());
            cs.valid_polka = proposal.polka.clone();
        }
        let replace = match &cs.proposal {
            Some(existing) if existing.block_hash != proposal.block_hash => {
                if cs.lock.locked_block.as_deref() == Some(proposal.block_hash.as_str())
                    && cs.lock.locked_block.as_deref()
                        != Some(existing.block_hash.as_str())
                {
                    true
                } else {
                    eprintln!(
                        "⚠️ Conflicting proposal h{} r{} ignored (keeping {})",
                        proposal.height, proposal.round, existing.block_hash
                    );
                    false
                }
            }
            _ => true,
        };
        if replace {
            cs.proposal = Some(proposal);
            // Propose step done on receipt; prevote step gets a
            // fresh round-timeout budget (speculative execution
            // before prevoting can be slow on large batches).
            cs.round_started = Some(Instant::now());
        }
        drop(cs);
        self.consensus_notify.notify_waiters();
    }

    fn recompute_block_hash(proposal: &Proposal) -> Result<String, String> {
        let mut block = Block::new(
            proposal.height as u128,
            proposal.prev_hash.clone(),
            proposal.proposer.clone(),
        );
        block.timestamp = proposal.timestamp;
        block.hash = block.calculate_hash();
        for raw in &proposal.txs {
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|_| "bad tx hex in proposal".to_string())?;
            let tx = NusaTxV1::decode_raw(&bytes)?;
            tx.verify_signature()?;
            block.add_transaction(tx);
        }
        for op in &proposal.module_ops {
            block.add_module_op(op.id());
        }
        Ok(block.hash)
    }

    async fn on_vote(&self, vote: Vote) {
        let active = self.active_validators(vote.height).await;
        if let Err(e) = vote.verify_vote(&active) {
            eprintln!("⚠️ Rejecting vote from {}: {}", vote.validator, e);
            return;
        }
        let mut cs = self.consensus.lock().await;
        if vote.height != cs.height || vote.round != cs.round {
            return;
        }
        let list = match vote.phase {
            VotePhase::Prevote => &mut cs.prevotes,
            VotePhase::Precommit => &mut cs.precommits,
        };
        if !list
            .iter()
            .any(|v| v.validator == vote.validator && v.block_hash == vote.block_hash)
        {
            list.push(vote);
            drop(cs);
            self.consensus_notify.notify_waiters();
        }
    }

    /// One consensus step. Returns how long the loop may sleep
    /// before the next step absent an event wakeup (batching
    /// window remainder, else 100 ms for round-timeout checks).
    async fn consensus_tick(&self) -> Duration {
        if !self.config.enabled() {
            return Duration::from_millis(100);
        }
        // Do not act on tip/state reads that would join an ambient
        // apply/speculation transaction and observe uncommitted
        // state. The executing task notifies on completion.
        if execution_in_progress() {
            return Duration::from_millis(5);
        }
        let tip = match self.state.latest_block().await {
            Some(t) => t,
            None => return Duration::from_millis(100),
        };
        let next_height = (tip.height + 1) as u64;
        // Phase 5/6/7: proposer stake-weighted from the epoch
        // active set + weight snapshot; quorum by the same snapshot
        // (equal-weight fallback in epoch 0 / equal stakes).
        let (active, weights, suspended) =
            self.active_set_and_weights(next_height).await;
        let i_am_active = self
            .config
            .my_address()
            .map(|a| active.contains(&a))
            .unwrap_or(false);
        let tx_pending = self.mempool.size().await;
        let module_pending = self.module_mempool().size().await;
        let mempool_size = tx_pending + module_pending;
        let mut hint = Duration::from_millis(100);

        // Phase 1: state transitions under lock; collect actions.
        enum Action {
            Propose,
            Prevote(Proposal),
            Precommit(Proposal),
            Finalize(Proposal, Vec<Vote>),
            None,
        }
        let action = {
            let mut cs = self.consensus.lock().await;
            if cs.height != next_height {
                cs.reset_for_height(next_height, 0);
            }
            // Round timeout / view change: only when there is work pending
            // (proposal seen or txs waiting) so idle chains don't churn.
            let work_pending = cs.proposal.is_some() || mempool_size > 0;
            if work_pending {
                if let Some(started) = cs.round_started {
                    // Phase 7 adaptive step timeout: speculative
                    // execution of a large batch can legitimately
                    // take longer than the base round timeout on
                    // slow hardware; view-changing mid-speculation
                    // discards the round's votes and churns. Scale
                    // the step budget with batch size (50 ms/op,
                    // capped at +10 s). Small blocks keep the base
                    // timeout unchanged.
                    let batch_ops = cs
                        .proposal
                        .as_ref()
                        .map(|p| p.module_ops.len() + p.txs.len())
                        .unwrap_or(mempool_size);
                    let step_timeout = self.config.round_timeout
                        + Duration::from_millis(
                            (batch_ops as u64).saturating_mul(50).min(10_000),
                        );
                    if started.elapsed() > step_timeout
                        && !cs.finalized.contains(&next_height)
                    {
                        let next_round = cs.round + 1;
                        cs.reset_for_round(next_round);
                        println!(
                            "⏱️ Consensus view change: height {} -> round {} (proposer {:?}, locked {:?}@{})",
                            next_height,
                            cs.round,
                            proposer_for_weighted(
                                &active,
                                weights.as_ref(),
                                &suspended,
                                next_height,
                                cs.round
                            ),
                            cs.lock.locked_block,
                            cs.lock.locked_round
                        );
                    }
                }
            } else {
                cs.round_started = Some(Instant::now());
            }

            let my_addr = self.config.my_address();
            let proposer = proposer_for_weighted(
                &active,
                weights.as_ref(),
                &suspended,
                next_height,
                cs.round,
            );
            let i_am_proposer = my_addr.is_some()
                && proposer.as_deref() == my_addr.as_deref();
            // Phase 7 batching: as proposer with pending work, wait
            // up to the batching window to collect a fuller block,
            // unless the batch is already full or we hold a valid
            // (polka'd) block to re-propose. The window caps added
            // latency for a lone sequential op.
            let batch_ready = if cs.proposal.is_none()
                && mempool_size > 0
                && i_am_proposer
                && cs.proposed_in != Some((next_height, cs.round))
            {
                let full = module_pending >= self.config.batch.max_module_ops
                    || tx_pending >= self.config.batch.max_txs;
                if full || cs.valid_proposal.is_some() {
                    true
                } else {
                    let since = *cs.batch_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= self.config.batch.window {
                        true
                    } else {
                        hint = self.config.batch.window - since.elapsed();
                        false
                    }
                }
            } else {
                if !i_am_proposer {
                    cs.batch_since = None;
                }
                false
            };
            if batch_ready {
                cs.round_started = Some(Instant::now());
                cs.proposed_in = Some((next_height, cs.round));
                cs.batch_since = None;
                Action::Propose
            } else if let Some(proposal) = cs.proposal.clone() {
                if has_weighted_quorum_preverified(
                    &cs.precommits,
                    &active,
                    weights.as_ref(),
                    &suspended,
                    VotePhase::Precommit,
                    next_height,
                    cs.round,
                    &proposal.block_hash,
                ) && !cs.finalized.contains(&next_height)
                {
                    cs.finalized.insert(next_height);
                    Action::Finalize(proposal, cs.precommits.clone())
                } else if i_am_active
                    && cs.sent_precommit_for.as_deref() != Some(proposal.block_hash.as_str())
                    && has_weighted_quorum_preverified(
                        &cs.prevotes,
                        &active,
                        weights.as_ref(),
                        &suspended,
                        VotePhase::Prevote,
                        next_height,
                        cs.round,
                        &proposal.block_hash,
                    )
                {
                    // Polka observed: lock onto this block (unlocking
                    // from any earlier-round lock) and remember it as
                    // the valid block, then precommit. This is the
                    // Tendermint lock step; from here we only prevote
                    // this block or a higher-round block carrying a
                    // verified polka at a round >= the locked round.
                    let round = cs.round;
                    cs.lock.on_polka(&proposal.block_hash, round);
                    cs.valid_proposal = Some(proposal.clone());
                    cs.valid_polka = cs
                        .prevotes
                        .iter()
                        .filter(|v| v.block_hash == proposal.block_hash)
                        .cloned()
                        .collect();
                    cs.sent_precommit_for = Some(proposal.block_hash.clone());
                    // Prevote step done; precommit step gets a
                    // fresh round-timeout budget.
                    cs.round_started = Some(Instant::now());
                    Action::Precommit(proposal)
                } else if i_am_active
                    && cs.sent_prevote_for.as_deref() != Some(proposal.block_hash.as_str())
                {
                    // Locking gate. A stored proposal's polka was
                    // verified in on_proposal, so valid_round >= 0
                    // here means proof-of-lock is verified.
                    let polka_verified = proposal.valid_round >= 0;
                    if cs.lock.can_prevote(
                        &proposal.block_hash,
                        cs.round,
                        proposal.valid_round,
                        polka_verified,
                    ) {
                        cs.sent_prevote_for = Some(proposal.block_hash.clone());
                        Action::Prevote(proposal)
                    } else {
                        let key = (next_height, cs.round, proposal.block_hash.clone());
                        if cs.prevote_blocked_logged.as_ref() != Some(&key) {
                            cs.prevote_blocked_logged = Some(key);
                            println!(
                                "🔒 Locked on {:?}@{}; not prevoting {} h{} r{} (valid_round {})",
                                cs.lock.locked_block,
                                cs.lock.locked_round,
                                proposal.block_hash,
                                next_height,
                                cs.round,
                                proposal.valid_round
                            );
                        }
                        Action::None
                    }
                } else {
                    Action::None
                }
            } else {
                Action::None
            }
        };

        match action {
            Action::None => {}
            Action::Propose => {
                if let Err(e) = self.propose_block(next_height, &tip.hash).await {
                    eprintln!("⚠️ Propose failed h{}: {}", next_height, e);
                }
            }
            Action::Prevote(proposal) => {
                if let Some(key) = &self.config.signing_key {
                    let vote = sign_vote(
                        key,
                        VotePhase::Prevote,
                        proposal.height,
                        proposal.round,
                        &proposal.block_hash,
                    );
                    self.on_vote(vote.clone()).await;
                    self.broadcast(&P2pMessage::Vote { vote }).await;
                }
            }
            Action::Precommit(proposal) => {
                if let Some(key) = &self.config.signing_key {
                    let vote = sign_vote(
                        key,
                        VotePhase::Precommit,
                        proposal.height,
                        proposal.round,
                        &proposal.block_hash,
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
                    round: proposal.round,
                    txs: proposal.txs.clone(),
                    precommits,
                    module_ops: proposal.module_ops.clone(),
                    module_state_hash_prev: proposal.module_state_hash_prev.clone(),
                    module_state_hash: String::new(),
                    module_state_hash_post: proposal.module_state_hash_post.clone(),
                    weights_hash: proposal.weights_hash.clone(),
                    valid_round: proposal.valid_round,
                };
                match self.apply_block_payload(payload.clone(), true).await {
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
                            .and_then(|v| {
                                serde_json::from_value::<BlockPayload>(v).ok()
                            })
                            .unwrap_or(payload);
                        self.broadcast(&P2pMessage::Blocks {
                            blocks: vec![stored],
                        })
                        .await;
                        if let Some(tip) = self.state.latest_block().await {
                            self.broadcast(&P2pMessage::Status {
                                node_id: self.config.node_id.clone(),
                                height: tip.height as u64,
                                tip_hash: tip.hash,
                            })
                            .await;
                        }
                    }
                    Err(e) => {
                        eprintln!("⚠️ Finalize h{} failed: {}", proposal.height, e);
                        // Phase 6: apply transaction rolled back.
                        // Clear the proposal so we do not retry the
                        // same apply every tick; the round timeout
                        // view-changes and/or a peer's finalized
                        // block syncs us.
                        let mut cs = self.consensus.lock().await;
                        cs.finalized.remove(&proposal.height);
                        cs.proposal = None;
                        cs.prevotes.clear();
                        cs.precommits.clear();
                        cs.sent_prevote_for = None;
                        cs.sent_precommit_for = None;
                        cs.round_started = Some(Instant::now());
                    }
                }
                // Next height may already have work queued.
                self.consensus_notify.notify_waiters();
                hint = Duration::from_millis(1);
            }
        }
        hint
    }

    async fn propose_block(&self, height: u64, prev_hash: &str) -> Result<(), String> {
        let key = self
            .config
            .signing_key
            .as_ref()
            .ok_or("no validator key")?;
        let my_addr = self.config.my_address().ok_or("no validator address")?;
        let (round, valid_proposal, valid_polka, valid_round, valid_block) = {
            let cs = self.consensus.lock().await;
            (
                cs.round,
                cs.valid_proposal.clone(),
                cs.valid_polka.clone(),
                cs.lock.valid_round,
                cs.lock.valid_block.clone(),
            )
        };
        let (active, weights, suspended) = self.active_set_and_weights(height).await;
        let epoch_weights_hash = weights_hash(&active, weights.as_ref(), &suspended);
        // Phase 7: re-propose the valid (polka'd) block with
        // proof-of-lock instead of building a fresh block. Locked
        // validators can prevote it; a fresh block would be refused
        // by every locked validator and stall the height.
        if let Some(valid) = valid_proposal {
            if valid.height == height
                && valid_block.as_deref() == Some(valid.block_hash.as_str())
                && valid.prev_hash == prev_hash
                && valid_round >= 0
                && valid_round < round as i64
                && !valid_polka.is_empty()
            {
                let post = if self.config.tamper_post_state_hash {
                    eprintln!(
                        "🧪 NUSA_TAMPER_POST_STATE_HASH: proposing wrong post-state hash at h{}",
                        height
                    );
                    "0x000000000000000000000000000000000000000000000000000000000000dead"
                        .to_string()
                } else {
                    valid.module_state_hash_post.clone()
                };
                let proposal = sign_proposal_v4(
                    key,
                    height,
                    round,
                    prev_hash,
                    &valid.block_hash,
                    valid.timestamp,
                    valid.txs.clone(),
                    valid.module_ops.clone(),
                    valid.module_state_hash_prev.clone(),
                    post,
                    epoch_weights_hash,
                    valid_round,
                    valid_polka,
                );
                println!(
                    "📦 Re-proposing valid block #{} round {} hash {} (polka round {})",
                    height, round, proposal.block_hash, proposal.valid_round
                );
                self.on_proposal(proposal.clone()).await;
                self.broadcast(&P2pMessage::Proposal { proposal }).await;
                return Ok(());
            }
        }
        let txs = self.mempool.peek_transactions(self.config.batch.max_txs).await;
        let mut module_ops = self
            .module_mempool()
            .peek(self.config.batch.max_module_ops)
            .await;
        // Prune ops too old for the proposal timestamp bound voters
        // enforce; including one would make every proposal invalid
        // and stall the queue. Clients may resubmit fresh.
        let now = chrono::Utc::now().timestamp();
        let max_age = self.config.auth_window_secs + 900;
        let expired: Vec<ModuleOp> = module_ops
            .iter()
            .filter(|op| now - op.timestamp > max_age)
            .cloned()
            .collect();
        if !expired.is_empty() {
            eprintln!(
                "🧩 Pruning {} expired pending module op(s)",
                expired.len()
            );
            self.module_mempool().remove_pending(&expired).await;
            let expired_ids: HashSet<String> =
                expired.iter().map(|op| op.id()).collect();
            module_ops.retain(|op| !expired_ids.contains(&op.id()));
        }
        if txs.is_empty() && module_ops.is_empty() {
            return Ok(());
        }
        let mut block = Block::new(height as u128, prev_hash.to_string(), my_addr.clone());
        let timestamp = block.timestamp;
        let mut raw_txs = Vec::new();
        for tx in &txs {
            raw_txs.push(format!("0x{}", hex::encode(tx.encode_signed())));
            block.add_transaction(tx.clone());
        }
        for op in &module_ops {
            block.add_module_op(op.id());
        }
        // Phase 5/6: speculatively execute txs+ops in an ambient
        // transaction to commit the post-execution state hash in
        // the proposal. Rollback is total (DB tx + in-memory
        // restore hook); a crash mid-speculation leaks nothing.
        // Phase 7: prev-state hash is read under the same execution
        // guard so it cannot observe another ambient transaction.
        let dispatch = self.module_dispatch.lock().unwrap().clone();
        let (module_state_hash_prev, module_state_hash_post) = {
            let _guard = execution_guard().await;
            let prev = self.state.module_state_hash().await.unwrap_or_default();
            let outcome = speculative_execute(
                &self.state,
                dispatch.as_ref(),
                self.restore_hook().as_ref(),
                &txs,
                &module_ops,
                height,
                timestamp,
            )
            .await?;
            (prev, outcome.post_state_hash)
        };
        let module_state_hash_post = if self.config.tamper_post_state_hash {
            // Test-only (NUSA_TAMPER_POST_STATE_HASH=1): validators
            // must reject by speculative mismatch and view-change.
            eprintln!(
                "🧪 NUSA_TAMPER_POST_STATE_HASH: proposing wrong post-state hash at h{}",
                height
            );
            "0x000000000000000000000000000000000000000000000000000000000000dead"
                .to_string()
        } else {
            module_state_hash_post
        };
        if !self.config.tamper_post_state_hash {
            // We just speculatively verified this exact block;
            // on_proposal(self) must not speculate it again.
            let mut cs = self.consensus.lock().await;
            cs.verified_block = Some((
                height,
                block.hash.clone(),
                module_state_hash_post.clone(),
            ));
        }
        let proposal = sign_proposal_v4(
            key,
            height,
            round,
            prev_hash,
            &block.hash,
            timestamp,
            raw_txs,
            module_ops.clone(),
            module_state_hash_prev,
            module_state_hash_post,
            epoch_weights_hash,
            -1,
            Vec::new(),
        );
        println!(
            "📦 Proposing block #{} round {} hash {} txs {} module_ops {} post_state_hash {}",
            height,
            round,
            block.hash,
            txs.len(),
            module_ops.len(),
            proposal.module_state_hash_post
        );
        self.on_proposal(proposal.clone()).await;
        self.broadcast(&P2pMessage::Proposal { proposal }).await;
        Ok(())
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
        let _guard = self.apply_lock.lock().await;
        let tip = self
            .state
            .latest_block()
            .await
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
        if require_quorum && self.config.enabled() {
            // Phase 6: weighted tally against the epoch snapshot
            // for this height (equal-weight fallback epoch 0).
            let (active, weights, suspended) =
                self.active_set_and_weights(payload.height).await;
            // Phase 7: a payload committing to a different epoch
            // weights snapshot than ours is rejected (legacy empty
            // hash accepted for pre-phase-7 payloads).
            if !payload.weights_hash.is_empty() {
                let expected = weights_hash(&active, weights.as_ref(), &suspended);
                if payload.weights_hash != expected {
                    return Err(format!(
                        "validator weights hash mismatch at h{}: payload {} != epoch snapshot {}",
                        payload.height, payload.weights_hash, expected
                    ));
                }
            }
            let tally = vote_tally(
                &payload.precommits,
                &active,
                weights.as_ref(),
                &suspended,
                VotePhase::Precommit,
                payload.height,
                payload.round,
                &payload.hash,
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
        // Decode + verify txs, recompute hash.
        let mut block = Block::new(payload.height as u128, payload.prev_hash.clone(), payload.proposer.clone());
        block.timestamp = payload.timestamp;
        block.hash = block.calculate_hash();
        let mut txs = Vec::new();
        for raw in &payload.txs {
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|_| "bad tx hex in block payload".to_string())?;
            let tx = NusaTxV1::decode_raw(&bytes)?;
            tx.verify_signature()?;
            block.add_transaction(tx.clone());
            txs.push(tx);
        }
        for op in &payload.module_ops {
            block.add_module_op(op.id());
        }
        if block.hash != payload.hash {
            return Err(format!(
                "block hash mismatch: recomputed {} != payload {}",
                block.hash, payload.hash
            ));
        }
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
                "module dispatch not wired; cannot apply block with module ops"
                    .to_string(),
            );
        }
        let hook = self.restore_hook();
        let ops_for_rollback = payload.module_ops.clone();
        let _exec_guard = execution_guard().await;
        let applied = with_block_tx(
            &self.state,
            hook.as_ref(),
            &ops_for_rollback,
            TxKind::Apply,
            || async move {
                let outcome = crate::core::module_log::execute_block_effects(
                    &self.state,
                    module_dispatch.as_ref(),
                    &txs,
                    &payload.module_ops,
                    payload.height,
                    payload.timestamp,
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
                        payload.height,
                        payload.module_state_hash_post,
                        outcome.post_state_hash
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
                let payload_json =
                    serde_json::to_value(&payload).map_err(|e| e.to_string())?;
                self.state
                    .save_block_payload(payload.height as u128, &payload_json)
                    .await?;
                // Receipts persisted inside the block transaction;
                // in-memory record_finalized happens after commit.
                self.state
                    .persist_receipts(&payload.module_ops, &outcome.module_receipts)
                    .await?;
                // Epoch boundary: record the next epoch's validator
                // set + stake weights + suspended set from post-block
                // stake state (read inside this block's ambient
                // transaction, so it sees this block's stake/slash/
                // unsuspend ops), deterministically identical on
                // every node applying this block.
                if (payload.height + 1) % self.config.epoch_blocks.max(1) == 0 {
                    let next_epoch =
                        (payload.height + 1) / self.config.epoch_blocks.max(1);
                    let (set, weights, suspended) =
                        self.derive_validator_set_and_weights().await;
                    let suspended_vec: Vec<String> =
                        suspended.into_iter().collect();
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
                .record_finalized_local(&payload.module_ops, &module_receipts)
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

#[cfg(test)]
mod phase6_weights_tests {
    use super::*;
    use crate::core::Mempool;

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
                node_id: "test".to_string(),
                round_timeout: Duration::from_secs(5),
                auth_window_secs: 300,
                epoch_blocks: 100,
                min_validator_stake: 1_000,
                tamper_post_state_hash: false,
                batch: BatchConfig::from_env(),
            },
            state,
            Arc::new(Mempool::new(100)),
        )
    }

    #[tokio::test]
    async fn epoch_zero_equal_then_snapshot_weights() {
        let state = Arc::new(WorldState::new_in_memory());
        let node = node(state.clone());
        // Epoch 0: static set, equal quorum (no weights).
        let (set, weights, suspended) = node.active_set_and_weights(50).await;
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
            .save_validator_epoch(
                1,
                &set,
                &weights_map,
                &["nusa1z".to_string()],
                100,
            )
            .await
            .unwrap();
        let (set1, weights1, suspended1) = node.active_set_and_weights(150).await;
        assert_eq!(set1, set);
        assert_eq!(weights1, Some(weights_map));
        assert!(suspended1.contains("nusa1z"));
        let (weights2, _) = node.active_validator_weights(150).await;
        assert!(weights2.is_some());
        // Legacy epoch row (empty weights) falls back to equal.
        state
            .save_validator_epoch(2, &set, &HashMap::new(), &[], 200)
            .await
            .unwrap();
        let (_, weights_legacy, _) = node.active_set_and_weights(250).await;
        assert!(weights_legacy.is_none());
    }
}
