//! Minimal BFT quorum consensus types and pure logic (Phase 3).
//!
//! Scope: a Tendermint-style two-phase voting scheme (prevote +
//! precommit) with stake-weighted proposer selection and locking
//! rules. It is **not** TurboBFT. This module contains only pure
//! types and functions: signed proposals, signed votes, quorum
//! arithmetic, proposer selection, locking, and vote counting.
//!
//! What is deliberately NOT here (the networking layer owns it):
//! - P2P gossip of proposals and votes
//! - Timers, round-change / timeout logic, and proposer failure handling
//! - Block execution, state persistence, and validator-set updates
//!
//! Phase 7 additions: stake-weighted proposer selection
//! ([`proposer_for_weighted`], smooth weighted round-robin over the
//! epoch weight snapshot), validator-weights commitment in the
//! proposal signature (payload v4, [`weights_hash`]), Tendermint-style
//! locking ([`LockState`]: a validator that precommitted a block in a
//! round only prevotes that same block, or a different block in a
//! higher round carrying a verified proof-of-lock/polka at a round
//! >= its locked round), and proof-of-lock carriage in proposals
//! (`valid_round` + `polka` prevotes).
//!
//! Phase 6 weighted voting power: [`has_weighted_quorum`] /
//! [`vote_tally`] tally prevotes/precommits by stake weight. Quorum is
//! **strictly more than 2/3 of total active weight**, i.e. tally weight
//! `>= floor(2*total/3) + 1` ([`weighted_quorum_threshold`]). Suspended
//! validators are excluded from both the total and the tally. When
//! weights are absent, incomplete, all-zero, or all equal, the tally
//! falls back to the phase 3-5 equal-weight count quorum
//! `ceil(2n/3)` — this keeps epoch-0 static sets (no stake rows) and
//! equal-stake sets behaving exactly as before (note the two formulas
//! differ: 3 equal validators need 2 votes by count but would need
//! weight 3 by the strict >2/3 rule, hence the fallback).
//!
//! Safety sketch: with `n` validators and quorum = ceil(2n/3), any two
//! quorums intersect in more than n/3 validators, so if fewer than n/3 are
//! Byzantine, two conflicting blocks cannot both collect a precommit quorum
//! at the same height. The weighted form is the same argument with weight
//! replacing count: two >2/3-weight quorums intersect in >1/3 of total
//! weight, so <1/3 Byzantine weight cannot finalize two conflicting
//! blocks. Liveness depends on the (not yet built) timeout and
//! round-change machinery around these types.
//!
//! Conventions:
//! - A validator is identified by its Nusa address (`nusa1...`), derived from
//!   its Ed25519 public key via [`NusaTxV1::address_from_pubkey`].
//! - The validator list order is part of the protocol: proposer rotation is
//!   index-based, so every node must agree on the same ordering.
//! - `block_hash`, `prev_hash`, and raw txs are opaque strings here (hex by
//!   convention). An empty `block_hash` may be used by callers as a "nil"
//!   vote; counting treats it like any other value.
//! - Public keys and signatures are `0x`-prefixed hex strings.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::core::module_log::ModuleOp;
use crate::core::NusaTxV1;

/// Number of votes needed for a quorum out of `n` validators: ceil(2n/3),
/// minimum 1. Examples: 1->1, 2->2, 3->2, 4->3, 7->5.
pub fn quorum(n: usize) -> usize {
    (((2 * n) + 2) / 3).max(1)
}

/// Deterministic round-robin proposer for a height/round: the validator at
/// index `(height + round) % len`. Returns `None` for an empty set.
///
/// Arithmetic is done modulo `len` first so huge heights cannot overflow.
pub fn proposer_for(validators: &[String], height: u64, round: u64) -> Option<String> {
    if validators.is_empty() {
        return None;
    }
    let len = validators.len();
    let index = ((height % len as u64) as usize + (round % len as u64) as usize) % len;
    Some(validators[index].clone())
}

/// Effective voting weights for `validators` under the same mode
/// rules as [`vote_tally`]: `Some(weights)` only when weights are
/// present, complete for every active (non-suspended) validator,
/// total > 0, and not all equal; otherwise `None` (equal-weight
/// mode, every active validator weighs 1). Returns the active
/// validator list (suspended excluded, order preserved) alongside.
pub fn effective_weights(
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
) -> (Vec<String>, Option<Vec<u128>>) {
    let active: Vec<String> = validators
        .iter()
        .filter(|v| !suspended.contains(*v))
        .cloned()
        .collect();
    let weighted = weights.and_then(|w| {
        let mut ws = Vec::with_capacity(active.len());
        for v in &active {
            ws.push(*w.get(v)?);
        }
        let total: u128 = ws.iter().sum();
        let all_equal = ws.iter().all(|x| Some(x) == ws.first());
        if total == 0 || all_equal {
            None
        } else {
            Some(ws)
        }
    });
    (active, weighted)
}

/// Canonical hash committing to the epoch validator set + weights +
/// suspended set a proposal was made under (phase 7). Effective
/// weights are used, so epoch-0 / equal-stake sets hash identically
/// whether weights are absent or present-but-equal. A proposer
/// signing a proposal with a weights hash that does not match the
/// voter's epoch snapshot is rejected by
/// [`Proposal::verify_proposal_weighted`], so a proposer cannot
/// quietly vote itself in under a different weight distribution.
pub fn weights_hash(
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
) -> String {
    let (active, weighted) = effective_weights(validators, weights, suspended);
    let mut suspended_sorted: Vec<&String> = suspended.iter().collect();
    suspended_sorted.sort();
    let mut material = String::from("nusa-validator-weights:v1\n");
    for (i, v) in active.iter().enumerate() {
        let w = weighted.as_ref().map(|ws| ws[i]).unwrap_or(1);
        material.push_str(&format!("{}={}\n", v, w));
    }
    material.push_str("suspended:\n");
    for v in suspended_sorted {
        material.push_str(&format!("{}\n", v));
    }
    use sha2::{Digest, Sha256};
    format!("0x{:x}", Sha256::digest(material.as_bytes()))
}

/// Phase 7: deterministic stake-weighted proposer for a height/round.
///
/// Equal-weight mode (no/incomplete/all-equal weights, incl. epoch 0)
/// is exactly the phase 3-6 round-robin [`proposer_for`] over the
/// active set. Weighted mode is smooth weighted round-robin (the
/// nginx/Tendermint proposer-priority algorithm) over permille-
/// normalized weights `w' = max(1, round(1000*w/total))` for `w > 0`
/// (zero-weight validators are never selected; a validator below
/// 0.05% of total stake is rounded up to 0.1% selection share — the
/// only approximation, and it affects proposer frequency only, never
/// quorum arithmetic). The schedule position is `height + round`, so
/// a round change (view change) advances to the next schedule slot
/// exactly as round-robin did. The algorithm is stateless: priorities
/// return to zero every `sum(w')` (~1000) slots, so simulating
/// `(height + round) % sum(w') + 1` picks from the epoch snapshot
/// reproduces the schedule on every node with no persisted priority
/// state to diverge. Over any full cycle each validator proposes
/// exactly `w'` times, i.e. in proportion to stake.
pub fn proposer_for_weighted(
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    height: u64,
    round: u64,
) -> Option<String> {
    let (active, weighted) = effective_weights(validators, weights, suspended);
    if active.is_empty() {
        return None;
    }
    let Some(ws) = weighted else {
        return proposer_for(&active, height, round);
    };
    let total: u128 = ws.iter().sum();
    let permille: Vec<i64> = ws
        .iter()
        .map(|w| {
            if *w == 0 {
                0
            } else {
                // round(1000*w/total), at least 1. u128 headroom:
                // stake base units are far below u128::MAX/1000.
                (((w * 1000) + total / 2) / total).max(1) as i64
            }
        })
        .collect();
    let cycle: i64 = permille.iter().sum();
    if cycle <= 0 {
        return proposer_for(&active, height, round);
    }
    let steps = ((height.wrapping_add(round)) % cycle as u64) as usize;
    let mut current = vec![0i64; active.len()];
    let mut pick = 0usize;
    for _ in 0..=steps {
        for (i, c) in current.iter_mut().enumerate() {
            *c += permille[i];
        }
        pick = current
            .iter()
            .enumerate()
            .max_by_key(|(_, c)| **c)
            .map(|(i, _)| i)
            .unwrap_or(0);
        // max_by_key returns the LAST maximum on ties; smooth WRR
        // convention (and determinism across implementations) is
        // first maximum, so rescan for the first index at the max.
        let max = current[pick];
        pick = current.iter().position(|c| *c == max).unwrap_or(0);
        current[pick] -= cycle;
    }
    Some(active[pick].clone())
}

/// Phase 7 Tendermint-style locking state for one height.
///
/// - `locked_*`: block this validator precommitted (after observing a
///   prevote quorum/polka for it) and the round of that polka.
/// - `valid_*`: most recent block with an observed polka and its
///   round; a proposer re-proposes the valid block in later rounds
///   carrying the polka as proof-of-lock.
///
/// Prevote rule ([`LockState::can_prevote`]): unlocked validators
/// prevote any valid proposal; a locked validator prevotes only its
/// locked block, or a different block in a strictly higher round
/// whose proposal carries a verified polka (`valid_round` >= locked
/// round, prevote quorum signatures checked by the caller). This is
/// the rule that prevents an honest validator from helping finalize
/// two conflicting blocks at one height across rounds. There are no
/// nil votes in this protocol: a locked validator that cannot
/// prevote simply does not vote that round, and the round timeout
/// view-changes. Unlocking happens only by observing a polka for a
/// different block at a round >= the locked round
/// ([`LockState::on_polka`]), after which the validator precommits
/// the new block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockState {
    pub locked_block: Option<String>,
    pub locked_round: i64,
    pub valid_block: Option<String>,
    pub valid_round: i64,
}

impl Default for LockState {
    fn default() -> Self {
        Self {
            locked_block: None,
            locked_round: -1,
            valid_block: None,
            valid_round: -1,
        }
    }
}

impl LockState {
    /// Whether this validator may prevote `block_hash` proposed in
    /// `round`. `proposal_valid_round` is the proposal's claimed
    /// polka round (-1 = none) and `polka_verified` whether the
    /// caller verified a prevote-quorum proof for this block at
    /// that round.
    pub fn can_prevote(
        &self,
        block_hash: &str,
        round: u64,
        proposal_valid_round: i64,
        polka_verified: bool,
    ) -> bool {
        match &self.locked_block {
            None => true,
            Some(locked) if locked == block_hash => true,
            Some(_) => {
                round as i64 > self.locked_round
                    && proposal_valid_round >= self.locked_round
                    && polka_verified
            }
        }
    }

    /// Record an observed prevote quorum (polka) for `block_hash` in
    /// `round`: updates the valid block, and locks onto it if the
    /// polka round is at least the current locked round. The caller
    /// precommits the block after this. A stale polka (round below
    /// the locked round) never moves the lock backwards.
    pub fn on_polka(&mut self, block_hash: &str, round: u64) {
        if round as i64 >= self.valid_round {
            self.valid_block = Some(block_hash.to_string());
            self.valid_round = round as i64;
        }
        if round as i64 >= self.locked_round {
            self.locked_block = Some(block_hash.to_string());
            self.locked_round = round as i64;
        }
    }

    /// New height: all locking state resets.
    pub fn reset(&mut self) {
        *self = LockState::default();
    }
}

/// Voting phase of a [`Vote`].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum VotePhase {
    Prevote,
    Precommit,
}

impl VotePhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            VotePhase::Prevote => "prevote",
            VotePhase::Precommit => "precommit",
        }
    }
}

/// A signed validator vote for one block hash at one height/round/phase.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vote {
    pub phase: VotePhase,
    pub height: u64,
    pub round: u64,
    pub block_hash: String,
    /// Validator address (`nusa1...`) of the signer.
    pub validator: String,
    /// Ed25519 public key, `0x` hex (32 bytes).
    pub pubkey: String,
    /// Ed25519 signature over [`vote_payload`], `0x` hex (64 bytes).
    pub signature: String,
}

/// Canonical bytes a vote signature commits to.
pub fn vote_payload(phase: VotePhase, height: u64, round: u64, block_hash: &str) -> Vec<u8> {
    format!(
        "nusa-bft-vote:v1\n{}\n{}\n{}\n{}",
        phase.as_str(),
        height,
        round,
        block_hash
    )
    .into_bytes()
}

/// Sign a vote with a validator's Ed25519 key. The validator address is
/// derived from the key, so it always matches `pubkey`.
pub fn sign_vote(
    signing_key: &SigningKey,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> Vote {
    let pubkey = signing_key.verifying_key().to_bytes();
    let payload = vote_payload(phase, height, round, block_hash);
    let signature = signing_key.sign(&payload);
    Vote {
        phase,
        height,
        round,
        block_hash: block_hash.to_string(),
        validator: NusaTxV1::address_from_pubkey(&pubkey),
        pubkey: format!("0x{}", hex::encode(pubkey)),
        signature: format!("0x{}", hex::encode(signature.to_bytes())),
    }
}

impl Vote {
    /// Check that the signer is in `validators`, that `pubkey` really belongs
    /// to the claimed validator address, and that the signature is valid.
    pub fn verify_vote(&self, validators: &[String]) -> Result<(), String> {
        if !validators.iter().any(|v| v == &self.validator) {
            return Err(format!("validator {} not in validator set", self.validator));
        }
        self.verify_vote_signature()
    }

    /// Phase 5: signature + pubkey/address binding only, no set
    /// membership (equivocation evidence against a validator who may
    /// no longer be in the active set).
    pub fn verify_vote_signature(&self) -> Result<(), String> {
        let pubkey = parse_pubkey(&self.pubkey)?;
        if NusaTxV1::address_from_pubkey(&pubkey) != self.validator {
            return Err("pubkey does not match validator address".to_string());
        }
        let signature = parse_signature(&self.signature)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pubkey).map_err(|_| "invalid public key".to_string())?;
        let payload = vote_payload(self.phase, self.height, self.round, &self.block_hash);
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| "invalid vote signature".to_string())
    }
}

/// A signed block proposal from the round's designated proposer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    pub height: u64,
    pub round: u64,
    pub prev_hash: String,
    pub block_hash: String,
    pub timestamp: i64,
    /// Proposer address (`nusa1...`).
    pub proposer: String,
    /// Ed25519 public key, `0x` hex (32 bytes).
    pub pubkey: String,
    /// Ed25519 signature over [`proposal_payload`], `0x` hex (64 bytes).
    pub signature: String,
    /// Raw transactions, hex-encoded, in block order.
    pub txs: Vec<String>,
    /// Phase 4: signed module ops included in this block, in
    /// execution order (after native txs). Empty for pre-phase-4 /
    /// native-only proposals.
    #[serde(default)]
    pub module_ops: Vec<ModuleOp>,
    /// Phase 4: module state hash at the parent tip. Voters reject a
    /// proposal whose prev hash differs from their own state, so a
    /// diverged node cannot build on / vote for a state it does not
    /// have. Empty = not committed (legacy proposals).
    #[serde(default)]
    pub module_state_hash_prev: String,
    /// Phase 5: post-execution module state hash, computed by the
    /// proposer via speculative execution of txs+ops and bound into
    /// the proposal signature (payload v3). Validators speculatively
    /// execute and only prevote on an exact match. Empty = legacy
    /// proposal without the pre-execution commitment.
    #[serde(default)]
    pub module_state_hash_post: String,
    /// Phase 7: hash of the epoch validator set + weights +
    /// suspended set this proposal was made under (see
    /// [`weights_hash`]), bound into the signature (payload v4).
    /// Empty = legacy proposal without the commitment.
    #[serde(default)]
    pub weights_hash: String,
    /// Phase 7 proof-of-lock: round in which a prevote quorum
    /// (polka) formed for this block, or -1 when this is a fresh
    /// block. A locked validator may prevote a different block
    /// only when `valid_round >= locked_round` and `polka`
    /// verifies as a prevote quorum for this block at that round.
    #[serde(default = "default_valid_round")]
    pub valid_round: i64,
    /// Phase 7: prevote signatures forming the polka at
    /// `valid_round` (empty for fresh blocks).
    #[serde(default)]
    pub polka: Vec<Vote>,
}

fn default_valid_round() -> i64 {
    -1
}

/// Canonical bytes a proposal signature commits to. Txs are joined with
/// commas; raw tx hex contains no commas, so the encoding is unambiguous
/// as long as callers keep txs hex-encoded.
#[allow(clippy::too_many_arguments)]
pub fn proposal_payload(
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
) -> Vec<u8> {
    proposal_payload_v3(
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        "",
    )
}

/// Phase 5 payload: v3 when a post-execution state hash is committed,
/// otherwise the legacy v1/v2 encodings above/below so old proposals
/// still verify. Phase 7 proposals use [`proposal_payload_v4`].
#[allow(clippy::too_many_arguments)]
pub fn proposal_payload_v3(
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
    module_state_hash_post: &str,
) -> Vec<u8> {
    if !module_state_hash_post.is_empty() {
        let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
        return format!(
            "nusa-bft-proposal:v3\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            height,
            round,
            prev_hash,
            block_hash,
            timestamp,
            txs.join(","),
            op_ids.join(","),
            module_state_hash_prev,
            module_state_hash_post
        )
        .into_bytes();
    }
    if module_ops.is_empty() && module_state_hash_prev.is_empty() {
        // Legacy v1 payload: native-only proposals verify exactly as
        // they did in phase 3.
        return format!(
            "nusa-bft-proposal:v1\n{}\n{}\n{}\n{}\n{}\n{}",
            height,
            round,
            prev_hash,
            block_hash,
            timestamp,
            txs.join(",")
        )
        .into_bytes();
    }
    let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
    format!(
        "nusa-bft-proposal:v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs.join(","),
        op_ids.join(","),
        module_state_hash_prev
    )
    .into_bytes()
}

/// Phase 7 payload v4: v3 fields plus the validator-weights hash
/// and proof-of-lock (`valid_round` + polka voter set). Used when
/// `weights_hash` is non-empty or a polka is carried; otherwise the
/// legacy v1/v2/v3 encodings apply so old proposals still verify.
#[allow(clippy::too_many_arguments)]
pub fn proposal_payload_v4(
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
    module_state_hash_post: &str,
    weights_hash: &str,
    valid_round: i64,
    polka: &[Vote],
) -> Vec<u8> {
    if weights_hash.is_empty() && valid_round < 0 && polka.is_empty() {
        return proposal_payload_v3(
            height,
            round,
            prev_hash,
            block_hash,
            timestamp,
            txs,
            module_ops,
            module_state_hash_prev,
            module_state_hash_post,
        );
    }
    let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
    let polka_ids: Vec<String> = polka
        .iter()
        .map(|v| format!("{}:{}:{}", v.validator, v.round, v.block_hash))
        .collect();
    format!(
        "nusa-bft-proposal:v4\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs.join(","),
        op_ids.join(","),
        module_state_hash_prev,
        module_state_hash_post,
        weights_hash,
        valid_round,
        polka_ids.join(",")
    )
    .into_bytes()
}

/// Sign a proposal with the proposer's Ed25519 key. The proposer address is
/// derived from the key. Note this does not check that the signer is the
/// designated proposer for the height/round — [`Proposal::verify_proposal`]
/// enforces that on receipt.
pub fn sign_proposal(
    signing_key: &SigningKey,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
) -> Proposal {
    sign_proposal_with_module_ops(
        signing_key,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        Vec::new(),
        String::new(),
    )
}

/// Phase 4: sign a proposal that also commits to module ops and the
/// parent module state hash.
#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_with_module_ops(
    signing_key: &SigningKey,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
) -> Proposal {
    sign_proposal_v3(
        signing_key,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        String::new(),
    )
}

/// Phase 5: sign a proposal committing to prev + post-execution
/// module state hashes (payload v3 when post is non-empty).
#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_v3(
    signing_key: &SigningKey,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
    module_state_hash_post: String,
) -> Proposal {
    sign_proposal_v4(
        signing_key,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        String::new(),
        -1,
        Vec::new(),
    )
}

/// Phase 7: sign a proposal committing to prev/post state hashes,
/// the epoch validator-weights hash, and proof-of-lock
/// (`valid_round` + polka prevotes) when re-proposing a block that
/// already collected a polka in an earlier round.
#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_v4(
    signing_key: &SigningKey,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
    module_state_hash_post: String,
    weights_hash: String,
    valid_round: i64,
    polka: Vec<Vote>,
) -> Proposal {
    let pubkey = signing_key.verifying_key().to_bytes();
    let payload = proposal_payload_v4(
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        &txs,
        &module_ops,
        &module_state_hash_prev,
        &module_state_hash_post,
        &weights_hash,
        valid_round,
        &polka,
    );
    let signature = signing_key.sign(&payload);
    Proposal {
        height,
        round,
        prev_hash: prev_hash.to_string(),
        block_hash: block_hash.to_string(),
        timestamp,
        proposer: NusaTxV1::address_from_pubkey(&pubkey),
        pubkey: format!("0x{}", hex::encode(pubkey)),
        signature: format!("0x{}", hex::encode(signature.to_bytes())),
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        weights_hash,
        valid_round,
        polka,
    }
}

impl Proposal {
    /// Check that the proposer is in `validators`, is the designated proposer
    /// for this height/round, that `pubkey` matches the proposer address, and
    /// that the signature is valid.
    pub fn verify_proposal(&self, validators: &[String]) -> Result<(), String> {
        self.verify_proposal_weighted(validators, None, &HashSet::new())
    }

    /// Phase 7: designated proposer is stake-weighted
    /// ([`proposer_for_weighted`] over the epoch snapshot) and a
    /// non-empty committed `weights_hash` must equal the voter's
    /// own epoch snapshot hash. Legacy proposals with an empty
    /// weights hash still verify (mixed-version tolerance); phase 7
    /// proposers always commit it.
    pub fn verify_proposal_weighted(
        &self,
        validators: &[String],
        weights: Option<&ValidatorWeights>,
        suspended: &HashSet<String>,
    ) -> Result<(), String> {
        if !validators.iter().any(|v| v == &self.proposer) {
            return Err(format!("proposer {} not in validator set", self.proposer));
        }
        if suspended.contains(&self.proposer) {
            return Err(format!("proposer {} is suspended", self.proposer));
        }
        match proposer_for_weighted(validators, weights, suspended, self.height, self.round) {
            Some(expected) if expected == self.proposer => {}
            Some(expected) => {
                return Err(format!(
                    "wrong proposer for height {} round {}: expected {}, got {}",
                    self.height, self.round, expected, self.proposer
                ));
            }
            None => return Err("empty validator set".to_string()),
        }
        if !self.weights_hash.is_empty() {
            let expected = weights_hash(validators, weights, suspended);
            if self.weights_hash != expected {
                return Err(format!(
                    "validator weights hash mismatch: proposal {} != epoch snapshot {}",
                    self.weights_hash, expected
                ));
            }
        }
        self.verify_proposal_signature()
    }

    /// Phase 5: signature + pubkey/address binding only, no set
    /// membership or designated-proposer check (equivocation
    /// evidence).
    pub fn verify_proposal_signature(&self) -> Result<(), String> {
        let pubkey = parse_pubkey(&self.pubkey)?;
        if NusaTxV1::address_from_pubkey(&pubkey) != self.proposer {
            return Err("pubkey does not match proposer address".to_string());
        }
        let signature = parse_signature(&self.signature)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pubkey).map_err(|_| "invalid public key".to_string())?;
        let payload = proposal_payload_v4(
            self.height,
            self.round,
            &self.prev_hash,
            &self.block_hash,
            self.timestamp,
            &self.txs,
            &self.module_ops,
            &self.module_state_hash_prev,
            &self.module_state_hash_post,
            &self.weights_hash,
            self.valid_round,
            &self.polka,
        );
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| "invalid proposal signature".to_string())
    }
}

/// Phase 5: one signed consensus message used as equivocation
/// evidence (validator/slash). Serialized as the raw vote/proposal
/// JSON object; parsing distinguishes by the `phase` vs `proposer`
/// field (see module_log::parse_evidence_message).
#[derive(Clone, Debug)]
pub enum EvidenceMessage {
    Vote(Vote),
    Proposal(Proposal),
}

impl EvidenceMessage {
    pub fn signer(&self) -> &str {
        match self {
            EvidenceMessage::Vote(v) => &v.validator,
            EvidenceMessage::Proposal(p) => &p.proposer,
        }
    }
    pub fn height(&self) -> u64 {
        match self {
            EvidenceMessage::Vote(v) => v.height,
            EvidenceMessage::Proposal(p) => p.height,
        }
    }
    pub fn round(&self) -> u64 {
        match self {
            EvidenceMessage::Vote(v) => v.round,
            EvidenceMessage::Proposal(p) => p.round,
        }
    }
    pub fn block_hash(&self) -> &str {
        match self {
            EvidenceMessage::Vote(v) => &v.block_hash,
            EvidenceMessage::Proposal(p) => &p.block_hash,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            EvidenceMessage::Vote(v) => v.phase.as_str(),
            EvidenceMessage::Proposal(_) => "proposal",
        }
    }
    pub fn verify_signature(&self) -> Result<(), String> {
        match self {
            EvidenceMessage::Vote(v) => v.verify_vote_signature(),
            EvidenceMessage::Proposal(p) => p.verify_proposal_signature(),
        }
    }
}

/// Phase 5: validate equivocation evidence against `accused`: two
/// messages of the same kind (prevote / precommit / proposal), same
/// height and round, different block hashes, both validly signed by
/// the accused validator. Anything else is rejected and must not
/// slash. Returns a deterministic evidence hash (dedupe key so the
/// same equivocation cannot be slashed twice).
pub fn check_equivocation(
    accused: &str,
    a: &EvidenceMessage,
    b: &EvidenceMessage,
) -> Result<String, String> {
    if a.kind() != b.kind() {
        return Err(format!(
            "evidence messages are different kinds ({} vs {})",
            a.kind(),
            b.kind()
        ));
    }
    if a.height() != b.height() || a.round() != b.round() {
        return Err(format!(
            "evidence height/round differ (h{} r{} vs h{} r{})",
            a.height(),
            a.round(),
            b.height(),
            b.round()
        ));
    }
    if a.block_hash() == b.block_hash() {
        return Err("evidence block hashes are identical: no equivocation".to_string());
    }
    for msg in [a, b] {
        if msg.signer() != accused {
            return Err(format!(
                "evidence signer {} is not the accused validator {}",
                msg.signer(),
                accused
            ));
        }
        msg.verify_signature()
            .map_err(|e| format!("evidence signature invalid: {}", e))?;
    }
    // Order-independent dedupe hash.
    let (first, second) = if a.block_hash() < b.block_hash() {
        (a.block_hash(), b.block_hash())
    } else {
        (b.block_hash(), a.block_hash())
    };
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"nusa-equivocation:v1\n");
    h.update(accused.as_bytes());
    h.update(b"\n");
    h.update(a.kind().as_bytes());
    h.update(b"\n");
    h.update(a.height().to_be_bytes());
    h.update(a.round().to_be_bytes());
    h.update(first.as_bytes());
    h.update(b"\n");
    h.update(second.as_bytes());
    Ok(format!("0x{:x}", h.finalize()))
}

/// Count distinct validators with a valid vote matching the given
/// phase/height/round/block hash. Duplicate votes from one validator count
/// once; invalid signatures and non-validator votes are ignored.
pub fn count_valid_votes(
    votes: &[Vote],
    validators: &[String],
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> usize {
    let mut seen: HashSet<&str> = HashSet::new();
    for vote in votes {
        if vote.phase != phase
            || vote.height != height
            || vote.round != round
            || vote.block_hash != block_hash
        {
            continue;
        }
        if vote.verify_vote(validators).is_ok() {
            seen.insert(vote.validator.as_str());
        }
    }
    seen.len()
}

/// Whether valid votes for the given phase/height/round/block hash reach
/// quorum (`ceil(2n/3)` of the validator set).
pub fn has_quorum(
    votes: &[Vote],
    validators: &[String],
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> bool {
    count_valid_votes(votes, validators, phase, height, round, block_hash)
        >= quorum(validators.len())
}

// ---------------------------------------------------------------------
// Phase 6: stake-weighted quorum
// ---------------------------------------------------------------------

/// Voting weight per validator address (stake in base units).
pub type ValidatorWeights = HashMap<String, u128>;

/// Minimum tally weight for a weighted quorum: strictly more than 2/3
/// of `total_weight`, i.e. `floor(2*total/3) + 1`. Examples:
/// total 100 -> 67 (60 alone cannot finalize, 60+20 can, 20+20 cannot);
/// total 3 -> 3 (but equal weights use the count fallback, see
/// [`vote_tally`]); total 0 -> 1 (unreachable, no quorum).
pub fn weighted_quorum_threshold(total_weight: u128) -> u128 {
    // Overflow-safe floor(2t/3): split t = 3q + r.
    let q = total_weight / 3;
    let r = total_weight % 3;
    q * 2 + (2 * r) / 3 + 1
}

/// Build the weights map + suspended set the coordinator feeds to
/// [`vote_tally`] from stake rows. `stakes` is
/// `(validator, stake_base_units, suspended)` as persisted in
/// `validator_stakes`. Rules:
/// - suspended validators go in the suspended set (weight excluded);
/// - a validator in `validators` with a stake row gets that stake;
/// - a validator in `validators` with no stake row (static env set)
///   gets `base_weight` (coordinator passes `MIN_VALIDATOR_STAKE`), so
///   static validators keep voting power once stakers join; pass
///   `base_weight = 0` to give unstaked validators no power;
/// - stake rows for addresses not in `validators` are ignored here
///   (set membership is the epoch derivation's job).
///
/// IMPORTANT (coordinator wiring): weights must be snapshotted per
/// epoch together with the active set (e.g. a `weights` JSON column on
/// `validator_epochs`, recorded when the previous epoch's last block
/// applies). Reading live stakes mid-epoch would let a stake/unstake/
/// slash change quorum arithmetic at different heights on different
/// nodes and diverge finality. Epoch 0 (static set, no stake rows)
/// yields all-equal `base_weight`, i.e. the equal-weight fallback.
pub fn weights_from_stakes(
    validators: &[String],
    stakes: &[(String, u128, bool)],
    base_weight: u128,
) -> (ValidatorWeights, HashSet<String>) {
    let mut suspended: HashSet<String> = HashSet::new();
    let mut by_addr: HashMap<&str, u128> = HashMap::new();
    for (addr, stake, is_suspended) in stakes {
        if *is_suspended {
            suspended.insert(addr.clone());
        } else {
            by_addr.insert(addr.as_str(), *stake);
        }
    }
    let mut weights = ValidatorWeights::new();
    for v in validators {
        if suspended.contains(v) {
            continue;
        }
        let w = by_addr.get(v.as_str()).copied().unwrap_or(base_weight);
        weights.insert(v.clone(), w);
    }
    (weights, suspended)
}

/// Result of tallying votes for one phase/height/round/block hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteTally {
    /// Distinct active validators with a valid matching vote.
    pub count: usize,
    /// Sum of their weights (equal-weight mode: == count).
    pub weight: u128,
    /// Total active weight (equal-weight mode: == active count).
    pub total_weight: u128,
    /// Weight needed for quorum (equal-weight mode: `quorum(n)`).
    pub threshold_weight: u128,
    /// True when stake weights decided the outcome; false when the
    /// equal-weight fallback applied (weights absent / incomplete /
    /// all-zero / all-equal).
    pub weighted: bool,
    pub quorum_reached: bool,
}

/// Tally valid votes by stake weight with equal-weight fallback.
///
/// - Only validators in `validators` and not in `suspended` count;
///   suspended weight is excluded from `total_weight` too, so a
///   suspended whale neither votes nor raises the bar.
/// - Weighted mode applies only when `weights` is `Some`, every active
///   validator has an entry, total weight > 0, and weights are not all
///   equal. A zero-weight active validator may vote but adds 0.
/// - Otherwise equal-weight mode: each active validator weighs 1 and
///   quorum is the phase 3-5 `ceil(2n/3)` count. This is what keeps
///   epoch-0 / equal-stake acceptance behaviour unchanged.
#[allow(clippy::too_many_arguments)]
pub fn vote_tally(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> VoteTally {
    vote_tally_inner(votes, validators, weights, suspended, phase, height, round, block_hash, false)
}

/// Phase 7: [`vote_tally`] without re-verifying vote signatures, for
/// the consensus hot loop where every vote in the list was already
/// signature-verified on receipt (`on_vote`). Membership, suspended
/// exclusion, phase/height/round/hash matching and duplicate
/// suppression are still enforced. NEVER call this on votes received
/// from the wire or from a block payload without verifying them
/// first — use [`vote_tally`] there.
#[allow(clippy::too_many_arguments)]
pub fn vote_tally_preverified(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> VoteTally {
    vote_tally_inner(votes, validators, weights, suspended, phase, height, round, block_hash, true)
}

#[allow(clippy::too_many_arguments)]
fn vote_tally_inner(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    preverified: bool,
) -> VoteTally {
    let active: Vec<&String> = validators
        .iter()
        .filter(|v| !suspended.contains(*v))
        .collect();
    // Decide mode.
    let weighted_weights: Option<Vec<u128>> = weights.and_then(|w| {
        let mut ws = Vec::with_capacity(active.len());
        for v in &active {
            ws.push(*w.get(*v)?);
        }
        let total: u128 = ws.iter().sum();
        let all_equal = ws.iter().all(|x| Some(x) == ws.first());
        if total == 0 || all_equal {
            None
        } else {
            Some(ws)
        }
    });
    let (weight_of, total_weight, threshold_weight, weighted) = match &weighted_weights {
        Some(ws) => {
            let total: u128 = ws.iter().sum();
            let map: HashMap<&str, u128> = active
                .iter()
                .map(|v| v.as_str())
                .zip(ws.iter().copied())
                .collect();
            (map, total, weighted_quorum_threshold(total), true)
        }
        None => {
            let map: HashMap<&str, u128> =
                active.iter().map(|v| (v.as_str(), 1u128)).collect();
            (
                map,
                active.len() as u128,
                quorum(active.len()) as u128,
                false,
            )
        }
    };
    let mut seen: HashSet<&str> = HashSet::new();
    let mut weight: u128 = 0;
    for vote in votes {
        if vote.phase != phase
            || vote.height != height
            || vote.round != round
            || vote.block_hash != block_hash
            || seen.contains(vote.validator.as_str())
        {
            continue;
        }
        // Membership + not suspended (weight_of only holds active set),
        // then signature/pubkey binding (skipped only on the
        // preverified path, where the caller verified each vote on
        // receipt — see vote_tally_preverified).
        let Some(w) = weight_of.get(vote.validator.as_str()) else {
            continue;
        };
        if preverified || vote.verify_vote(validators).is_ok() {
            seen.insert(vote.validator.as_str());
            weight += w;
        }
    }
    VoteTally {
        count: seen.len(),
        weight,
        total_weight,
        threshold_weight,
        weighted,
        quorum_reached: !active.is_empty() && weight >= threshold_weight,
    }
}

/// Weighted counterpart of [`has_quorum`]; see [`vote_tally`] for the
/// threshold definition and the equal-weight fallback.
#[allow(clippy::too_many_arguments)]
pub fn has_weighted_quorum(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> bool {
    vote_tally(votes, validators, weights, suspended, phase, height, round, block_hash)
        .quorum_reached
}

/// Preverified counterpart of [`has_weighted_quorum`]; see
/// [`vote_tally_preverified`] for the safety contract.
#[allow(clippy::too_many_arguments)]
pub fn has_weighted_quorum_preverified(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> bool {
    vote_tally_preverified(votes, validators, weights, suspended, phase, height, round, block_hash)
        .quorum_reached
}

/// Sum of weights of distinct active validators with a valid matching
/// vote (0-weight and suspended votes add nothing). Convenience wrapper
/// over [`vote_tally`].
#[allow(clippy::too_many_arguments)]
pub fn count_valid_vote_weight(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> u128 {
    vote_tally(votes, validators, weights, suspended, phase, height, round, block_hash).weight
}

/// Decode a `0x`-prefixed (prefix optional) hex string into exactly 32 bytes.
fn parse_pubkey(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| "pubkey is not valid hex".to_string())?;
    bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes".to_string())
}

/// Decode a `0x`-prefixed (prefix optional) hex string into an Ed25519 signature.
fn parse_signature(s: &str) -> Result<Signature, String> {
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| "signature is not valid hex".to_string())?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn addr(seed: u8) -> String {
        NusaTxV1::address_from_pubkey(&key(seed).verifying_key().to_bytes())
    }

    /// Three validators with seeds 1, 2, 3.
    fn validators3() -> Vec<String> {
        vec![addr(1), addr(2), addr(3)]
    }

    #[test]
    fn quorum_table() {
        assert_eq!(quorum(0), 1);
        assert_eq!(quorum(1), 1);
        assert_eq!(quorum(2), 2);
        assert_eq!(quorum(3), 2);
        assert_eq!(quorum(4), 3);
        assert_eq!(quorum(5), 4);
        assert_eq!(quorum(6), 4);
        assert_eq!(quorum(7), 5);
        assert_eq!(quorum(10), 7);
    }

    #[test]
    fn proposer_rotation() {
        let v = validators3();
        // Height advances the proposer.
        assert_eq!(proposer_for(&v, 0, 0), Some(v[0].clone()));
        assert_eq!(proposer_for(&v, 1, 0), Some(v[1].clone()));
        assert_eq!(proposer_for(&v, 2, 0), Some(v[2].clone()));
        assert_eq!(proposer_for(&v, 3, 0), Some(v[0].clone()));
        // Round change also advances the proposer (failed proposer is skipped).
        assert_eq!(proposer_for(&v, 0, 1), Some(v[1].clone()));
        assert_eq!(proposer_for(&v, 0, 2), Some(v[2].clone()));
        assert_eq!(proposer_for(&v, 0, 3), Some(v[0].clone()));
        assert_eq!(proposer_for(&v, 1, 1), Some(v[2].clone()));
        // Empty set and huge height must not panic.
        assert_eq!(proposer_for(&[], 0, 0), None);
        assert!(proposer_for(&v, u64::MAX, u64::MAX).is_some());
    }

    #[test]
    fn vote_sign_and_verify_ok() {
        let v = validators3();
        for phase in [VotePhase::Prevote, VotePhase::Precommit] {
            let vote = sign_vote(&key(1), phase, 10, 0, "abc123");
            assert_eq!(vote.validator, v[0]);
            assert!(vote.pubkey.starts_with("0x"));
            assert!(vote.signature.starts_with("0x"));
            assert_eq!(vote.verify_vote(&v), Ok(()));
        }
        assert_eq!(VotePhase::Prevote.as_str(), "prevote");
        assert_eq!(VotePhase::Precommit.as_str(), "precommit");
        assert_eq!(
            vote_payload(VotePhase::Prevote, 10, 0, "abc123"),
            b"nusa-bft-vote:v1\nprevote\n10\n0\nabc123".to_vec()
        );
    }

    #[test]
    fn vote_tampered_hash_rejected() {
        let v = validators3();
        let mut vote = sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123");
        vote.block_hash = "def456".to_string();
        assert!(vote.verify_vote(&v).is_err());

        // Tampering with height/round/phase breaks the signature too.
        let mut vote = sign_vote(&key(1), VotePhase::Prevote, 10, 0, "abc123");
        vote.round = 1;
        assert!(vote.verify_vote(&v).is_err());
    }

    #[test]
    fn vote_non_validator_rejected() {
        let v = validators3();
        // Outsider key (seed 9) is not in the set.
        let vote = sign_vote(&key(9), VotePhase::Prevote, 10, 0, "abc123");
        assert!(vote.verify_vote(&v).is_err());

        // Spoofing: claim to be validator 1 but sign with the outsider key.
        let mut spoofed = sign_vote(&key(9), VotePhase::Prevote, 10, 0, "abc123");
        spoofed.validator = v[0].clone();
        assert!(spoofed.verify_vote(&v).is_err());
    }

    #[test]
    fn proposal_sign_and_verify_ok() {
        let v = validators3();
        // Height 0, round 0 -> proposer is v[0] (seed 1).
        let proposal = sign_proposal(
            &key(1),
            0,
            0,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec!["aa01".to_string(), "bb02".to_string()],
        );
        assert_eq!(proposal.proposer, v[0]);
        assert_eq!(proposal.verify_proposal(&v), Ok(()));

        // Tampered tx list breaks the signature.
        let mut tampered = proposal.clone();
        tampered.txs.push("cc03".to_string());
        assert!(tampered.verify_proposal(&v).is_err());
    }

    #[test]
    fn proposal_wrong_proposer_rejected() {
        let v = validators3();
        // Height 0, round 0 expects v[0]; v[1] (seed 2) proposing is invalid
        // even though v[1] is a validator and the signature itself is fine.
        let proposal = sign_proposal(
            &key(2),
            0,
            0,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec![],
        );
        assert!(proposal.verify_proposal(&v).is_err());

        // The same signer is correct in round 1 (rotation skips to v[1]).
        let proposal = sign_proposal(
            &key(2),
            0,
            1,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec![],
        );
        assert_eq!(proposal.verify_proposal(&v), Ok(()));

        // Non-validator proposer is rejected outright.
        let proposal = sign_proposal(
            &key(9),
            0,
            0,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec![],
        );
        assert!(proposal.verify_proposal(&v).is_err());
    }

    #[test]
    fn count_distinct_validators_once() {
        let v = validators3();
        let vote_a = sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123");
        let vote_b = sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123");
        // Duplicate of vote_a, plus votes that must not count: wrong phase,
        // wrong hash, wrong round, and an outsider.
        let votes = vec![
            vote_a.clone(),
            vote_a,
            vote_b,
            sign_vote(&key(3), VotePhase::Prevote, 10, 0, "abc123"),
            sign_vote(&key(3), VotePhase::Precommit, 10, 0, "other"),
            sign_vote(&key(3), VotePhase::Precommit, 10, 1, "abc123"),
            sign_vote(&key(9), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        assert_eq!(
            count_valid_votes(&votes, &v, VotePhase::Precommit, 10, 0, "abc123"),
            2
        );
        assert_eq!(
            count_valid_votes(&votes, &v, VotePhase::Prevote, 10, 0, "abc123"),
            1
        );
    }

    #[test]
    fn has_quorum_two_of_three() {
        let v = validators3();
        let one = vec![sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123")];
        assert!(!has_quorum(&one, &v, VotePhase::Precommit, 10, 0, "abc123"));

        let two = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        assert!(has_quorum(&two, &v, VotePhase::Precommit, 10, 0, "abc123"));
        // Precommit quorum does not imply prevote quorum.
        assert!(!has_quorum(&two, &v, VotePhase::Prevote, 10, 0, "abc123"));
    }
    #[test]
    fn proposal_v3_post_state_hash_bound_in_signature() {
        let v = validators3();
        let proposal = sign_proposal_v3(
            &key(1),
            0,
            0,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec![],
            vec![],
            "0xprevstate".to_string(),
            "0xpoststate".to_string(),
        );
        assert_eq!(proposal.verify_proposal(&v), Ok(()));
        // Tampering the committed post-state hash breaks the signature:
        // a proposer cannot swap the commitment after signing.
        let mut tampered = proposal.clone();
        tampered.module_state_hash_post = "0xevil".to_string();
        assert!(tampered.verify_proposal(&v).is_err());
        // Legacy v1/v2 proposals still verify.
        let legacy = sign_proposal(&key(1), 0, 0, "prevhash", "blockhash", 1, vec![]);
        assert_eq!(legacy.module_state_hash_post, "");
        assert_eq!(legacy.verify_proposal(&v), Ok(()));
    }

    #[test]
    fn equivocation_evidence_validation() {
        let accused = addr(1);
        let a = EvidenceMessage::Vote(sign_vote(&key(1), VotePhase::Prevote, 10, 0, "hashA"));
        let b = EvidenceMessage::Vote(sign_vote(&key(1), VotePhase::Prevote, 10, 0, "hashB"));
        let hash = check_equivocation(&accused, &a, &b).expect("valid equivocation");
        // Order-independent dedupe hash.
        assert_eq!(check_equivocation(&accused, &b, &a).unwrap(), hash);
        // Same hash: no equivocation.
        assert!(check_equivocation(&accused, &a, &a).is_err());
        // Different round / height: not equivocation.
        let c = EvidenceMessage::Vote(sign_vote(&key(1), VotePhase::Prevote, 10, 1, "hashB"));
        assert!(check_equivocation(&accused, &a, &c).is_err());
        // Different kind (prevote vs precommit) rejected.
        let d = EvidenceMessage::Vote(sign_vote(&key(1), VotePhase::Precommit, 10, 0, "hashB"));
        assert!(check_equivocation(&accused, &a, &d).is_err());
        // Evidence signed by someone else cannot slash the accused.
        let e = EvidenceMessage::Vote(sign_vote(&key(2), VotePhase::Prevote, 10, 0, "hashB"));
        assert!(check_equivocation(&accused, &a, &e).is_err());
        // Forged signature rejected.
        let mut forged = sign_vote(&key(1), VotePhase::Prevote, 10, 0, "hashB");
        forged.signature = format!("0x{}", "00".repeat(64));
        assert!(check_equivocation(&accused, &a, &EvidenceMessage::Vote(forged)).is_err());
        // Two conflicting proposals also count.
        let p1 = EvidenceMessage::Proposal(sign_proposal(&key(1), 10, 0, "prev", "hashA", 5, vec![]));
        let p2 = EvidenceMessage::Proposal(sign_proposal(&key(1), 10, 0, "prev", "hashB", 5, vec![]));
        assert!(check_equivocation(&accused, &p1, &p2).is_ok());
    }

    #[test]
    fn weighted_quorum_unequal_stakes() {
        assert_eq!(weighted_quorum_threshold(100), 67);
        assert_eq!(weighted_quorum_threshold(3), 3);
        assert_eq!(weighted_quorum_threshold(0), 1);
        let v = validators3(); // seeds 1,2,3
        let weights: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20), (v[2].clone(), 20)]
            .into_iter()
            .collect();
        let none_suspended = HashSet::new();
        let vote = |seed: u8, phase: VotePhase| sign_vote(&key(seed), phase, 10, 0, "abc123");
        // Minority weight 20+20 = 40 < 67: cannot finalize even though
        // it is 2 of 3 by count.
        let minority = vec![vote(2, VotePhase::Precommit), vote(3, VotePhase::Precommit)];
        let tally = vote_tally(&minority, &v, Some(&weights), &none_suspended, VotePhase::Precommit, 10, 0, "abc123");
        assert!(tally.weighted);
        assert_eq!((tally.count, tally.weight, tally.total_weight, tally.threshold_weight), (2, 40, 100, 67));
        assert!(!tally.quorum_reached);
        // Whale alone 60 < 67: cannot finalize alone either.
        assert!(!has_weighted_quorum(&[vote(1, VotePhase::Precommit)], &v, Some(&weights), &none_suspended, VotePhase::Precommit, 10, 0, "abc123"));
        // 60+20 = 80 >= 67: finalizes (prevote and precommit alike).
        for phase in [VotePhase::Prevote, VotePhase::Precommit] {
            let pair = vec![vote(1, phase), vote(2, phase)];
            assert!(has_weighted_quorum(&pair, &v, Some(&weights), &none_suspended, phase, 10, 0, "abc123"));
            assert_eq!(count_valid_vote_weight(&pair, &v, Some(&weights), &none_suspended, phase, 10, 0, "abc123"), 80);
        }
        // Duplicate whale vote does not double-count weight.
        let dup = vec![vote(1, VotePhase::Precommit), vote(1, VotePhase::Precommit)];
        assert_eq!(count_valid_vote_weight(&dup, &v, Some(&weights), &none_suspended, VotePhase::Precommit, 10, 0, "abc123"), 60);
    }

    #[test]
    fn weighted_quorum_suspended_weight_excluded() {
        let v = validators3();
        // Whale (60) suspended: total active = 40, threshold = 27, so
        // the two 20s finalize without it and its vote adds nothing.
        let (weights, suspended) = weights_from_stakes(
            &v,
            &[(v[0].clone(), 60, true), (v[1].clone(), 20, false), (v[2].clone(), 20, false)],
            1,
        );
        assert!(suspended.contains(&v[0]));
        assert!(!weights.contains_key(&v[0]));
        let votes = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(3), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        let tally = vote_tally(&votes, &v, Some(&weights), &suspended, VotePhase::Precommit, 10, 0, "abc123");
        // Remaining weights are equal (20/20) -> equal-weight fallback
        // over the 2 active validators: quorum(2) = 2, reached.
        assert_eq!(tally.count, 2);
        assert!(tally.quorum_reached);
        // Suspended whale + one small validator is NOT a quorum.
        let tally = vote_tally(&votes[..2], &v, Some(&weights), &suspended, VotePhase::Precommit, 10, 0, "abc123");
        assert_eq!(tally.count, 1);
        assert!(!tally.quorum_reached);
    }

    #[test]
    fn weighted_quorum_equal_weight_fallback() {
        let v = validators3();
        let none_suspended = HashSet::new();
        let two = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        // No weights at all: phase 3-5 behaviour (2 of 3).
        let tally = vote_tally(&two, &v, None, &none_suspended, VotePhase::Precommit, 10, 0, "abc123");
        assert!(!tally.weighted && tally.quorum_reached);
        // All-equal weights: same fallback (strict >2/3 would need 3).
        let equal: ValidatorWeights = v.iter().map(|a| (a.clone(), 50)).collect();
        let tally = vote_tally(&two, &v, Some(&equal), &none_suspended, VotePhase::Precommit, 10, 0, "abc123");
        assert!(!tally.weighted && tally.quorum_reached);
        // Incomplete weights (one validator missing): fallback, not a
        // partial-weight tally.
        let partial: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20)].into_iter().collect();
        let tally = vote_tally(&two, &v, Some(&partial), &none_suspended, VotePhase::Precommit, 10, 0, "abc123");
        assert!(!tally.weighted && tally.quorum_reached);
        // Static set with no stake rows gets equal base weight.
        let (weights, suspended) = weights_from_stakes(&v, &[], 1_000_000_000_000);
        assert!(suspended.is_empty());
        assert!(has_weighted_quorum(&two, &v, Some(&weights), &suspended, VotePhase::Precommit, 10, 0, "abc123"));
    }

    #[test]
    fn weighted_proposer_proportional_to_stake() {
        let v = validators3();
        let weights: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20), (v[2].clone(), 20)]
            .into_iter().collect();
        let none_suspended = HashSet::new();
        // Deterministic: same inputs, same proposer.
        assert_eq!(
            proposer_for_weighted(&v, Some(&weights), &none_suspended, 42, 0),
            proposer_for_weighted(&v, Some(&weights), &none_suspended, 42, 0)
        );
        // Over a full permille cycle (1000 heights) selection counts
        // are exactly proportional: 600/200/200.
        let mut counts = [0usize; 3];
        for height in 0..1000u64 {
            let p = proposer_for_weighted(&v, Some(&weights), &none_suspended, height, 0).unwrap();
            counts[v.iter().position(|x| x == &p).unwrap()] += 1;
        }
        assert_eq!(counts, [600, 200, 200]);
        // Round change advances the schedule (view change moves on).
        let r0 = proposer_for_weighted(&v, Some(&weights), &none_suspended, 7, 0);
        let r1 = proposer_for_weighted(&v, Some(&weights), &none_suspended, 7, 1);
        assert_eq!(r1, proposer_for_weighted(&v, Some(&weights), &none_suspended, 8, 0));
        let _ = r0;
        // Equal weights / no weights: exact phase 3-6 rotation.
        let equal: ValidatorWeights = v.iter().map(|a| (a.clone(), 50)).collect();
        for height in 0..9u64 {
            assert_eq!(
                proposer_for_weighted(&v, Some(&equal), &none_suspended, height, 1),
                proposer_for(&v, height, 1)
            );
            assert_eq!(
                proposer_for_weighted(&v, None, &none_suspended, height, 1),
                proposer_for(&v, height, 1)
            );
        }
        // Zero-weight validator is never selected; suspended neither.
        let zw: ValidatorWeights = [(v[0].clone(), 90), (v[1].clone(), 10), (v[2].clone(), 0)]
            .into_iter().collect();
        for height in 0..200u64 {
            assert_ne!(
                proposer_for_weighted(&v, Some(&zw), &none_suspended, height, 0).unwrap(),
                v[2]
            );
        }
        let suspended: HashSet<String> = [v[0].clone()].into_iter().collect();
        for height in 0..50u64 {
            assert_ne!(
                proposer_for_weighted(&v, Some(&weights), &suspended, height, 0).unwrap(),
                v[0]
            );
        }
    }

    #[test]
    fn weights_hash_commits_to_distribution() {
        let v = validators3();
        let none_suspended = HashSet::new();
        let w1: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20), (v[2].clone(), 20)]
            .into_iter().collect();
        let w2: ValidatorWeights = [(v[0].clone(), 20), (v[1].clone(), 60), (v[2].clone(), 20)]
            .into_iter().collect();
        assert_ne!(weights_hash(&v, Some(&w1), &none_suspended),
                   weights_hash(&v, Some(&w2), &none_suspended));
        // Equal weights hash the same as absent weights (epoch 0).
        let equal: ValidatorWeights = v.iter().map(|a| (a.clone(), 7)).collect();
        assert_eq!(weights_hash(&v, Some(&equal), &none_suspended),
                   weights_hash(&v, None, &none_suspended));
        // Suspension changes the commitment.
        let suspended: HashSet<String> = [v[2].clone()].into_iter().collect();
        assert_ne!(weights_hash(&v, Some(&w1), &none_suspended),
                   weights_hash(&v, Some(&w1), &suspended));
    }

    #[test]
    fn locking_rules() {
        let mut lock = LockState::default();
        // Unlocked: prevote anything.
        assert!(lock.can_prevote("A", 0, -1, false));
        // Polka for A in round 0 -> locked on A.
        lock.on_polka("A", 0);
        assert_eq!(lock.locked_block.as_deref(), Some("A"));
        assert_eq!(lock.valid_block.as_deref(), Some("A"));
        // Same block, any later round: allowed.
        assert!(lock.can_prevote("A", 1, 0, true));
        assert!(lock.can_prevote("A", 5, -1, false));
        // Different block without proof-of-lock: refused, even in a
        // higher round.
        assert!(!lock.can_prevote("B", 1, -1, false));
        assert!(!lock.can_prevote("B", 1, 0, false));
        // Different block with verified polka at round >= locked
        // round, proposed in a higher round: allowed.
        assert!(lock.can_prevote("B", 1, 0, true));
        assert!(lock.can_prevote("B", 3, 2, true));
        // Polka from before the lock (valid_round < locked_round)
        // does not unlock.
        lock.on_polka("B", 2);
        assert_eq!(lock.locked_block.as_deref(), Some("B"));
        assert_eq!(lock.locked_round, 2);
        assert!(!lock.can_prevote("C", 3, 1, true));
        assert!(lock.can_prevote("C", 3, 2, true));
        // Same-round different block never allowed while locked.
        assert!(!lock.can_prevote("C", 2, 2, true));
        // Stale polka does not move the lock backwards.
        lock.on_polka("A", 0);
        assert_eq!(lock.locked_block.as_deref(), Some("B"));
        // Reset on new height.
        lock.reset();
        assert!(lock.can_prevote("C", 0, -1, false));
    }

    #[test]
    fn proposal_v4_weights_and_polka_bound() {
        let v = validators3();
        let weights: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20), (v[2].clone(), 20)]
            .into_iter().collect();
        let none_suspended = HashSet::new();
        let wh = weights_hash(&v, Some(&weights), &none_suspended);
        // Find a height where v[0] is the weighted proposer.
        let height = (0..100u64)
            .find(|h| proposer_for_weighted(&v, Some(&weights), &none_suspended, *h, 0).as_deref()
                == Some(v[0].as_str()))
            .unwrap();
        let polka = vec![
            sign_vote(&key(1), VotePhase::Prevote, height, 0, "blockhash"),
            sign_vote(&key(2), VotePhase::Prevote, height, 0, "blockhash"),
        ];
        let proposal = sign_proposal_v4(
            &key(1), height, 1, "prev", "blockhash", 100, vec![], vec![],
            "0xprevstate".to_string(), "0xpoststate".to_string(),
            wh.clone(), 0, polka,
        );
        // Round 1 proposer may differ; verify signature + weights
        // commitment via a height/round where v0 proposes is covered
        // by constructing at round 0 too.
        assert!(proposal.verify_proposal_signature().is_ok());
        let proposal0 = sign_proposal_v4(
            &key(1), height, 0, "prev", "blockhash", 100, vec![], vec![],
            "0xprevstate".to_string(), "0xpoststate".to_string(),
            wh, -1, vec![],
        );
        assert!(proposal0
            .verify_proposal_weighted(&v, Some(&weights), &none_suspended)
            .is_ok());
        // Tampering weights_hash or valid_round breaks the signature.
        let mut tampered = proposal0.clone();
        tampered.weights_hash = "0xevil".to_string();
        assert!(tampered.verify_proposal_weighted(&v, Some(&weights), &none_suspended).is_err());
        let mut tampered = proposal.clone();
        tampered.valid_round = 5;
        assert!(tampered.verify_proposal_signature().is_err());
        // A proposer signing a WRONG (but validly signed) weights
        // hash is rejected against the epoch snapshot.
        let wrong = sign_proposal_v4(
            &key(1), height, 0, "prev", "blockhash", 100, vec![], vec![],
            "0xprevstate".to_string(), "0xpoststate".to_string(),
            weights_hash(&v, None, &none_suspended), -1, vec![],
        );
        assert!(wrong.verify_proposal_weighted(&v, Some(&weights), &none_suspended).is_err());
        // Equivocation evidence still validates v4 proposals.
        let other = sign_proposal_v4(
            &key(1), height, 0, "prev", "otherhash", 100, vec![], vec![],
            "0xprevstate".to_string(), "0xpoststate".to_string(),
            weights_hash(&v, Some(&weights), &none_suspended), -1, vec![],
        );
        assert!(check_equivocation(
            &v[0],
            &EvidenceMessage::Proposal(proposal0),
            &EvidenceMessage::Proposal(other),
        ).is_ok());
    }

    #[test]
    fn preverified_tally_matches_verified() {
        let v = validators3();
        let weights: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20), (v[2].clone(), 20)]
            .into_iter().collect();
        let none_suspended = HashSet::new();
        let votes = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc"),
        ];
        assert_eq!(
            vote_tally(&votes, &v, Some(&weights), &none_suspended, VotePhase::Precommit, 10, 0, "abc"),
            vote_tally_preverified(&votes, &v, Some(&weights), &none_suspended, VotePhase::Precommit, 10, 0, "abc")
        );
    }
}
