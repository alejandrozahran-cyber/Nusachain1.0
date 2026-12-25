//! Minimal BFT quorum consensus types and pure logic (Phase 3).
//!
//! Honest scope: this is a small Tendermint-style two-phase voting scheme
//! (prevote + precommit) with round-robin proposer selection. It is **not**
//! TurboBFT, and it is not a complete consensus engine. This module contains
//! only pure types and functions: signed proposals, signed votes, quorum
//! arithmetic, proposer rotation, and vote counting.
//!
//! What is deliberately NOT here (the coordinator / networking layer owns it):
//! - P2P gossip of proposals and votes
//! - Timers, round-change / timeout logic, and proposer failure handling
//! - Block execution, state persistence, and validator-set updates
//!
//! Security rules included here:
//! - Tendermint-style per-height locking (`BftLockState`)
//! - Double-voting / equivocation tracking (`VoteTracker`, `EquivocationEvidence`)
//!
//! Phase 6 weighted voting power: [`has_weighted_quorum`] /
//! [`vote_tally`] tally prevotes/precommits by stake weight. Quorum is
//! **strictly more than 2/3 of total active weight**, i.e. tally weight
//! `>= floor(2*total/3) + 1` ([`weighted_quorum_threshold`]). Suspended
//! validators are excluded from both the total and the tally. When
//! weights are absent, incomplete, all-zero, or all equal, the tally
//! falls back to equal-weight count quorum `floor(2n/3) + 1`.
//! Static epoch-0 and equal-stake sets therefore use the same strict
//! >2/3 threshold as weighted sets.
//!
//! Safety sketch: with `n` validators and quorum = floor(2n/3) + 1, any two
//! quorums intersect in more than n/3 validators, so if fewer than n/3 are
//! Byzantine, two conflicting blocks cannot both collect a precommit quorum
//! at the same height. The weighted form is the same argument with weight
//! replacing count: two >2/3-weight quorums intersect in >1/3 of total
//! weight, so <1/3 Byzantine weight cannot finalize two conflicting
//! blocks. Liveness depends on the (not yet built) timeout and
//! round-change machinery around these types.
//!
//! Conventions:
//! - A validator is identified by its ZaraX address (`nusa1...`), derived from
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

/// Strictly more than two thirds of `n` validators: floor(2n/3) + 1.
/// Minimum 1, unreachable for an empty set. Examples: 3->3, 4->3, 6->5.
pub fn quorum(n: usize) -> usize {
    // Avoid overflow for large n by splitting n = 3q + r.
    let q = n / 3;
    let r = n % 3;
    q * 2 + (2 * r) / 3 + 1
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

/// Batch 22: cap every validator's effective voting weight at
/// 1/3 of the total *effective* weight (fixed point), so no
/// single validator can reach the >2/3 quorum alone whenever the
/// active set has more than one member — regardless of stake
/// concentration. Iteratively clamping to floor(total/3) reaches
/// the fixed point deterministically (each pass strictly reduces
/// the sum or is stable). Consequences, by arithmetic: with 2
/// active validators both are capped to the smaller weight; with
/// 3, any distribution collapses toward equal weights (max 1/3
/// of total for 3 members is only feasible near-equal). A single
/// active validator keeps its weight (bootstrap/dev sets of 1
/// still finalize; see select_top_n_validators merge rule).
pub fn cap_validator_weights(weights: &mut [u128]) {
    // Zero-weight validators stay zero (never gain power from
    // the cap); the cap applies among positive weights.
    let positive: Vec<usize> = weights
        .iter()
        .enumerate()
        .filter(|(_, &w)| w > 0)
        .map(|(i, _)| i)
        .collect();
    if positive.len() <= 1 {
        return;
    }
    if positive.len() == 2 {
        // 1/3-of-total is infeasible for 2 positive weights;
        // equalize to the smaller so neither reaches >2/3 alone
        // and quorum needs both signers.
        let m = positive.iter().map(|&i| weights[i]).min().unwrap_or(0);
        for &i in &positive {
            weights[i] = m;
        }
        return;
    }
    loop {
        let total: u128 = weights.iter().fold(0u128, |a, &w| a.saturating_add(w));
        if total == 0 {
            return;
        }
        let cap = total / 3;
        let mut changed = false;
        for &i in &positive {
            if weights[i] > cap {
                weights[i] = cap;
                changed = true;
            }
        }
        if !changed {
            return;
        }
    }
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
        // Batch 22: cap before mode decision so weights_hash and
        // proposer selection commit to the same capped weights
        // vote_tally enforces.
        cap_validator_weights(&mut ws);
        // Checked: a corrupt/huge epoch snapshot must fall back to
        // equal-weight exactly like vote_tally, never panic (debug)
        // or wrap (release) into a different mode than the tally.
        let total: u128 = ws.iter().try_fold(0u128, |acc, &x| acc.checked_add(x))?;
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
                // round(1000*w/total), at least 1, overflow-safe for
                // any u128 weights: split w = q*total + r, then
                // 1000*w/total = 1000*q + 1000*r/total with r < total.
                // r*1000 can still overflow when total is near
                // u128::MAX; there r/total is computed by shifting
                // both down (relative error < 2^-64, proposer
                // frequency only — quorum math never uses this).
                let q = w / total;
                let r = w % total;
                let frac = if r <= u128::MAX / 1000 {
                    (r * 1000 + total / 2) / total
                } else {
                    ((r >> 64) * 1000 + (total >> 65)) / (total >> 64)
                };
                (q * 1000 + frac).max(1).min(i64::MAX as u128) as i64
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

fn default_bft_chain_id() -> u32 {
    crate::core::nusa_tx::active_chain_id()
}

/// A signed validator vote for one block hash at one height/round/phase.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vote {
    #[serde(default = "default_bft_chain_id")]
    pub chain_id: u32,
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
    /// Post-execution module state hash committed in v3 votes for Fast State-Sync certification.
    #[serde(default)]
    pub state_hash: String,
}

/// Canonical bytes a vote signature commits to (using active chain_id).
pub fn vote_payload(phase: VotePhase, height: u64, round: u64, block_hash: &str) -> Vec<u8> {
    vote_payload_with_chain_id(
        crate::core::nusa_tx::active_chain_id(),
        phase,
        height,
        round,
        block_hash,
    )
}

/// Canonical bytes a vote signature commits to, explicitly bound to `chain_id`.
pub fn vote_payload_with_chain_id(
    chain_id: u32,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> Vec<u8> {
    format!(
        "nusa-bft-vote:v2\n{}\n{}\n{}\n{}\n{}",
        chain_id,
        phase.as_str(),
        height,
        round,
        block_hash
    )
    .into_bytes()
}

/// Canonical bytes a v3 vote signature commits to, binding `module_state_hash_post`.
/// Falls back to v2 payload when `state_hash` is empty for backward compatibility.
pub fn vote_payload_v3_with_chain_id(
    chain_id: u32,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    state_hash: &str,
) -> Vec<u8> {
    if state_hash.is_empty() {
        return vote_payload_with_chain_id(chain_id, phase, height, round, block_hash);
    }
    format!(
        "nusa-bft-vote:v3\n{}\n{}\n{}\n{}\n{}\n{}",
        chain_id,
        phase.as_str(),
        height,
        round,
        block_hash,
        state_hash
    )
    .into_bytes()
}

/// Sign a vote with a validator's Ed25519 key for the active `chain_id`.
pub fn sign_vote(
    signing_key: &SigningKey,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> Vote {
    sign_vote_with_chain_id(
        signing_key,
        crate::core::nusa_tx::active_chain_id(),
        phase,
        height,
        round,
        block_hash,
    )
}

/// Sign a vote binding `state_hash` (`module_state_hash_post`) for the active `chain_id`.
pub fn sign_vote_with_state_hash(
    signing_key: &SigningKey,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    state_hash: &str,
) -> Vote {
    sign_vote_v3_with_chain_id(
        signing_key,
        crate::core::nusa_tx::active_chain_id(),
        phase,
        height,
        round,
        block_hash,
        state_hash,
    )
}

/// Sign a vote with an explicit `chain_id`.
pub fn sign_vote_with_chain_id(
    signing_key: &SigningKey,
    chain_id: u32,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
) -> Vote {
    sign_vote_v3_with_chain_id(signing_key, chain_id, phase, height, round, block_hash, "")
}

/// Sign a v3 vote with explicit `chain_id` and `state_hash`.
pub fn sign_vote_v3_with_chain_id(
    signing_key: &SigningKey,
    chain_id: u32,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    state_hash: &str,
) -> Vote {
    let pubkey = signing_key.verifying_key().to_bytes();
    let payload =
        vote_payload_v3_with_chain_id(chain_id, phase, height, round, block_hash, state_hash);
    let signature = signing_key.sign(&payload);
    Vote {
        chain_id,
        phase,
        height,
        round,
        block_hash: block_hash.to_string(),
        validator: NusaTxV1::address_from_pubkey(&pubkey),
        pubkey: format!("0x{}", hex::encode(pubkey)),
        signature: format!("0x{}", hex::encode(signature.to_bytes())),
        state_hash: state_hash.to_string(),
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

    /// Phase 5: signature + pubkey/address + chain_id binding, no set
    /// membership (equivocation evidence against a validator who may
    /// no longer be in the active set).
    pub fn verify_vote_signature(&self) -> Result<(), String> {
        let expected_chain = crate::core::nusa_tx::active_chain_id();
        if self.chain_id != expected_chain {
            return Err(format!(
                "vote chain_id mismatch: expected {}, got {}",
                expected_chain, self.chain_id
            ));
        }
        let pubkey = parse_pubkey(&self.pubkey)?;
        if NusaTxV1::address_from_pubkey(&pubkey) != self.validator {
            return Err("pubkey does not match validator address".to_string());
        }
        let signature = parse_signature(&self.signature)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pubkey).map_err(|_| "invalid public key".to_string())?;
        let payload = vote_payload_v3_with_chain_id(
            self.chain_id,
            self.phase,
            self.height,
            self.round,
            &self.block_hash,
            &self.state_hash,
        );
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| "invalid vote signature".to_string())
    }
}

/// A signed block proposal from the round's designated proposer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    #[serde(default = "default_bft_chain_id")]
    pub chain_id: u32,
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
    /// Tendermint-style valid round carrying a +2/3 prevote quorum (polka)
    /// that allows locked validators to unlock and prevote this proposal.
    #[serde(default)]
    pub valid_round: Option<u64>,
    /// Self-authenticating signed prevotes forming the polka at `valid_round`.
    #[serde(default)]
    pub polka_votes: Vec<Vote>,
    /// Original proposer of the locked block payload when re-proposed in a
    /// subsequent round (used for `Block::calculate_hash()` recomputation).
    #[serde(default)]
    pub block_proposer: Option<String>,
    /// Deterministic sorted unique precommit signers for `height - 1`.
    #[serde(default)]
    pub last_commit_signers: Vec<String>,
    /// Batch 20: the signed prev-block precommits backing
    /// `last_commit_signers`, carried with the proposal so every
    /// verifier can check the signer list itself instead of
    /// trusting the proposer (invented/shielded signers) or its
    /// own local precommit subset (which legitimately differs
    /// between nodes). Not in the proposal signature payload: the
    /// signer list is bound there and in the block hash, and each
    /// vote is self-authenticating against it.
    #[serde(default)]
    pub last_commit_votes: Vec<Vote>,
    /// Phase 7: hash of epoch validator set+weights+suspended (payload v5).
    #[serde(default)]
    pub weights_hash: String,
}

/// Canonical bytes a proposal signature commits to. Txs are joined with
/// commas; raw tx hex contains no commas, so the encoding is unambiguous
/// as long as callers keep txs hex-encoded.
#[allow(clippy::too_many_arguments, dead_code)]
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
        None,
        None,
    )
}

/// Phase 5+ payload: v3 when a post-execution state hash, `valid_round`,
/// or `block_proposer` is committed, otherwise v1/v2, all bound to `active_chain_id()`.
#[allow(clippy::too_many_arguments, dead_code)]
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
    valid_round: Option<u64>,
    block_proposer: Option<&str>,
) -> Vec<u8> {
    proposal_payload_v3_with_chain_id(
        crate::core::nusa_tx::active_chain_id(),
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        block_proposer,
    )
}

/// Proposal payload explicitly bound to `chain_id`.
#[allow(clippy::too_many_arguments)]
pub fn proposal_payload_v3_with_chain_id(
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
    module_state_hash_post: &str,
    valid_round: Option<u64>,
    block_proposer: Option<&str>,
) -> Vec<u8> {
    proposal_payload_v4_with_chain_id(
        chain_id,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        block_proposer,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn proposal_payload_v4_with_chain_id(
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
    module_state_hash_post: &str,
    valid_round: Option<u64>,
    block_proposer: Option<&str>,
    last_commit_signers: &[String],
) -> Vec<u8> {
    if !last_commit_signers.is_empty() {
        let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
        let vr_str = valid_round
            .map(|r| r.to_string())
            .unwrap_or_else(|| "none".to_string());
        let bp_str = block_proposer.unwrap_or("");
        return format!(
            "nusa-bft-proposal:v4\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            chain_id,
            height,
            round,
            prev_hash,
            block_hash,
            timestamp,
            txs.join(","),
            op_ids.join(","),
            module_state_hash_prev,
            module_state_hash_post,
            vr_str,
            bp_str,
            last_commit_signers.join(",")
        )
        .into_bytes();
    }
    if !module_state_hash_post.is_empty() || valid_round.is_some() || block_proposer.is_some() {
        let op_ids: Vec<String> = module_ops.iter().map(|op| op.id()).collect();
        let vr_str = valid_round
            .map(|r| r.to_string())
            .unwrap_or_else(|| "none".to_string());
        let bp_str = block_proposer.unwrap_or("");
        return format!(
            "nusa-bft-proposal:v3\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            chain_id,
            height,
            round,
            prev_hash,
            block_hash,
            timestamp,
            txs.join(","),
            op_ids.join(","),
            module_state_hash_prev,
            module_state_hash_post,
            vr_str,
            bp_str
        )
        .into_bytes();
    }
    if module_ops.is_empty() && module_state_hash_prev.is_empty() {
        return format!(
            "nusa-bft-proposal:v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            chain_id,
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
        "nusa-bft-proposal:v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        chain_id,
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

#[allow(clippy::too_many_arguments)]
pub fn proposal_payload_v5_with_chain_id(
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: &[String],
    module_ops: &[ModuleOp],
    module_state_hash_prev: &str,
    module_state_hash_post: &str,
    valid_round: Option<u64>,
    block_proposer: Option<&str>,
    last_commit_signers: &[String],
    weights_hash: &str,
) -> Vec<u8> {
    let mut payload = proposal_payload_v4_with_chain_id(
        chain_id,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        block_proposer,
        last_commit_signers,
    );
    payload.extend_from_slice(b"\nweights_hash:");
    payload.extend_from_slice(weights_hash.as_bytes());
    payload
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
        None,
        Vec::new(),
        None,
    )
}

/// Phase 5+: sign a proposal committing to prev + post-execution
/// module state hashes plus optional `valid_round` / `polka_votes` / `block_proposer`.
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
    valid_round: Option<u64>,
    polka_votes: Vec<Vote>,
    block_proposer: Option<String>,
) -> Proposal {
    sign_proposal_v3_with_chain_id(
        signing_key,
        crate::core::nusa_tx::active_chain_id(),
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        polka_votes,
        block_proposer,
    )
}

/// Sign a v3 proposal bound explicitly to `chain_id`.
#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_v3_with_chain_id(
    signing_key: &SigningKey,
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
    module_state_hash_post: String,
    valid_round: Option<u64>,
    polka_votes: Vec<Vote>,
    block_proposer: Option<String>,
) -> Proposal {
    sign_proposal_with_commit(
        signing_key,
        chain_id,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        polka_votes,
        block_proposer,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_with_commit(
    signing_key: &SigningKey,
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
    module_state_hash_post: String,
    valid_round: Option<u64>,
    polka_votes: Vec<Vote>,
    block_proposer: Option<String>,
    last_commit_signers: Vec<String>,
) -> Proposal {
    let pubkey = signing_key.verifying_key().to_bytes();
    let payload = proposal_payload_v4_with_chain_id(
        chain_id,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        &txs,
        &module_ops,
        &module_state_hash_prev,
        &module_state_hash_post,
        valid_round,
        block_proposer.as_deref(),
        &last_commit_signers,
    );
    let signature = signing_key.sign(&payload);
    Proposal {
        chain_id,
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
        valid_round,
        polka_votes,
        block_proposer,
        last_commit_signers,
        last_commit_votes: Vec::new(),
        weights_hash: String::new(),
    }
}

/// Sign with weights commitment (payload v5). Same args as
/// sign_proposal_with_commit plus the epoch weights hash.
#[allow(clippy::too_many_arguments)]
pub fn sign_proposal_with_commit_and_weights(
    signing_key: &SigningKey,
    chain_id: u32,
    height: u64,
    round: u64,
    prev_hash: &str,
    block_hash: &str,
    timestamp: i64,
    txs: Vec<String>,
    module_ops: Vec<ModuleOp>,
    module_state_hash_prev: String,
    module_state_hash_post: String,
    valid_round: Option<u64>,
    polka_votes: Vec<Vote>,
    block_proposer: Option<String>,
    last_commit_signers: Vec<String>,
    weights_hash: String,
) -> Proposal {
    let mut proposal = sign_proposal_with_commit(
        signing_key,
        chain_id,
        height,
        round,
        prev_hash,
        block_hash,
        timestamp,
        txs,
        module_ops,
        module_state_hash_prev,
        module_state_hash_post,
        valid_round,
        polka_votes,
        block_proposer,
        last_commit_signers,
    );
    proposal.weights_hash = weights_hash;
    let payload = proposal_payload_v5_with_chain_id(
        proposal.chain_id,
        proposal.height,
        proposal.round,
        &proposal.prev_hash,
        &proposal.block_hash,
        proposal.timestamp,
        &proposal.txs,
        &proposal.module_ops,
        &proposal.module_state_hash_prev,
        &proposal.module_state_hash_post,
        proposal.valid_round,
        proposal.block_proposer.as_deref(),
        &proposal.last_commit_signers,
        &proposal.weights_hash,
    );
    proposal.signature = format!("0x{}", hex::encode(signing_key.sign(&payload).to_bytes()));
    proposal
}

impl Proposal {
    /// Check that the proposer is in `validators`, is the designated proposer
    /// for this height/round, that `pubkey` matches the proposer address, and
    /// that the signature is valid.
    pub fn verify_proposal(&self, validators: &[String]) -> Result<(), String> {
        if !validators.iter().any(|v| v == &self.proposer) {
            return Err(format!("proposer {} not in validator set", self.proposer));
        }
        match proposer_for(validators, self.height, self.round) {
            Some(expected) if expected == self.proposer => {}
            Some(expected) => {
                return Err(format!(
                    "wrong proposer for height {} round {}: expected {}, got {}",
                    self.height, self.round, expected, self.proposer
                ));
            }
            None => return Err("empty validator set".to_string()),
        }
        self.verify_proposal_signature()
    }

    pub fn verify_proposal_weighted(
        &self,
        validators: &[String],
        weights: Option<&ValidatorWeights>,
        suspended: &HashSet<String>,
    ) -> Result<(), String> {
        if !validators.iter().any(|v| v == &self.proposer) {
            return Err(format!("proposer {} not in validator set", self.proposer));
        }
        match proposer_for_weighted(validators, weights, suspended, self.height, self.round) {
            Some(expected) if expected == self.proposer => {}
            Some(expected) => {
                return Err(format!(
                    "wrong proposer for height {} round {}: expected {}, got {}",
                    self.height, self.round, expected, self.proposer
                ))
            }
            None => return Err("empty validator set".to_string()),
        }
        if !self.weights_hash.is_empty() {
            let expected = weights_hash(validators, weights, suspended);
            if self.weights_hash != expected {
                return Err("proposal weights_hash mismatch".to_string());
            }
        }
        self.verify_proposal_signature()
    }

    /// Phase 5: signature + pubkey/address + chain_id binding, no set
    /// membership or designated-proposer check (equivocation
    /// evidence).
    pub fn verify_proposal_signature(&self) -> Result<(), String> {
        let expected_chain = crate::core::nusa_tx::active_chain_id();
        if self.chain_id != expected_chain {
            return Err(format!(
                "proposal chain_id mismatch: expected {}, got {}",
                expected_chain, self.chain_id
            ));
        }
        let pubkey = parse_pubkey(&self.pubkey)?;
        if NusaTxV1::address_from_pubkey(&pubkey) != self.proposer {
            return Err("pubkey does not match proposer address".to_string());
        }
        let signature = parse_signature(&self.signature)?;
        let verifying_key =
            VerifyingKey::from_bytes(&pubkey).map_err(|_| "invalid public key".to_string())?;
        let payload = if self.weights_hash.is_empty() {
            proposal_payload_v4_with_chain_id(
                self.chain_id,
                self.height,
                self.round,
                &self.prev_hash,
                &self.block_hash,
                self.timestamp,
                &self.txs,
                &self.module_ops,
                &self.module_state_hash_prev,
                &self.module_state_hash_post,
                self.valid_round,
                self.block_proposer.as_deref(),
                &self.last_commit_signers,
            )
        } else {
            proposal_payload_v5_with_chain_id(
                self.chain_id,
                self.height,
                self.round,
                &self.prev_hash,
                &self.block_hash,
                self.timestamp,
                &self.txs,
                &self.module_ops,
                &self.module_state_hash_prev,
                &self.module_state_hash_post,
                self.valid_round,
                self.block_proposer.as_deref(),
                &self.last_commit_signers,
                &self.weights_hash,
            )
        };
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
/// quorum (strictly more than two thirds of the validator set).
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
/// total 3 -> 3; total 0 -> 1 (unreachable, no quorum).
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
    // Batch 22: epoch snapshots store capped effective weights
    // (<= 1/3 of total effective), so a whale's stored weight
    // already reflects the cap vote_tally re-enforces.
    let active: Vec<String> = validators
        .iter()
        .filter(|v| !suspended.contains(*v))
        .cloned()
        .collect();
    let mut ws: Vec<u128> = active.iter().map(|v| weights[v]).collect();
    cap_validator_weights(&mut ws);
    for (v, w) in active.iter().zip(ws) {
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
///   quorum is the same strict `floor(2n/3) + 1` count threshold.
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
    vote_tally_certified(
        votes, validators, weights, suspended, phase, height, round, block_hash, None,
    )
}

/// Tally votes, optionally enforcing that every counted vote commits to `expected_state_hash` (`v3` Fast State-Sync binding).
#[allow(clippy::too_many_arguments)]
pub fn vote_tally_certified(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    expected_state_hash: Option<&str>,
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
        // Batch 22: defensive cap — even a pre-batch-22 or corrupt
        // epoch snapshot cannot give one validator >1/3 effective.
        cap_validator_weights(&mut ws);
        let total: u128 = ws.iter().try_fold(0u128, |acc, &x| acc.checked_add(x))?;
        let all_equal = ws.iter().all(|x| Some(x) == ws.first());
        if total == 0 || all_equal {
            None
        } else {
            Some(ws)
        }
    });
    let (weight_of, total_weight, threshold_weight, weighted) = match &weighted_weights {
        Some(ws) => {
            let total: u128 = ws.iter().fold(0u128, |acc, &x| acc.saturating_add(x));
            let map: HashMap<&str, u128> = active
                .iter()
                .map(|v| v.as_str())
                .zip(ws.iter().copied())
                .collect();
            (map, total, weighted_quorum_threshold(total), true)
        }
        None => {
            let map: HashMap<&str, u128> = active.iter().map(|v| (v.as_str(), 1u128)).collect();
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
        if let Some(exp_sh) = expected_state_hash {
            if !exp_sh.is_empty() && vote.state_hash != exp_sh {
                continue;
            }
        }
        // Membership + not suspended (weight_of only holds active set),
        // then signature/pubkey binding.
        let Some(w) = weight_of.get(vote.validator.as_str()) else {
            continue;
        };
        if vote.verify_vote(validators).is_ok() {
            seen.insert(vote.validator.as_str());
            weight = weight.saturating_add(*w);
        }
    }
    VoteTally {
        count: seen.len(),
        weight,
        total_weight,
        threshold_weight,
        weighted,
        // Batch 22: with >1 active validator a quorum always
        // needs at least 2 distinct signers, in every mode.
        quorum_reached: !active.is_empty()
            && weight >= threshold_weight
            && (active.len() == 1 || seen.len() >= 2),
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
    vote_tally(
        votes, validators, weights, suspended, phase, height, round, block_hash,
    )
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
    vote_tally(
        votes, validators, weights, suspended, phase, height, round, block_hash,
    )
    .weight
}

/// Strictly more than 1/3 of `total_weight`: `floor(total / 3) + 1` (Tendermint round-skip rule).
pub fn weighted_one_third_threshold(total_weight: u128) -> u128 {
    (total_weight / 3) + 1
}

/// Check whether `votes` contain valid signatures from strictly > 1/3 active voting power
/// at `(height, round)` (any phase/block_hash). Used to authorize Tendermint round skips.
pub fn has_round_skip_quorum(
    votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    height: u64,
    round: u64,
) -> bool {
    let active: Vec<&String> = validators
        .iter()
        .filter(|v| !suspended.contains(*v))
        .collect();
    if active.is_empty() {
        return false;
    }
    let weighted_weights: Option<Vec<u128>> = weights.and_then(|w| {
        let mut ws = Vec::with_capacity(active.len());
        for v in &active {
            ws.push(*w.get(*v)?);
        }
        // Batch 22: defensive cap — even a pre-batch-22 or corrupt
        // epoch snapshot cannot give one validator >1/3 effective.
        cap_validator_weights(&mut ws);
        let total: u128 = ws.iter().try_fold(0u128, |acc, &x| acc.checked_add(x))?;
        let all_equal = ws.iter().all(|x| Some(x) == ws.first());
        if total == 0 || all_equal {
            None
        } else {
            Some(ws)
        }
    });
    let (weight_of, total_weight) = match &weighted_weights {
        Some(ws) => {
            let total: u128 = ws.iter().fold(0u128, |acc, &x| acc.saturating_add(x));
            let map: HashMap<&str, u128> = active
                .iter()
                .map(|v| v.as_str())
                .zip(ws.iter().copied())
                .collect();
            (map, total)
        }
        None => {
            let map: HashMap<&str, u128> = active.iter().map(|v| (v.as_str(), 1u128)).collect();
            (map, active.len() as u128)
        }
    };
    let mut seen: HashSet<&str> = HashSet::new();
    let mut weight: u128 = 0;
    for vote in votes {
        if vote.height != height || vote.round != round || seen.contains(vote.validator.as_str()) {
            continue;
        }
        let Some(w) = weight_of.get(vote.validator.as_str()) else {
            continue;
        };
        if vote.verify_vote(validators).is_ok() {
            seen.insert(vote.validator.as_str());
            weight = weight.saturating_add(*w);
        }
    }
    weight >= weighted_one_third_threshold(total_weight)
}

/// Strictly verify a polka vote proof attached to a proposal (H1-2 / C1-1):
/// - `block_hash` non-empty
/// - `valid_round < proposal_round`
/// - `polka_votes` non-empty and `<= validators.len()` (no vote-flood DoS)
/// - Every vote is a unique-signer, valid-signature `Prevote` for `(height, valid_round, block_hash)`
/// - Valid prevotes reach +2/3 active stake quorum.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
pub fn verify_polka_votes(
    polka_votes: &[Vote],
    validators: &[String],
    weights: Option<&ValidatorWeights>,
    suspended: &HashSet<String>,
    height: u64,
    proposal_round: u64,
    valid_round: u64,
    block_hash: &str,
    expected_state_hash: Option<&str>,
) -> Result<(), String> {
    if block_hash.is_empty() {
        return Err("polka block_hash cannot be empty".to_string());
    }
    if valid_round >= proposal_round {
        return Err(format!(
            "invalid valid_round {} >= proposal round {}",
            valid_round, proposal_round
        ));
    }
    if polka_votes.is_empty() {
        return Err("polka_votes cannot be empty when valid_round is set".to_string());
    }
    if polka_votes.len() > validators.len() {
        return Err(format!(
            "polka_votes count {} exceeds validator set size {}",
            polka_votes.len(),
            validators.len()
        ));
    }
    let mut seen = HashSet::new();
    for vote in polka_votes {
        if vote.phase != VotePhase::Prevote
            || vote.height != height
            || vote.round != valid_round
            || vote.block_hash != block_hash
        {
            return Err(
                "polka vote does not match (height, valid_round, block_hash, Prevote)".to_string(),
            );
        }
        // Batch 20: polka prevotes must be state-bound like every
        // other quorum tally; a prevote for the same block hash but
        // a different post-state hash must not unlock anyone.
        if let Some(exp) = expected_state_hash {
            if !exp.is_empty() && vote.state_hash != exp {
                return Err(
                    "polka vote state_hash does not match proposal post-state hash".to_string(),
                );
            }
        }
        if !seen.insert(vote.validator.as_str()) {
            return Err(format!(
                "duplicate validator {} in polka_votes",
                vote.validator
            ));
        }
        vote.verify_vote(validators)?;
    }
    if !vote_tally_certified(
        polka_votes,
        validators,
        weights,
        suspended,
        VotePhase::Prevote,
        height,
        valid_round,
        block_hash,
        expected_state_hash,
    )
    .quorum_reached
    {
        return Err("polka_votes do not reach +2/3 prevote quorum".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Tendermint-style BFT Locking & Equivocation Detection
// ---------------------------------------------------------------------

/// Tendermint-style per-height locking state for a validator.
///
/// Once a validator observes a +2/3 prevote quorum (polka) for `block_hash`
/// at round `R` before precommitting, it locks on `(R, block_hash)`. In any
/// later round of the same height, the validator may only prevote
/// `locked_value`, unless it observes a valid +2/3 prevote quorum at a
/// strictly higher round (`valid_round > locked_round`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftLockState {
    pub height: u64,
    pub locked_round: Option<u64>,
    pub locked_value: Option<String>,
    pub valid_round: Option<u64>,
    pub valid_value: Option<String>,
}

impl BftLockState {
    pub fn new(height: u64) -> Self {
        Self {
            height,
            locked_round: None,
            locked_value: None,
            valid_round: None,
            valid_value: None,
        }
    }

    /// Reset lock state when advancing to a new height. Round changes within
    /// the same height must NOT call this so locks persist across rounds.
    pub fn reset_for_height(&mut self, height: u64) {
        if self.height != height {
            self.height = height;
            self.locked_round = None;
            self.locked_value = None;
            self.valid_round = None;
            self.valid_value = None;
        }
    }

    /// Record lock on `(round, block_hash)` upon observing a +2/3 prevote quorum
    /// (polka) prior to sending a precommit.
    pub fn on_prevote_quorum(&mut self, round: u64, block_hash: &str) {
        if block_hash.is_empty() {
            return;
        }
        if self.locked_round.is_none_or(|lr| round >= lr) {
            self.locked_round = Some(round);
            self.locked_value = Some(block_hash.to_string());
        }
        if self.valid_round.is_none_or(|vr| round >= vr) {
            self.valid_round = Some(round);
            self.valid_value = Some(block_hash.to_string());
        }
    }

    /// Attempt to unlock onto `block_hash` using a +2/3 prevote quorum proof
    /// from `polka_round` where `locked_round < polka_round < proposal_round`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_unlock(
        &mut self,
        polka_votes: &[Vote],
        validators: &[String],
        weights: Option<&ValidatorWeights>,
        suspended: &HashSet<String>,
        proposal_round: u64,
        polka_round: u64,
        block_hash: &str,
        expected_state_hash: Option<&str>,
    ) -> bool {
        if let Some(lr) = self.locked_round {
            if polka_round <= lr {
                return false;
            }
        }
        if verify_polka_votes(
            polka_votes,
            validators,
            weights,
            suspended,
            self.height,
            proposal_round,
            polka_round,
            block_hash,
            expected_state_hash,
        )
        .is_err()
        {
            return false;
        }
        if self.valid_round.is_none_or(|vr| polka_round >= vr) {
            self.valid_round = Some(polka_round);
            self.valid_value = Some(block_hash.to_string());
        }
        true
    }

    /// Whether the validator is permitted to prevote `block_hash` in the
    /// current round under Tendermint locking rules.
    pub fn can_prevote(&self, block_hash: &str) -> bool {
        let (Some(locked_round), Some(locked_value)) = (self.locked_round, &self.locked_value)
        else {
            return true;
        };
        if locked_value == block_hash {
            return true;
        }
        matches!(
            (self.valid_round, &self.valid_value),
            (Some(vr), Some(vv)) if vr > locked_round && vv == block_hash
        )
    }
}

/// Cryptographic proof of double-voting (two conflicting signed votes for the
/// same `(height, round, phase)` by the same validator).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EquivocationEvidence {
    pub validator: String,
    pub height: u64,
    pub round: u64,
    pub phase: VotePhase,
    pub vote_a: Vote,
    pub vote_b: Vote,
    pub evidence_hash: String,
}

impl EquivocationEvidence {
    /// Format as a `POST /validator/slash` JSON request body compatible with
    /// `module_log::execute_validator_op`.
    pub fn to_slash_body(&self, reporter: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({
            "validator": self.validator,
            "evidence": {
                "a": self.vote_a,
                "b": self.vote_b,
            }
        });
        if let Some(rep) = reporter.filter(|r| !r.is_empty()) {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("reporter".to_string(), serde_json::json!(rep));
            }
        }
        body
    }
}

/// Outcome of recording a verified vote in [`VoteTracker`].
#[derive(Clone, Debug)]
pub enum VoteRecordOutcome {
    Accepted,
    Duplicate,
    Equivocation(EquivocationEvidence),
}

/// Tracks received votes per `(height, round, phase, validator)` to reject
/// double-votes and emit slashable [`EquivocationEvidence`].
#[derive(Clone, Debug, Default)]
pub struct VoteTracker {
    seen: HashMap<(u64, u64, VotePhase, String), Vote>,
    detected_evidence: HashMap<String, EquivocationEvidence>,
}

impl VoteTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify `vote` and record it. A second vote for the same
    /// `(height, round, phase, validator)` with a different `block_hash` is
    /// rejected and returns [`VoteRecordOutcome::Equivocation`].
    pub fn record_vote(
        &mut self,
        vote: &Vote,
        validators: &[String],
    ) -> Result<VoteRecordOutcome, String> {
        vote.verify_vote(validators)?;
        let key = (vote.height, vote.round, vote.phase, vote.validator.clone());
        match self.seen.get(&key) {
            None => {
                self.seen.insert(key, vote.clone());
                Ok(VoteRecordOutcome::Accepted)
            }
            Some(existing) if existing.block_hash == vote.block_hash => {
                Ok(VoteRecordOutcome::Duplicate)
            }
            Some(existing) => {
                let evidence_hash = check_equivocation(
                    &vote.validator,
                    &EvidenceMessage::Vote(existing.clone()),
                    &EvidenceMessage::Vote(vote.clone()),
                )?;
                let evidence = EquivocationEvidence {
                    validator: vote.validator.clone(),
                    height: vote.height,
                    round: vote.round,
                    phase: vote.phase,
                    vote_a: existing.clone(),
                    vote_b: vote.clone(),
                    evidence_hash: evidence_hash.clone(),
                };
                self.detected_evidence
                    .entry(evidence_hash)
                    .or_insert_with(|| evidence.clone());
                Ok(VoteRecordOutcome::Equivocation(evidence))
            }
        }
    }

    /// Prune recorded votes strictly below `min_height` to bound memory usage.
    pub fn prune_below_height(&mut self, min_height: u64) {
        self.seen.retain(|(h, _, _, _), _| *h >= min_height);
    }

    pub fn equivocations(&self) -> Vec<EquivocationEvidence> {
        self.detected_evidence.values().cloned().collect()
    }

    pub fn equivocation_count(&self) -> usize {
        self.detected_evidence.len()
    }

    pub fn has_equivocated(
        &self,
        height: u64,
        round: u64,
        phase: VotePhase,
        validator: &str,
    ) -> bool {
        self.detected_evidence.values().any(|ev| {
            ev.height == height
                && ev.round == round
                && ev.phase == phase
                && ev.validator == validator
        })
    }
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
        assert_eq!(quorum(3), 3);
        assert_eq!(quorum(4), 3);
        assert_eq!(quorum(5), 4);
        assert_eq!(quorum(6), 5);
        assert_eq!(quorum(7), 5);
        assert_eq!(quorum(10), 7);
        assert_eq!(
            quorum(usize::MAX) as u128,
            weighted_quorum_threshold(usize::MAX as u128)
        );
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
            format!(
                "nusa-bft-vote:v2\n{}\nprevote\n10\n0\nabc123",
                crate::core::nusa_tx::NUSA_CHAIN_ID
            )
            .into_bytes()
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
    fn has_quorum_requires_strict_two_thirds() {
        let v = validators3();
        let one = vec![sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123")];
        assert!(!has_quorum(&one, &v, VotePhase::Precommit, 10, 0, "abc123"));

        let two = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        assert!(!has_quorum(&two, &v, VotePhase::Precommit, 10, 0, "abc123"));
        let mut three = two;
        three.push(sign_vote(&key(3), VotePhase::Precommit, 10, 0, "abc123"));
        assert!(has_quorum(
            &three,
            &v,
            VotePhase::Precommit,
            10,
            0,
            "abc123"
        ));
        // Precommit quorum does not imply prevote quorum.
        assert!(!has_quorum(&three, &v, VotePhase::Prevote, 10, 0, "abc123"));

        let six: Vec<String> = (1..=6).map(addr).collect();
        let votes: Vec<Vote> = (1..=5)
            .map(|seed| sign_vote(&key(seed), VotePhase::Precommit, 10, 0, "abc123"))
            .collect();
        assert!(!has_quorum(
            &votes[..4],
            &six,
            VotePhase::Precommit,
            10,
            0,
            "abc123"
        ));
        assert!(has_quorum(
            &votes,
            &six,
            VotePhase::Precommit,
            10,
            0,
            "abc123"
        ));
    }
    #[test]
    fn proposal_v3_post_state_hash_and_valid_round_bound_in_signature() {
        let v = validators3();
        let proposal = sign_proposal_v3(
            &key(1),
            0,
            1,
            "prevhash",
            "blockhash",
            1_700_000_000,
            vec![],
            vec![],
            "0xprevstate".to_string(),
            "0xpoststate".to_string(),
            Some(0),
            vec![],
            Some(v[0].clone()),
        );
        // Round 1 at height 0 expects v[1], so check verify_proposal_signature directly,
        // and verify proposer rotation when signer is v[1].
        assert_eq!(proposal.verify_proposal_signature(), Ok(()));
        // Tampering valid_round, block_proposer, or post-state hash breaks signature.
        let mut tampered_vr = proposal.clone();
        tampered_vr.valid_round = Some(99);
        assert!(tampered_vr.verify_proposal_signature().is_err());
        let mut tampered_bp = proposal.clone();
        tampered_bp.block_proposer = Some(v[2].clone());
        assert!(tampered_bp.verify_proposal_signature().is_err());

        let proposal_r0 = sign_proposal_v3(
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
            None,
            vec![],
            None,
        );
        assert_eq!(proposal_r0.verify_proposal(&v), Ok(()));
        let mut tampered = proposal_r0.clone();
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
        let p1 =
            EvidenceMessage::Proposal(sign_proposal(&key(1), 10, 0, "prev", "hashA", 5, vec![]));
        let p2 =
            EvidenceMessage::Proposal(sign_proposal(&key(1), 10, 0, "prev", "hashB", 5, vec![]));
        assert!(check_equivocation(&accused, &p1, &p2).is_ok());
    }

    #[test]
    fn weighted_quorum_unequal_stakes() {
        assert_eq!(weighted_quorum_threshold(100), 67);
        assert_eq!(weighted_quorum_threshold(3), 3);
        assert_eq!(weighted_quorum_threshold(0), 1);
        // Batch 22: 4 validators, whale 60 of 100. The 1/3
        // effective cap clamps the whale to 20 (total effective
        // 60, threshold 41): whale alone and whale+one small
        // cannot finalize; whale+two small can.
        let v = vec![addr(1), addr(2), addr(3), addr(4)];
        let weights: ValidatorWeights = [
            (v[0].clone(), 60),
            (v[1].clone(), 20),
            (v[2].clone(), 10),
            (v[3].clone(), 10),
        ]
        .into_iter()
        .collect();
        let none_suspended = HashSet::new();
        let vote = |seed: u8, phase: VotePhase| sign_vote(&key(seed), phase, 10, 0, "abc123");
        let minority = vec![vote(2, VotePhase::Precommit), vote(3, VotePhase::Precommit)];
        let tally = vote_tally(
            &minority,
            &v,
            Some(&weights),
            &none_suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123",
        );
        assert!(tally.weighted);
        assert_eq!(
            (
                tally.count,
                tally.weight,
                tally.total_weight,
                tally.threshold_weight
            ),
            (2, 30, 60, 41)
        );
        assert!(!tally.quorum_reached);
        // Whale alone (capped 20) cannot finalize.
        assert!(!has_weighted_quorum(
            &[vote(1, VotePhase::Precommit)],
            &v,
            Some(&weights),
            &none_suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123"
        ));
        // Whale + two small = 20+20+10 = 50 >= 41: finalizes.
        for phase in [VotePhase::Prevote, VotePhase::Precommit] {
            let trio = vec![vote(1, phase), vote(2, phase), vote(3, phase)];
            assert!(has_weighted_quorum(
                &trio,
                &v,
                Some(&weights),
                &none_suspended,
                phase,
                10,
                0,
                "abc123"
            ));
            assert_eq!(
                count_valid_vote_weight(
                    &trio,
                    &v,
                    Some(&weights),
                    &none_suspended,
                    phase,
                    10,
                    0,
                    "abc123"
                ),
                50
            );
        }
        // Duplicate whale vote does not double-count weight.
        let dup = vec![vote(1, VotePhase::Precommit), vote(1, VotePhase::Precommit)];
        assert_eq!(
            count_valid_vote_weight(
                &dup,
                &v,
                Some(&weights),
                &none_suspended,
                VotePhase::Precommit,
                10,
                0,
                "abc123"
            ),
            20
        );
    }

    #[test]
    fn batch22_weight_cap_single_validator_never_finalizes_alone() {
        // Extreme concentration: 99/1/1 collapses to equal
        // effective weights; the whale alone is 1 of 3 by count.
        let v = validators3();
        let weights: ValidatorWeights = [(v[0].clone(), 99), (v[1].clone(), 1), (v[2].clone(), 1)]
            .into_iter()
            .collect();
        let none_suspended = HashSet::new();
        let whale = vec![sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123")];
        let tally = vote_tally(
            &whale,
            &v,
            Some(&weights),
            &none_suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123",
        );
        assert!(!tally.quorum_reached);
        assert_eq!(tally.count, 1);
        // Two validators: both capped to the smaller weight,
        // quorum needs both signers.
        let v2 = vec![addr(1), addr(2)];
        let w2: ValidatorWeights = [(v2[0].clone(), 1_000), (v2[1].clone(), 1)]
            .into_iter()
            .collect();
        let tally = vote_tally(
            &whale,
            &v2,
            Some(&w2),
            &none_suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123",
        );
        assert!(!tally.quorum_reached);
        let both = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        assert!(
            vote_tally(
                &both,
                &v2,
                Some(&w2),
                &none_suspended,
                VotePhase::Precommit,
                10,
                0,
                "abc123"
            )
            .quorum_reached
        );
        // Cap fixed point: every effective weight <= total/3.
        let mut ws = vec![1_000_000u128, 5, 7, 11, 13];
        cap_validator_weights(&mut ws);
        let total: u128 = ws.iter().sum();
        assert!(
            ws.iter().all(|w| w * 3 <= total),
            "{:?} total {}",
            ws,
            total
        );
        // Single validator set is untouched (bootstrap of 1).
        let mut one = vec![42u128];
        cap_validator_weights(&mut one);
        assert_eq!(one, vec![42]);
    }

    #[test]
    fn weighted_quorum_suspended_weight_excluded() {
        let v = validators3();
        // Whale (60) suspended: total active = 40, threshold = 27, so
        // the two 20s finalize without it and its vote adds nothing.
        let (weights, suspended) = weights_from_stakes(
            &v,
            &[
                (v[0].clone(), 60, true),
                (v[1].clone(), 20, false),
                (v[2].clone(), 20, false),
            ],
            1,
        );
        assert!(suspended.contains(&v[0]));
        assert!(!weights.contains_key(&v[0]));
        let votes = vec![
            sign_vote(&key(1), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(2), VotePhase::Precommit, 10, 0, "abc123"),
            sign_vote(&key(3), VotePhase::Precommit, 10, 0, "abc123"),
        ];
        let tally = vote_tally(
            &votes,
            &v,
            Some(&weights),
            &suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123",
        );
        // Remaining weights are equal (20/20) -> equal-weight fallback
        // over the 2 active validators: quorum(2) = 2, reached.
        assert_eq!(tally.count, 2);
        assert!(tally.quorum_reached);
        // Suspended whale + one small validator is NOT a quorum.
        let tally = vote_tally(
            &votes[..2],
            &v,
            Some(&weights),
            &suspended,
            VotePhase::Precommit,
            10,
            0,
            "abc123",
        );
        assert_eq!(tally.count, 1);
        assert!(!tally.quorum_reached);
    }

    #[test]
    fn weighted_quorum_equal_weight_fallback() {
        let v = validators3();
        let none_suspended = HashSet::new();
        let votes: Vec<Vote> = (1..=3)
            .map(|seed| sign_vote(&key(seed), VotePhase::Precommit, 10, 0, "abc123"))
            .collect();
        let equal: ValidatorWeights = v.iter().map(|a| (a.clone(), 50)).collect();
        let partial: ValidatorWeights = [(v[0].clone(), 60), (v[1].clone(), 20)]
            .into_iter()
            .collect();
        let zero: ValidatorWeights = v.iter().map(|a| (a.clone(), 0)).collect();
        let (static_weights, suspended) = weights_from_stakes(&v, &[], 1_000_000_000_000);
        assert!(suspended.is_empty());
        for weights in [
            None,
            Some(&equal),
            Some(&partial),
            Some(&zero),
            Some(&static_weights),
        ] {
            let tally = vote_tally(
                &votes[..2],
                &v,
                weights,
                &none_suspended,
                VotePhase::Precommit,
                10,
                0,
                "abc123",
            );
            assert!(!tally.weighted && !tally.quorum_reached);
            let tally = vote_tally(
                &votes,
                &v,
                weights,
                &none_suspended,
                VotePhase::Precommit,
                10,
                0,
                "abc123",
            );
            assert!(!tally.weighted && tally.quorum_reached);
        }
    }

    #[test]
    fn byzantine_locked_validator_rejects_conflicting_block_without_unlock_quorum() {
        // 4 validators => quorum = 3.
        let v = vec![addr(1), addr(2), addr(3), addr(4)];
        let none_suspended = HashSet::new();
        let mut lock = BftLockState::new(10);

        // Unlocked initially: can prevote any block.
        assert!(lock.can_prevote("block_A"));
        assert!(lock.can_prevote("block_B"));

        // Height 10, round 0: validator observes a +2/3 prevote quorum (3/4) for block_A
        // and locks on (0, "block_A") before precommitting.
        let r0_prevotes = vec![
            sign_vote(&key(1), VotePhase::Prevote, 10, 0, "block_A"),
            sign_vote(&key(2), VotePhase::Prevote, 10, 0, "block_A"),
            sign_vote(&key(3), VotePhase::Prevote, 10, 0, "block_A"),
        ];
        assert!(has_weighted_quorum(
            &r0_prevotes,
            &v,
            None,
            &none_suspended,
            VotePhase::Prevote,
            10,
            0,
            "block_A"
        ));
        lock.on_prevote_quorum(0, "block_A");
        assert_eq!(lock.locked_round, Some(0));
        assert_eq!(lock.locked_value.as_deref(), Some("block_A"));

        // Round 1 (same height): Byzantine proposer proposes conflicting block_B
        // without a valid unlock polka -> locked validator MUST refuse block_B.
        assert!(!lock.can_prevote("block_B"));
        assert!(lock.can_prevote("block_A"));

        // Insufficient polka (only 2/4 prevotes for block_B in round 1) must NOT unlock.
        let insufficient_polka = vec![
            sign_vote(&key(2), VotePhase::Prevote, 10, 1, "block_B"),
            sign_vote(&key(3), VotePhase::Prevote, 10, 1, "block_B"),
        ];
        assert!(!lock.try_unlock(
            &insufficient_polka,
            &v,
            None,
            &none_suspended,
            2,
            1,
            "block_B",
            None
        ));
        assert!(!lock.can_prevote("block_B"));

        // A polka at round 0 (not strictly greater than locked_round = 0) must NOT unlock.
        let same_round_polka = vec![
            sign_vote(&key(1), VotePhase::Prevote, 10, 0, "block_B"),
            sign_vote(&key(2), VotePhase::Prevote, 10, 0, "block_B"),
            sign_vote(&key(3), VotePhase::Prevote, 10, 0, "block_B"),
        ];
        assert!(!lock.try_unlock(
            &same_round_polka,
            &v,
            None,
            &none_suspended,
            2,
            0,
            "block_B",
            None
        ));
        assert!(!lock.can_prevote("block_B"));

        // Valid +2/3 polka (3/4 prevotes) for block_B at valid_round = 1 MUST reject vr >= proposal_round.
        let valid_polka = vec![
            sign_vote(&key(2), VotePhase::Prevote, 10, 1, "block_B"),
            sign_vote(&key(3), VotePhase::Prevote, 10, 1, "block_B"),
            sign_vote(&key(4), VotePhase::Prevote, 10, 1, "block_B"),
        ];
        assert!(!lock.try_unlock(
            &valid_polka,
            &v,
            None,
            &none_suspended,
            1,
            1,
            "block_B",
            None
        ));

        // Oversized polka (> active_validators.len()) must be rejected.
        let mut oversized_polka = valid_polka.clone();
        oversized_polka.push(sign_vote(&key(1), VotePhase::Prevote, 10, 1, "block_B"));
        oversized_polka.push(sign_vote(&key(1), VotePhase::Prevote, 10, 1, "block_B"));
        assert!(!lock.try_unlock(
            &oversized_polka,
            &v,
            None,
            &none_suspended,
            2,
            1,
            "block_B",
            None
        ));

        // Valid +2/3 polka (3/4 prevotes) for block_B at valid_round = 1 < proposal_round = 2 unlocks.
        assert!(lock.try_unlock(
            &valid_polka,
            &v,
            None,
            &none_suspended,
            2,
            1,
            "block_B",
            None
        ));
        assert_eq!(lock.valid_round, Some(1));
        assert_eq!(lock.valid_value.as_deref(), Some("block_B"));
        assert!(lock.can_prevote("block_B"));

        // Advancing to height 11 clears the lock.
        lock.reset_for_height(11);
        assert_eq!(lock.height, 11);
        assert_eq!(lock.locked_round, None);
        assert_eq!(lock.locked_value, None);
    }

    #[test]
    fn byzantine_double_precommit_detected_and_rejected() {
        let v = validators3();
        let mut tracker = VoteTracker::new();

        // Byzantine validator v[0] sends first precommit for block_A at (h=10, r=1).
        let precommit_a = sign_vote(&key(1), VotePhase::Precommit, 10, 1, "block_A");
        match tracker.record_vote(&precommit_a, &v).unwrap() {
            VoteRecordOutcome::Accepted => {}
            other => panic!("expected Accepted, got {:?}", other),
        }

        // Exact duplicate of the same precommit is harmlessly ignored.
        match tracker.record_vote(&precommit_a, &v).unwrap() {
            VoteRecordOutcome::Duplicate => {}
            other => panic!("expected Duplicate, got {:?}", other),
        }

        // Byzantine validator v[0] sends conflicting precommit for block_B at (h=10, r=1).
        let precommit_b = sign_vote(&key(1), VotePhase::Precommit, 10, 1, "block_B");
        let evidence = match tracker.record_vote(&precommit_b, &v).unwrap() {
            VoteRecordOutcome::Equivocation(ev) => ev,
            other => panic!("expected Equivocation, got {:?}", other),
        };

        assert_eq!(evidence.validator, v[0]);
        assert_eq!(evidence.height, 10);
        assert_eq!(evidence.round, 1);
        assert_eq!(evidence.phase, VotePhase::Precommit);
        assert_eq!(evidence.vote_a.block_hash, "block_A");
        assert_eq!(evidence.vote_b.block_hash, "block_B");
        assert!(tracker.has_equivocated(10, 1, VotePhase::Precommit, &v[0]));
        assert_eq!(tracker.equivocation_count(), 1);

        // Cryptographic check matches `check_equivocation` and formats valid slash payload.
        let expected_hash = check_equivocation(
            &v[0],
            &EvidenceMessage::Vote(evidence.vote_a.clone()),
            &EvidenceMessage::Vote(evidence.vote_b.clone()),
        )
        .unwrap();
        assert_eq!(evidence.evidence_hash, expected_hash);

        let slash_body = evidence.to_slash_body(Some(&v[1]));
        assert_eq!(slash_body["validator"], v[0]);
        assert_eq!(slash_body["reporter"], v[1]);
        assert_eq!(slash_body["evidence"]["a"]["block_hash"], "block_A");
        assert_eq!(slash_body["evidence"]["b"]["block_hash"], "block_B");

        // Different phase (Prevote) for the same (height, round) is NOT equivocation,
        // while a conflicting Prevote in the same (height, round) IS caught too.
        let prevote_a = sign_vote(&key(1), VotePhase::Prevote, 10, 1, "block_A");
        assert!(matches!(
            tracker.record_vote(&prevote_a, &v).unwrap(),
            VoteRecordOutcome::Accepted
        ));
        let prevote_c = sign_vote(&key(1), VotePhase::Prevote, 10, 1, "block_C");
        assert!(matches!(
            tracker.record_vote(&prevote_c, &v).unwrap(),
            VoteRecordOutcome::Equivocation(_)
        ));
        assert_eq!(tracker.equivocation_count(), 2);
    }

    #[test]
    fn round_skip_quorum_requires_more_than_one_third_weight() {
        let v = vec![addr(1), addr(2), addr(3), addr(4)];
        let none_suspended = HashSet::new();
        let weights: ValidatorWeights = [
            (v[0].clone(), 30),
            (v[1].clone(), 30),
            (v[2].clone(), 30),
            (v[3].clone(), 10),
        ]
        .into_iter()
        .collect();
        // total = 100, floor(100/3) + 1 = 34.
        assert_eq!(weighted_one_third_threshold(100), 34);
        // Single 30-weight validator (< 34) cannot force round skip.
        let one = vec![sign_vote(&key(1), VotePhase::Prevote, 10, 5, "h")];
        assert!(!has_round_skip_quorum(
            &one,
            &v,
            Some(&weights),
            &none_suspended,
            10,
            5
        ));
        // 30 + 10 = 40 (>= 34) reaches > 1/3 round-skip threshold.
        let two = vec![
            sign_vote(&key(1), VotePhase::Prevote, 10, 5, "h"),
            sign_vote(&key(4), VotePhase::Precommit, 10, 5, "h2"),
        ];
        assert!(has_round_skip_quorum(
            &two,
            &v,
            Some(&weights),
            &none_suspended,
            10,
            5
        ));
    }

    #[test]
    fn cross_chain_vote_and_proposal_replay_rejected() {
        let foreign_chain = crate::core::nusa_tx::NUSA_CHAIN_ID + 1;
        let v = validators3();
        let foreign_vote =
            sign_vote_with_chain_id(&key(1), foreign_chain, VotePhase::Prevote, 10, 0, "abc");
        let err = foreign_vote.verify_vote(&v).unwrap_err();
        assert!(err.contains("chain_id mismatch"), "unexpected err: {err}");

        let foreign_prop = sign_proposal_v3_with_chain_id(
            &key(1),
            foreign_chain,
            0,
            0,
            "prev",
            "blk",
            1_700_000_000,
            vec![],
            vec![],
            "0xprev".to_string(),
            "0xpost".to_string(),
            None,
            vec![],
            None,
        );
        let err_prop = foreign_prop.verify_proposal(&v).unwrap_err();
        assert!(
            err_prop.contains("chain_id mismatch"),
            "unexpected err: {err_prop}"
        );
    }

    #[test]
    fn weighted_proposer_proportional_to_stake() {
        // Batch 22: 4 validators (a 3-set distribution collapses
        // toward equal under the 1/3 effective cap); 30/30/20/20
        // is under the cap and stays proportional.
        let v = vec![addr(1), addr(2), addr(3), addr(4)];
        let weights: ValidatorWeights = [
            (v[0].clone(), 30),
            (v[1].clone(), 30),
            (v[2].clone(), 20),
            (v[3].clone(), 20),
        ]
        .into_iter()
        .collect();
        let none_suspended = HashSet::new();
        // Deterministic: same inputs, same proposer.
        assert_eq!(
            proposer_for_weighted(&v, Some(&weights), &none_suspended, 42, 0),
            proposer_for_weighted(&v, Some(&weights), &none_suspended, 42, 0)
        );
        // Over a full permille cycle (1000 heights) selection counts
        // are exactly proportional: 300/300/200/200.
        let mut counts = [0usize; 4];
        for height in 0..1000u64 {
            let p = proposer_for_weighted(&v, Some(&weights), &none_suspended, height, 0).unwrap();
            counts[v.iter().position(|x| x == &p).unwrap()] += 1;
        }
        assert_eq!(counts, [300, 300, 200, 200]);
        // Round change advances the schedule (view change moves on).
        let r0 = proposer_for_weighted(&v, Some(&weights), &none_suspended, 7, 0);
        let r1 = proposer_for_weighted(&v, Some(&weights), &none_suspended, 7, 1);
        assert_eq!(
            r1,
            proposer_for_weighted(&v, Some(&weights), &none_suspended, 8, 0)
        );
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
        let zw: ValidatorWeights = [
            (v[0].clone(), 90),
            (v[1].clone(), 10),
            (v[2].clone(), 0),
            (v[3].clone(), 10),
        ]
        .into_iter()
        .collect();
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
        // Batch 22: 4 validators so distributions differ after
        // the 1/3 effective cap (3-set 60/20/20 vs 20/60/20 both
        // collapse to equal effective weights).
        let v = vec![addr(1), addr(2), addr(3), addr(4)];
        let none_suspended = HashSet::new();
        let w1: ValidatorWeights = [
            (v[0].clone(), 30),
            (v[1].clone(), 30),
            (v[2].clone(), 20),
            (v[3].clone(), 20),
        ]
        .into_iter()
        .collect();
        let w2: ValidatorWeights = [
            (v[0].clone(), 20),
            (v[1].clone(), 30),
            (v[2].clone(), 30),
            (v[3].clone(), 20),
        ]
        .into_iter()
        .collect();
        assert_ne!(
            weights_hash(&v, Some(&w1), &none_suspended),
            weights_hash(&v, Some(&w2), &none_suspended)
        );
        // Equal weights hash the same as absent weights (epoch 0).
        let equal: ValidatorWeights = v.iter().map(|a| (a.clone(), 7)).collect();
        assert_eq!(
            weights_hash(&v, Some(&equal), &none_suspended),
            weights_hash(&v, None, &none_suspended)
        );
        // Suspension changes the commitment.
        let suspended: HashSet<String> = [v[2].clone()].into_iter().collect();
        assert_ne!(
            weights_hash(&v, Some(&w1), &none_suspended),
            weights_hash(&v, Some(&w1), &suspended)
        );
    }
}
