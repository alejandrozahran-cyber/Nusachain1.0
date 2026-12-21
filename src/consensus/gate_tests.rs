//! Batch 12 part A: proof harness for Zahran's publication gates 1 and 2.
//!
//! Gate 1: "10 independent validators produce identical state root."
//! Gate 2: "network stays safe with some validators offline/equivocating."
//!
//! What is REAL here (no mocking of the paths under test):
//! - 10 distinct Ed25519 validator keys/addresses, real signed proposals
//!   (`sign_proposal_with_commit` / `Proposal::verify_proposal`), real
//!   signed prevotes/precommits bound to the post-execution state hash
//!   (v3 votes), real quorum tallying (`vote_tally_certified`,
//!   `has_quorum`), real equivocation detection (`VoteTracker`,
//!   `check_equivocation`), real Tendermint locking (`BftLockState`).
//! - Each validator replica owns an independent in-memory `WorldState`
//!   (same account/block/tx semantics as the Postgres backend, genesis
//!   block included) and its own `P2pNode`. Every replica independently
//!   speculatively executes each block's real signed native txs and
//!   signed `validator/stake` module ops (`speculative_execute_with_context`,
//!   the exact function `on_proposal` uses before prevoting) and only
//!   prevotes when its computed post-state hash equals the hash committed
//!   in the proposal signature. Finalization goes through the real
//!   `P2pNode::apply_block_payload(require_quorum = true)`, which
//!   re-verifies the precommit quorum, recomputes the block hash,
//!   re-executes, and rolls back on post-state-hash mismatch.
//! - The "state root" compared across replicas is
//!   `WorldState::module_state_hash()` — the hash actually committed in
//!   proposals, v3 votes, and the block hash. `Block::state_root`
//!   mirrors that post-execution hash (set in
//!   `Block::set_module_state_hashes`); legacy payloads without module
//!   state hashes keep the `"0x0"` placeholder.
//!
//! Honest limits (in-process simulation, not a network proof):
//! - All replicas live in one process on one machine. This proves
//!   deterministic execution + quorum/locking arithmetic under the
//!   modeled delivery orders; it does NOT prove anything about real
//!   P2P gossip, TCP partitions, clock skew between machines, Postgres
//!   persistence, crash recovery, or independent implementations.
//!   Those need the multi-machine testnet (decision-gated, not done here).
//! - Vote/proposal delivery is simulated by handing signed messages to
//!   each replica's tracker/tally in deterministic shuffled orders
//!   (with duplicates). Block delivery order cannot be shuffled across
//!   heights — the protocol requires sequential heights — so the
//!   catch-up test asserts out-of-order blocks are rejected and then
//!   applied in order.
//! - The in-memory backend's `module_state_hash` hardcodes an empty
//!   governance component (the Postgres backend queries real governance
//!   rows). No governance ops are used here, so this does not affect
//!   these tests, but a governance-op determinism proof needs Postgres.
//! - Epoch is kept at epoch 0 (equal-weight quorum `ceil(2n/3) = 7` of
//!   10) for the execution tests; stake-weighted safety is proven at
//!   the tally level in `gate2_weighted_*`, not through epoch rotation.
//! - Safety boundary is exact, not padded: with n = 10, f = 3 Byzantine
//!   is safe and f = 4 can finalize conflicting blocks. The f = 4 case
//!   is asserted as a known boundary, not hidden. Likewise 3 offline
//!   keeps liveness, 4 offline halts finalization (safety preserved,
//!   liveness lost) — that is the honest Tendermint tradeoff.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;

use crate::consensus::bft::{
    check_equivocation, has_quorum, proposer_for, quorum, sign_proposal_v3,
    sign_proposal_with_commit, sign_vote_v3_with_chain_id, sign_vote_with_state_hash, vote_tally,
    vote_tally_certified, weighted_quorum_threshold, BftLockState, EvidenceMessage, Proposal,
    ValidatorWeights, Vote, VotePhase, VoteRecordOutcome, VoteTracker,
};
use crate::consensus::p2p::{
    BlockPayload, ConsensusConfig, P2pNode, DEFAULT_MAX_ACTIVE_VALIDATORS, MAX_P2P_PEERS,
    MAX_P2P_PEERS_PER_IP,
};
use crate::core::auth;
use crate::core::module_log::{execution_guard, speculative_execute_with_context, ModuleOp};
use crate::core::nusa_tx::{active_chain_id, sign_nusa_tx};
use crate::core::{Block, Mempool, NusaTxV1, WorldState};

const N: usize = 10;
/// ceil(2*10/3) = 7. f = 3 Byzantine/offline tolerated, f = 4 is not.
const QUORUM: usize = 7;
const USER_SEEDS: [u8; 3] = [101, 102, 103];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn addr(seed: u8) -> String {
    NusaTxV1::address_from_pubkey(&key(seed).verifying_key().to_bytes())
}

/// Validator seeds 1..=10, in protocol order (proposer rotation is
/// index-based, so every replica must agree on this ordering).
fn validator_addrs() -> Vec<String> {
    (1..=N as u8).map(addr).collect()
}

fn all_indices() -> Vec<usize> {
    (0..N).collect()
}

/// Deterministic Fisher-Yates shuffle (LCG) so delivery orders differ
/// per replica/height but the test is reproducible.
fn shuffled<T: Clone>(items: &[T], seed: u64) -> Vec<T> {
    let mut out: Vec<T> = items.to_vec();
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    for i in (1..out.len()).rev() {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = ((state >> 33) as usize) % (i + 1);
        out.swap(i, j);
    }
    out
}

/// One independent validator replica: own key, own state, own node,
/// own lock state and vote tracker. Nothing is shared between replicas
/// except the (immutable) validator-set ordering and the signed
/// messages handed to them — mirroring separate machines as closely as
/// one process allows.
struct Replica {
    idx: usize,
    signing_key: SigningKey,
    address: String,
    state: Arc<WorldState>,
    node: P2pNode,
    lock: BftLockState,
    tracker: VoteTracker,
}

fn make_replica(idx: usize, validators: &[String]) -> Replica {
    let signing_key = key(idx as u8 + 1);
    let state = Arc::new(WorldState::new_in_memory());
    let node = P2pNode::new(
        ConsensusConfig {
            validators: validators.to_vec(),
            signing_key: Some(key(idx as u8 + 1)),
            listen: None,
            peers: Vec::new(),
            seed_peers: Vec::new(),
            private_peers: Vec::new(),
            sentry_mode: false,
            private_peers_only: false,
            advertise_addr: None,
            max_active_validators: DEFAULT_MAX_ACTIVE_VALIDATORS,
            node_id: format!("gate-val-{}", idx),
            round_timeout: Duration::from_secs(60),
            auth_window_secs: 300,
            // Stay in epoch 0 for these heights: equal-weight quorum.
            epoch_blocks: 1_000,
            min_validator_stake: 1_000,
            tamper_post_state_hash: false,
            max_peers: MAX_P2P_PEERS,
            max_peers_per_ip: MAX_P2P_PEERS_PER_IP,
        },
        state.clone(),
        Arc::new(Mempool::new(100)),
    );
    Replica {
        idx,
        address: addr(idx as u8 + 1),
        signing_key,
        state,
        node,
        lock: BftLockState::new(0),
        tracker: VoteTracker::new(),
    }
}

fn make_replicas() -> (Vec<String>, Vec<Replica>) {
    let validators = validator_addrs();
    let replicas = (0..N).map(|i| make_replica(i, &validators)).collect();
    (validators, replicas)
}

/// Identical genesis allocation on every replica, inserted in a
/// different (shuffled) order per replica: account insertion order
/// must not affect the state hash.
async fn fund_genesis(replicas: &[Replica], validators: &[String]) {
    let mut allocations: Vec<(String, u128)> = validators
        .iter()
        .map(|v| (v.clone(), 2_000_000_000_000u128))
        .collect();
    for seed in USER_SEEDS {
        allocations.push((addr(seed), 1_000_000_000_000u128));
    }
    for replica in replicas {
        for (address, balance) in shuffled(&allocations, 0x6E1E + replica.idx as u64) {
            replica.state.create_account(address, balance).await;
        }
    }
}

async fn state_hash(replica: &Replica) -> String {
    replica.state.module_state_hash().await.unwrap()
}

async fn assert_all_same_state(replicas: &[Replica], expected_height: u64) -> String {
    let mut hashes = Vec::new();
    for replica in replicas {
        let tip = replica.state.latest_block().await.unwrap();
        assert_eq!(
            tip.height, expected_height as u128,
            "replica {} tip height",
            replica.idx
        );
        hashes.push(state_hash(replica).await);
    }
    assert!(
        hashes.iter().all(|h| h == &hashes[0]),
        "state hashes diverged at height {}: {:?}",
        expected_height,
        hashes
    );
    hashes[0].clone()
}

/// Signed native transfer tx (real Ed25519 signature, active chain_id).
fn transfer(from_seed: u8, to_seed: u8, amount: u128, sequence: u64) -> NusaTxV1 {
    sign_nusa_tx(
        &key(from_seed),
        addr(to_seed),
        amount,
        1_000,
        sequence,
        Vec::new(),
        active_chain_id(),
    )
}

/// Signed `validator/stake` module op (real auth signature; executes in
/// core without module dispatch, exactly as on a live validator).
fn stake_op(validator_seed: u8, amount: u128, nonce: u64, ts: i64) -> ModuleOp {
    let body = format!(
        "{{\"validator\":\"{}\",\"amount\":{}}}",
        addr(validator_seed),
        amount
    );
    let headers: HashMap<String, String> = auth::sign_request(
        &key(validator_seed),
        "POST",
        "/validator/stake",
        body.as_bytes(),
        nonce,
        ts,
    )
    .into_iter()
    .collect();
    ModuleOp {
        path: "/validator/stake".to_string(),
        query: String::new(),
        body,
        signer: headers[auth::HEADER_SIGNER].clone(),
        pubkey: headers[auth::HEADER_PUBKEY].clone(),
        nonce,
        timestamp: ts,
        signature: headers[auth::HEADER_SIGNATURE].clone(),
        chain_id: active_chain_id(),
        pq_pubkey: None,
        pq_signature: None,
    }
}

/// Build a signed proposal for `height` from the proposer's own replica
/// state, mirroring `P2pNode::make_proposal`: speculative execution to
/// commit the post-state hash, block hash over txs + op ids + state
/// hashes + last-commit signers, v4 signature binding all of it.
#[allow(clippy::too_many_arguments)]
async fn build_proposal(
    proposer: &Replica,
    validators: &[String],
    height: u64,
    ts: i64,
    txs: &[NusaTxV1],
    ops: &[ModuleOp],
    prev_signers: &[String],
) -> Proposal {
    let expected_proposer = proposer_for(validators, height, 0).unwrap();
    assert_eq!(proposer.address, expected_proposer, "designated proposer");
    let tip = proposer.state.latest_block().await.unwrap();
    assert_eq!(tip.height, (height - 1) as u128);
    let prev_state_hash = state_hash(proposer).await;
    let prev_signer_set: HashSet<String> = prev_signers.iter().cloned().collect();
    let post_state_hash = {
        let _guard = execution_guard().await;
        let ctx: Option<(&[String], &HashSet<String>)> = if prev_signers.is_empty() {
            None
        } else {
            Some((validators, &prev_signer_set))
        };
        let outcome = speculative_execute_with_context(
            &proposer.state,
            None,
            None,
            txs,
            ops,
            height,
            ts,
            Some(&proposer.address),
            ctx,
        )
        .await
        .unwrap();
        assert!(
            outcome.tx_receipts.iter().all(|r| r.status),
            "proposer tx receipts must succeed: {:?}",
            outcome.tx_receipts
        );
        assert!(
            outcome.module_receipts.iter().all(|r| r.success),
            "proposer module receipts must succeed: {:?}",
            outcome.module_receipts
        );
        outcome.post_state_hash
    };
    let mut block = Block::new(height as u128, tip.hash.clone(), proposer.address.clone());
    block.timestamp = ts;
    block.hash = block.calculate_hash();
    for tx in txs {
        block.add_transaction(tx.clone());
    }
    for op in ops {
        block.add_module_op(op.id());
    }
    block.set_module_state_hashes(prev_state_hash.clone(), post_state_hash.clone());
    if !prev_signers.is_empty() {
        block.set_last_commit_signers(prev_signers.to_vec());
    }
    let raw_txs: Vec<String> = txs
        .iter()
        .map(|tx| format!("0x{}", hex::encode(tx.encode_signed())))
        .collect();
    sign_proposal_with_commit(
        &proposer.signing_key,
        active_chain_id(),
        height,
        0,
        &tip.hash,
        &block.hash,
        ts,
        raw_txs,
        ops.to_vec(),
        prev_state_hash,
        post_state_hash,
        None,
        Vec::new(),
        None,
        prev_signers.to_vec(),
    )
}

/// Run one full BFT height over the replicas:
/// proposer builds proposal -> every voter independently verifies the
/// proposal, checks prev-state hash against its own state, speculatively
/// executes and only prevotes on exact post-hash match -> prevotes are
/// delivered to every voter in a per-replica shuffled order (plus a
/// duplicate) through its `VoteTracker` and certified tally -> voters
/// lock -> precommits likewise -> appliers finalize via the real
/// `apply_block_payload(require_quorum = true)`.
///
/// Returns (proposal, finalized payload, sorted precommit signer addrs).
#[allow(clippy::too_many_arguments)]
async fn run_height(
    replicas: &mut [Replica],
    validators: &[String],
    height: u64,
    ts: i64,
    txs: &[NusaTxV1],
    ops: &[ModuleOp],
    voters: &[usize],
    appliers: &[usize],
    prev_signers: &[String],
) -> (Proposal, BlockPayload, Vec<String>) {
    let proposer_addr = proposer_for(validators, height, 0).unwrap();
    let proposer_idx = validators.iter().position(|v| v == &proposer_addr).unwrap();
    assert!(voters.contains(&proposer_idx), "proposer must be online");
    let proposal = build_proposal(
        &replicas[proposer_idx],
        validators,
        height,
        ts,
        txs,
        ops,
        prev_signers,
    )
    .await;
    proposal.verify_proposal(validators).unwrap();

    // --- Prevote: independent verification + speculative execution ---
    let mut prevotes: Vec<Vote> = Vec::new();
    for &vi in voters {
        let replica = &mut replicas[vi];
        replica.lock.reset_for_height(height);
        assert!(
            replica.lock.can_prevote(&proposal.block_hash),
            "replica {} lock must allow prevote",
            vi
        );
        // Mirror on_proposal: prev-state hash must match our own state,
        // speculative post-hash must match the committed hash, else no vote.
        assert_eq!(
            state_hash(replica).await,
            proposal.module_state_hash_prev,
            "replica {} prev-state divergence at h{}",
            vi,
            height
        );
        let prev_signer_set: HashSet<String> = prev_signers.iter().cloned().collect();
        let post = {
            let _guard = execution_guard().await;
            let ctx: Option<(&[String], &HashSet<String>)> = if prev_signers.is_empty() {
                None
            } else {
                Some((validators, &prev_signer_set))
            };
            speculative_execute_with_context(
                &replica.state,
                None,
                None,
                txs,
                ops,
                height,
                ts,
                Some(&proposer_addr),
                ctx,
            )
            .await
            .unwrap()
            .post_state_hash
        };
        assert_eq!(
            post, proposal.module_state_hash_post,
            "replica {} speculative post-state divergence at h{}",
            vi, height
        );
        // Speculation must leave no writes behind.
        assert_eq!(state_hash(replica).await, proposal.module_state_hash_prev);
        prevotes.push(sign_vote_with_state_hash(
            &replica.signing_key,
            VotePhase::Prevote,
            height,
            0,
            &proposal.block_hash,
            &proposal.module_state_hash_post,
        ));
    }

    // --- Deliver prevotes shuffled (+ one duplicate) to each voter ---
    for &vi in voters {
        let mut delivery = shuffled(&prevotes, 0xBEEF + height * 131 + vi as u64);
        delivery.push(prevotes[0].clone()); // duplicate delivery
        let replica = &mut replicas[vi];
        let mut duplicates = 0;
        for vote in &delivery {
            match replica.tracker.record_vote(vote, validators).unwrap() {
                VoteRecordOutcome::Accepted => {}
                VoteRecordOutcome::Duplicate => duplicates += 1,
                VoteRecordOutcome::Equivocation(ev) => {
                    panic!("honest prevote flagged as equivocation: {:?}", ev)
                }
            }
        }
        assert_eq!(duplicates, 1, "exactly the injected duplicate");
        let tally = vote_tally_certified(
            &delivery,
            validators,
            None,
            &HashSet::new(),
            VotePhase::Prevote,
            height,
            0,
            &proposal.block_hash,
            Some(&proposal.module_state_hash_post),
        );
        assert_eq!(tally.count, voters.len());
        assert!(tally.quorum_reached, "prevote quorum at h{}", height);
        assert!(!tally.weighted, "epoch 0 equal-weight mode");
        replica.lock.on_prevote_quorum(0, &proposal.block_hash);
        assert_eq!(
            replica.lock.locked_value.as_deref(),
            Some(proposal.block_hash.as_str())
        );
    }

    // --- Precommit (only after lock, bound to the same state hash) ---
    let precommits: Vec<Vote> = voters
        .iter()
        .map(|&vi| {
            sign_vote_with_state_hash(
                &replicas[vi].signing_key,
                VotePhase::Precommit,
                height,
                0,
                &proposal.block_hash,
                &proposal.module_state_hash_post,
            )
        })
        .collect();
    for &vi in voters {
        let delivery = shuffled(&precommits, 0xCAFE + height * 137 + vi as u64);
        let replica = &mut replicas[vi];
        for vote in &delivery {
            match replica.tracker.record_vote(vote, validators).unwrap() {
                VoteRecordOutcome::Accepted => {}
                other => panic!("unexpected precommit outcome: {:?}", other),
            }
        }
        assert!(has_quorum(
            &delivery,
            validators,
            VotePhase::Precommit,
            height,
            0,
            &proposal.block_hash
        ));
    }

    // --- Finalize on appliers through the real apply path ---
    let payload = BlockPayload {
        height,
        hash: proposal.block_hash.clone(),
        prev_hash: proposal.prev_hash.clone(),
        timestamp: ts,
        proposer: proposer_addr.clone(),
        block_proposer: None,
        round: 0,
        txs: proposal.txs.clone(),
        precommits: shuffled(&precommits, 0xF00D + height),
        module_ops: ops.to_vec(),
        module_state_hash_prev: proposal.module_state_hash_prev.clone(),
        module_state_hash: String::new(),
        module_state_hash_post: proposal.module_state_hash_post.clone(),
        last_commit_signers: prev_signers.to_vec(),
    };
    for &ai in appliers {
        replicas[ai]
            .node
            .apply_block_payload(payload.clone(), true)
            .await
            .unwrap_or_else(|e| panic!("replica {} apply h{} failed: {}", ai, height, e));
        let tip = replicas[ai].state.latest_block().await.unwrap();
        assert_eq!(tip.height, height as u128);
        assert_eq!(tip.hash, proposal.block_hash);
        assert_eq!(
            state_hash(&replicas[ai]).await,
            proposal.module_state_hash_post,
            "replica {} applied state != committed post hash at h{}",
            ai,
            height
        );
    }
    let mut signers: Vec<String> = voters.iter().map(|&vi| validators[vi].clone()).collect();
    signers.sort();
    (proposal, payload, signers)
}

fn base_ts() -> i64 {
    // apply_block_payload validates timestamps against wall clock;
    // stay slightly in the past and increase by height.
    chrono::Utc::now().timestamp() - 30
}

/// Three rotating user transfers for `height`, tracking sequences.
fn height_txs(height: u64, sequences: &mut HashMap<u8, u64>) -> Vec<NusaTxV1> {
    let mut txs = Vec::new();
    for (i, &from) in USER_SEEDS.iter().enumerate() {
        let to = USER_SEEDS[(i + 1) % USER_SEEDS.len()];
        let seq = sequences.entry(from).or_insert(0);
        txs.push(transfer(
            from,
            to,
            1_000_000u128 + height as u128 * 1_000 + i as u128,
            *seq,
        ));
        *seq += 1;
    }
    txs
}

// ---------------------------------------------------------------------
// Gate 1: 10 independent validators, identical state hash every height
// ---------------------------------------------------------------------

#[tokio::test]
async fn gate1_ten_validators_identical_state_root_every_height() {
    assert_eq!(quorum(N), QUORUM);
    let (validators, mut replicas) = make_replicas();
    // Distinct keys and addresses.
    let unique: HashSet<&String> = validators.iter().collect();
    assert_eq!(unique.len(), N);
    fund_genesis(&replicas, &validators).await;

    // Same genesis: same tip hash and same state hash on all 10,
    // despite shuffled genesis-allocation insertion order.
    let genesis_hash = assert_all_same_state(&replicas, 0).await;
    let genesis_tip = replicas[0].state.latest_block().await.unwrap().hash;
    for replica in &replicas {
        assert_eq!(
            replica.state.latest_block().await.unwrap().hash,
            genesis_tip
        );
    }

    let ts0 = base_ts();
    let mut sequences: HashMap<u8, u64> = HashMap::new();
    let mut prev_signers: Vec<String> = Vec::new();
    let mut prev_state_hash = genesis_hash;
    for height in 1..=6u64 {
        let ts = ts0 + height as i64;
        let txs = height_txs(height, &mut sequences);
        // Real module ops at two heights: validator stake (core-executed,
        // changes balances + validator stake table, both in the hash).
        let ops = match height {
            2 => vec![stake_op(1, 5_000_000_000, 1, ts)],
            4 => vec![stake_op(5, 7_000_000_000, 1, ts)],
            _ => Vec::new(),
        };
        let (proposal, _payload, signers) = run_height(
            &mut replicas,
            &validators,
            height,
            ts,
            &txs,
            &ops,
            &all_indices(),
            &all_indices(),
            &prev_signers,
        )
        .await;
        assert_eq!(proposal.module_state_hash_prev, prev_state_hash);
        let post = assert_all_same_state(&replicas, height).await;
        assert_eq!(post, proposal.module_state_hash_post);
        assert_ne!(post, prev_state_hash, "block h{} must change state", height);
        // Balances identical everywhere, not just the hash.
        for seed in USER_SEEDS {
            let balances: HashSet<Option<u128>> = balances_of(&replicas, &addr(seed)).await;
            assert_eq!(balances.len(), 1, "balance divergence for user {}", seed);
        }
        prev_state_hash = post;
        prev_signers = signers;
    }

    // Stake ops really landed identically on every replica.
    for replica in &replicas {
        let stakes = replica.state.list_validator_stakes().await.unwrap();
        assert_eq!(stakes.len(), 2, "replica {} stake rows", replica.idx);
        let total: u128 = stakes.iter().map(|s| s.stake).sum();
        assert_eq!(total, 12_000_000_000);
    }
}

async fn balances_of(replicas: &[Replica], address: &str) -> HashSet<Option<u128>> {
    let mut out = HashSet::new();
    for replica in replicas {
        out.insert(replica.state.get_balance(address).await);
    }
    out
}

// ---------------------------------------------------------------------
// Gate 2a: offline validators — liveness boundary at exactly f = 3
// ---------------------------------------------------------------------

fn votes_for(
    indices: &[usize],
    phase: VotePhase,
    height: u64,
    round: u64,
    block_hash: &str,
    state_hash: &str,
) -> Vec<Vote> {
    indices
        .iter()
        .map(|&i| {
            sign_vote_with_state_hash(
                &key(i as u8 + 1),
                phase,
                height,
                round,
                block_hash,
                state_hash,
            )
        })
        .collect()
}

#[test]
fn gate2_offline_quorum_boundary_exhaustive() {
    let validators = validator_addrs();
    let block = "0xgate2offlineblock";
    let state = "0xgate2offlinestate";
    let all_votes = votes_for(&all_indices(), VotePhase::Precommit, 9, 0, block, state);
    // Exhaustive over every offline subset (2^10): finalization is
    // possible iff at least 7 of 10 are online. In particular every
    // 3-offline subset still reaches quorum and every 4-offline subset
    // cannot — the exact liveness boundary, no sampling.
    for mask in 0u32..(1 << N) {
        let offline = mask.count_ones() as usize;
        let delivered: Vec<Vote> = all_votes
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) == 0)
            .map(|(_, v)| v.clone())
            .collect();
        let tally = vote_tally_certified(
            &shuffled(&delivered, mask as u64 + 7),
            &validators,
            None,
            &HashSet::new(),
            VotePhase::Precommit,
            9,
            0,
            block,
            Some(state),
        );
        assert_eq!(tally.count, N - offline, "offline mask {:#x}", mask);
        assert_eq!(tally.threshold_weight, QUORUM as u128);
        assert_eq!(
            tally.quorum_reached,
            N - offline >= QUORUM,
            "offline={} must {}finalize",
            offline,
            if N - offline >= QUORUM { "" } else { "not " }
        );
    }
}

#[tokio::test]
async fn gate2_three_offline_finalizes_four_offline_halts_safely() {
    let (validators, mut replicas) = make_replicas();
    fund_genesis(&replicas, &validators).await;
    let genesis_hash = assert_all_same_state(&replicas, 0).await;
    let ts = base_ts() + 1;
    let mut sequences = HashMap::new();
    let txs = height_txs(1, &mut sequences);

    // Height 1 proposer is validators[1]; take validators 7,8,9 offline.
    // The remaining 7 prevote/precommit and finalize for real.
    let online: Vec<usize> = (0..7).collect();
    let (proposal, payload, _signers) = run_height(
        &mut replicas,
        &validators,
        1,
        ts,
        &txs,
        &[],
        &online,
        &online,
        &[],
    )
    .await;
    assert_eq!(payload.precommits.len(), QUORUM);
    for &i in &online {
        assert_eq!(
            state_hash(&replicas[i]).await,
            proposal.module_state_hash_post
        );
    }
    // Offline replicas are untouched (still genesis), not corrupted.
    for i in 7..N {
        assert_eq!(replicas[i].state.latest_block().await.unwrap().height, 0);
        assert_eq!(state_hash(&replicas[i]).await, genesis_hash);
    }

    // 4 offline: only 6 precommits exist. A fresh replica must refuse
    // to finalize the same block, and its state must be unchanged.
    let mut short_payload = payload.clone();
    short_payload.precommits.truncate(6);
    let err = replicas[7]
        .node
        .apply_block_payload(short_payload, true)
        .await
        .unwrap_err();
    assert!(err.contains("insufficient precommit quorum"), "{}", err);
    assert_eq!(replicas[7].state.latest_block().await.unwrap().height, 0);
    assert_eq!(state_hash(&replicas[7]).await, genesis_hash);

    // The offline replicas then catch up by syncing the finalized
    // block (7 precommits) and land on the identical state hash.
    for i in 7..N {
        replicas[i]
            .node
            .apply_block_payload(payload.clone(), true)
            .await
            .unwrap();
    }
    let post = assert_all_same_state(&replicas, 1).await;
    assert_eq!(post, proposal.module_state_hash_post);
}

#[tokio::test]
async fn gate2_offline_replicas_catch_up_out_of_order_rejected() {
    let (validators, mut replicas) = make_replicas();
    fund_genesis(&replicas, &validators).await;
    let ts0 = base_ts();
    let online: Vec<usize> = (0..7).collect(); // 7,8,9 offline for 3 heights
    let mut sequences = HashMap::new();
    let mut prev_signers: Vec<String> = Vec::new();
    let mut payloads = Vec::new();
    for height in 1..=3u64 {
        let txs = height_txs(height, &mut sequences);
        let (_proposal, payload, signers) = run_height(
            &mut replicas,
            &validators,
            height,
            ts0 + height as i64,
            &txs,
            &[],
            &online,
            &online,
            &prev_signers,
        )
        .await;
        payloads.push(payload);
        prev_signers = signers;
    }
    let online_hash = state_hash(&replicas[0]).await;

    // Out-of-order sync delivery (h2 before h1) is rejected, state intact.
    let err = replicas[9]
        .node
        .apply_block_payload(payloads[1].clone(), true)
        .await
        .unwrap_err();
    assert!(err.contains("not sequential"), "{}", err);
    assert_eq!(replicas[9].state.latest_block().await.unwrap().height, 0);

    // In-order catch-up: all three offline replicas converge exactly.
    for i in 7..N {
        for payload in &payloads {
            replicas[i]
                .node
                .apply_block_payload(payload.clone(), true)
                .await
                .unwrap();
        }
        assert_eq!(state_hash(&replicas[i]).await, online_hash);
    }
    assert_all_same_state(&replicas, 3).await;
}

// ---------------------------------------------------------------------
// Gate 2b: equivocating (Byzantine) validators — safety at f = 3
// ---------------------------------------------------------------------

#[test]
fn gate2_equivocation_cannot_finalize_conflicting_blocks_exhaustive() {
    let validators = validator_addrs();
    let (block_a, block_b) = ("0xgate2blockA", "0xgate2blockB");
    let (state_a, state_b) = ("0xgate2stateA", "0xgate2stateB");
    for phase in [VotePhase::Prevote, VotePhase::Precommit] {
        let votes_a = votes_for(&all_indices(), phase, 5, 0, block_a, state_a);
        let votes_b = votes_for(&all_indices(), phase, 5, 0, block_b, state_b);
        // Exhaustive over every Byzantine set of size 3 (C(10,3)=120),
        // with the worst-case honest split (4 honest for A, 3 for B —
        // honest validators never double-vote, Byzantine vote for both).
        // A reaches exactly quorum, B falls exactly one short; swapped
        // split is symmetric. Both-quorum is impossible.
        for mask in 0u32..(1 << N) {
            if mask.count_ones() != 3 {
                continue;
            }
            let byz: Vec<usize> = (0..N).filter(|i| mask & (1 << i) != 0).collect();
            let honest: Vec<usize> = (0..N).filter(|i| mask & (1 << i) == 0).collect();
            for (honest_a, honest_b) in [(&honest[..4], &honest[4..]), (&honest[..3], &honest[3..])]
            {
                let mut delivered_a: Vec<Vote> =
                    honest_a.iter().map(|&i| votes_a[i].clone()).collect();
                delivered_a.extend(byz.iter().map(|&i| votes_a[i].clone()));
                let mut delivered_b: Vec<Vote> =
                    honest_b.iter().map(|&i| votes_b[i].clone()).collect();
                delivered_b.extend(byz.iter().map(|&i| votes_b[i].clone()));
                let tally_a = vote_tally_certified(
                    &shuffled(&delivered_a, mask as u64 + 11),
                    &validators,
                    None,
                    &HashSet::new(),
                    phase,
                    5,
                    0,
                    block_a,
                    Some(state_a),
                );
                let tally_b = vote_tally_certified(
                    &shuffled(&delivered_b, mask as u64 + 13),
                    &validators,
                    None,
                    &HashSet::new(),
                    phase,
                    5,
                    0,
                    block_b,
                    Some(state_b),
                );
                assert!(
                    !(tally_a.quorum_reached && tally_b.quorum_reached),
                    "both conflicting blocks reached quorum: byz={:?} phase={:?} a={} b={}",
                    byz,
                    phase,
                    tally_a.count,
                    tally_b.count
                );
                // Worst case is exactly 7 vs 6.
                assert_eq!(tally_a.count + tally_b.count, N + 3);
                assert!(tally_a.count.max(tally_b.count) <= QUORUM);
                assert!(tally_a.count.min(tally_b.count) < QUORUM);
            }
        }
    }

    // Honest boundary: f = 4 Byzantine breaks safety (6 honest split
    // 3/3 + 4 double-votes = 7 vs 7, both quorum). Asserted openly so
    // the proven bound is f <= 3 for n = 10, nothing stronger.
    let byz = [6usize, 7, 8, 9];
    let mut delivered_a = votes_for(&[0, 1, 2], VotePhase::Precommit, 5, 0, block_a, state_a);
    delivered_a.extend(votes_for(
        &byz,
        VotePhase::Precommit,
        5,
        0,
        block_a,
        state_a,
    ));
    let mut delivered_b = votes_for(&[3, 4, 5], VotePhase::Precommit, 5, 0, block_b, state_b);
    delivered_b.extend(votes_for(
        &byz,
        VotePhase::Precommit,
        5,
        0,
        block_b,
        state_b,
    ));
    assert!(has_quorum(
        &delivered_a,
        &validators,
        VotePhase::Precommit,
        5,
        0,
        block_a
    ));
    assert!(has_quorum(
        &delivered_b,
        &validators,
        VotePhase::Precommit,
        5,
        0,
        block_b
    ));
}

#[test]
fn gate2_equivocation_evidence_detected_and_locking_holds() {
    let validators = validator_addrs();
    let (block_a, block_b) = ("0xgate2lockA", "0xgate2lockB");
    let (state_a, state_b) = ("0xgate2lockstateA", "0xgate2lockstateB");
    let honest: Vec<usize> = (0..7).collect();
    let byz: Vec<usize> = vec![7, 8, 9];

    // Honest 7 prevote A and lock; Byzantine 3 prevote both A and B.
    let prevotes_a = votes_for(&all_indices(), VotePhase::Prevote, 5, 0, block_a, state_a);
    let prevotes_b_byz = votes_for(&byz, VotePhase::Prevote, 5, 0, block_b, state_b);
    let mut tracker = VoteTracker::new();
    for vote in shuffled(&prevotes_a, 42) {
        assert!(matches!(
            tracker.record_vote(&vote, &validators).unwrap(),
            VoteRecordOutcome::Accepted
        ));
    }
    // Duplicate of an honest vote is a duplicate, not equivocation.
    assert!(matches!(
        tracker.record_vote(&prevotes_a[0], &validators).unwrap(),
        VoteRecordOutcome::Duplicate
    ));
    assert_eq!(tracker.equivocation_count(), 0);
    // Each Byzantine second vote is detected with slashable evidence
    // whose hash matches independent check_equivocation verification.
    for vote_b in &prevotes_b_byz {
        let vote_a = prevotes_a
            .iter()
            .find(|v| v.validator == vote_b.validator)
            .unwrap();
        let expected_hash = check_equivocation(
            &vote_b.validator,
            &EvidenceMessage::Vote(vote_a.clone()),
            &EvidenceMessage::Vote(vote_b.clone()),
        )
        .unwrap();
        match tracker.record_vote(vote_b, &validators).unwrap() {
            VoteRecordOutcome::Equivocation(ev) => {
                assert_eq!(ev.validator, vote_b.validator);
                assert_eq!(ev.evidence_hash, expected_hash);
                // Slash body is well-formed for /validator/slash.
                let body = ev.to_slash_body(Some(&validators[0]));
                assert_eq!(body["validator"], vote_b.validator);
            }
            other => panic!("expected equivocation, got {:?}", other),
        }
        assert!(tracker.has_equivocated(5, 0, VotePhase::Prevote, &vote_b.validator));
    }
    assert_eq!(tracker.equivocation_count(), 3);

    // Tallies: A finalizes (10), B cannot (3).
    assert!(has_quorum(
        &prevotes_a,
        &validators,
        VotePhase::Prevote,
        5,
        0,
        block_a
    ));
    assert!(!has_quorum(
        &prevotes_b_byz,
        &validators,
        VotePhase::Prevote,
        5,
        0,
        block_b
    ));

    // Locking: every honest validator locked on A at round 0 refuses B
    // in later rounds, and the Byzantine votes alone cannot form the
    // polka needed to unlock (needs 7 prevotes for B at a higher round;
    // only 3 exist because honest validators stay locked).
    let byz_b_round1 = votes_for(&byz, VotePhase::Prevote, 5, 1, block_b, state_b);
    for &hi in &honest {
        let mut lock = BftLockState::new(5);
        lock.on_prevote_quorum(0, block_a);
        assert!(lock.can_prevote(block_a));
        assert!(!lock.can_prevote(block_b), "honest {} must stay locked", hi);
        assert!(
            !lock.try_unlock(
                &byz_b_round1,
                &validators,
                None,
                &HashSet::new(),
                2, // proposal round
                1, // polka round
                block_b,
            ),
            "3 Byzantine prevotes must not unlock honest {}",
            hi
        );
        assert!(!lock.can_prevote(block_b));
    }

    // Conflicting proposals from the designated proposer are also
    // slashable equivocation; same-hash or cross-round are not.
    let proposer_idx = 5usize; // proposer_for(vals, 5, 0) = validators[5]
    assert_eq!(
        proposer_for(&validators, 5, 0).unwrap(),
        validators[proposer_idx]
    );
    let mk_proposal = |round: u64, hash: &str| {
        sign_proposal_v3(
            &key(proposer_idx as u8 + 1),
            5,
            round,
            "0xparent",
            hash,
            1_700_000_000,
            Vec::new(),
            Vec::new(),
            "0xprevstate".to_string(),
            "0xpoststate".to_string(),
            None,
            Vec::new(),
            None,
        )
    };
    let prop_a = mk_proposal(0, block_a);
    let prop_b = mk_proposal(0, block_b);
    prop_a.verify_proposal(&validators).unwrap();
    prop_b.verify_proposal(&validators).unwrap();
    assert!(check_equivocation(
        &validators[proposer_idx],
        &EvidenceMessage::Proposal(prop_a.clone()),
        &EvidenceMessage::Proposal(prop_b),
    )
    .is_ok());
    // Identical block hash: no equivocation.
    assert!(check_equivocation(
        &validators[proposer_idx],
        &EvidenceMessage::Proposal(prop_a.clone()),
        &EvidenceMessage::Proposal(prop_a.clone()),
    )
    .is_err());
    // Different round: legitimate re-proposal, not slashable.
    assert!(check_equivocation(
        &validators[proposer_idx],
        &EvidenceMessage::Proposal(prop_a),
        &EvidenceMessage::Proposal(mk_proposal(1, block_b)),
    )
    .is_err());
}

#[test]
fn gate2_weighted_byzantine_and_offline_boundaries() {
    let validators = validator_addrs();
    // Total weight 100, threshold floor(2*100/3)+1 = 67.
    // Honest 0..7 weights sum 70, Byzantine 7..10 weight 10 each (30,
    // i.e. < 1/3 of total). Unequal weights => weighted mode applies.
    let weights_list: [u128; N] = [16, 9, 9, 9, 9, 9, 9, 10, 10, 10];
    let weights: ValidatorWeights = validators
        .iter()
        .cloned()
        .zip(weights_list.iter().copied())
        .collect();
    assert_eq!(weighted_quorum_threshold(100), 67);
    let (block_a, block_b) = ("0xgate2wA", "0xgate2wB");
    let tally = |votes: &[Vote], hash: &str| {
        vote_tally(
            votes,
            &validators,
            Some(&weights),
            &HashSet::new(),
            VotePhase::Precommit,
            5,
            0,
            hash,
        )
    };

    // Honest locked on A: A = 100 weight, B = 30 (Byzantine only).
    let a_all = votes_for(&all_indices(), VotePhase::Precommit, 5, 0, block_a, "0xsa");
    let b_byz = votes_for(&[7, 8, 9], VotePhase::Precommit, 5, 0, block_b, "0xsb");
    let ta = tally(&a_all, block_a);
    assert!(ta.weighted && ta.quorum_reached && ta.weight == 100 && ta.total_weight == 100);
    let tb = tally(&b_byz, block_b);
    assert!(tb.weighted && !tb.quorum_reached && tb.weight == 30);

    // Worst honest splits: neither side can both reach 67 because
    // A+B counted weight = 100 + 30 (double-counted Byzantine) = 130
    // < 2*67 = 134. Representative splits on both sides of the line:
    // split 34/36 honest -> 64 vs 66, neither finalizes;
    // split 43/27 honest -> 73 vs 57, only A finalizes.
    for (honest_a, honest_b, expect_a, expect_b) in [
        (vec![0usize, 1, 2], vec![3usize, 4, 5, 6], false, false),
        (vec![0usize, 1, 2, 3], vec![4usize, 5, 6], true, false),
        (vec![4usize, 5, 6], vec![0usize, 1, 2, 3], false, true),
    ] {
        let mut va = votes_for(&honest_a, VotePhase::Precommit, 5, 0, block_a, "0xsa");
        va.extend(votes_for(
            &[7, 8, 9],
            VotePhase::Precommit,
            5,
            0,
            block_a,
            "0xsa",
        ));
        let mut vb = votes_for(&honest_b, VotePhase::Precommit, 5, 0, block_b, "0xsb");
        vb.extend(votes_for(
            &[7, 8, 9],
            VotePhase::Precommit,
            5,
            0,
            block_b,
            "0xsb",
        ));
        assert_eq!(tally(&va, block_a).quorum_reached, expect_a);
        assert_eq!(tally(&vb, block_b).quorum_reached, expect_b);
    }

    // Weighted offline boundary: losing <= 33 weight keeps quorum,
    // losing >= 34 halts. All 3 Byzantine offline (30) still finalizes
    // on honest weight 70; honest whale + two small offline (34) halts.
    let honest_only = votes_for(
        &(0..7).collect::<Vec<_>>(),
        VotePhase::Precommit,
        5,
        0,
        block_a,
        "0xsa",
    );
    assert!(tally(&honest_only, block_a).quorum_reached);
    let minus_34 = votes_for(
        &[3, 4, 5, 6, 7, 8, 9],
        VotePhase::Precommit,
        5,
        0,
        block_a,
        "0xsa",
    );
    let t = tally(&minus_34, block_a);
    assert_eq!(t.weight, 66);
    assert!(!t.quorum_reached);
}

// ---------------------------------------------------------------------
// Adversarial votes: forged / non-validator / replayed must not tally
// ---------------------------------------------------------------------

#[test]
fn gate2_adversarial_votes_rejected_in_tally() {
    let validators = validator_addrs();
    let (height, block, state) = (5u64, "0xgate2advblock", "0xgate2advstate");
    // Six genuine precommits: one short of quorum. Every adversarial
    // 7th vote below would finalize the block if wrongly counted.
    let base = votes_for(
        &(0..6).collect::<Vec<_>>(),
        VotePhase::Precommit,
        height,
        0,
        block,
        state,
    );
    let genuine_seventh = votes_for(&[6], VotePhase::Precommit, height, 0, block, state)
        .into_iter()
        .next()
        .unwrap();

    let tally_with = |extra: Vote| {
        let mut votes = base.clone();
        votes.push(extra);
        vote_tally_certified(
            &shuffled(&votes, 99),
            &validators,
            None,
            &HashSet::new(),
            VotePhase::Precommit,
            height,
            0,
            block,
            Some(state),
        )
    };
    // Control: the genuine 7th vote does finalize.
    let control = tally_with(genuine_seventh.clone());
    assert_eq!(control.count, QUORUM);
    assert!(control.quorum_reached);

    let mut cases: Vec<(&str, Vote)> = Vec::new();
    // Forged signature (flip last hex digit).
    let mut forged = genuine_seventh.clone();
    let last = forged.signature.pop().unwrap();
    forged.signature.push(if last == '0' { '1' } else { '0' });
    cases.push(("forged signature", forged));
    // Signature valid but for a different block (tampered after signing).
    let mut tampered_block = votes_for(&[6], VotePhase::Precommit, height, 0, "0xother", state)
        .into_iter()
        .next()
        .unwrap();
    tampered_block.block_hash = block.to_string();
    cases.push(("block hash tampered after signing", tampered_block));
    // State hash tampered after signing (v3 binding).
    let mut tampered_state = genuine_seventh.clone();
    tampered_state.state_hash = "0xevilstate".to_string();
    cases.push(("state hash tampered after signing", tampered_state));
    // Validly signed for a different state hash: certified tally must
    // exclude it even though the signature itself verifies.
    let wrong_state = votes_for(&[6], VotePhase::Precommit, height, 0, block, "0xotherstate")
        .into_iter()
        .next()
        .unwrap();
    assert!(wrong_state.verify_vote(&validators).is_ok());
    cases.push(("valid vote for wrong state hash", wrong_state));
    // Pubkey swapped for another validator's (address binding breaks).
    let mut swapped_pubkey = genuine_seventh.clone();
    swapped_pubkey.pubkey = base[0].pubkey.clone();
    cases.push(("swapped pubkey", swapped_pubkey));
    // Validator field swapped (claims to be validator 6, signed by 0...
    // actually signed by 6 claiming to be 0, who already voted: either
    // way it must not add a distinct count).
    let mut swapped_validator = genuine_seventh.clone();
    swapped_validator.validator = validators[0].clone();
    cases.push(("swapped validator field", swapped_validator));
    // Non-validator signer with a perfectly valid signature.
    let outsider =
        sign_vote_with_state_hash(&key(200), VotePhase::Precommit, height, 0, block, state);
    cases.push(("non-validator vote", outsider));
    // Replay across heights / rounds / phases.
    cases.push((
        "replayed from previous height",
        votes_for(&[6], VotePhase::Precommit, height - 1, 0, block, state)
            .into_iter()
            .next()
            .unwrap(),
    ));
    cases.push((
        "replayed from previous round",
        votes_for(&[6], VotePhase::Precommit, height, 1, block, state)
            .into_iter()
            .next()
            .unwrap(),
    ));
    cases.push((
        "prevote replayed as precommit",
        votes_for(&[6], VotePhase::Prevote, height, 0, block, state)
            .into_iter()
            .next()
            .unwrap(),
    ));
    // Replay across chain_id: signed for a foreign chain, and a vote
    // whose chain_id field was mutated after signing.
    cases.push((
        "signed for foreign chain_id",
        sign_vote_v3_with_chain_id(
            &key(7),
            active_chain_id() + 1,
            VotePhase::Precommit,
            height,
            0,
            block,
            state,
        ),
    ));
    let mut mutated_chain = genuine_seventh.clone();
    mutated_chain.chain_id = active_chain_id() + 1;
    cases.push(("chain_id mutated after signing", mutated_chain));

    for (name, vote) in cases {
        let tally = tally_with(vote);
        assert_eq!(tally.count, 6, "case '{}' must not count", name);
        assert!(!tally.quorum_reached, "case '{}' must not finalize", name);
    }

    // Duplicates: 7 copies of one validator's vote count once.
    let dupes = vec![base[0].clone(); 7];
    let tally = vote_tally_certified(
        &dupes,
        &validators,
        None,
        &HashSet::new(),
        VotePhase::Precommit,
        height,
        0,
        block,
        Some(state),
    );
    assert_eq!(tally.count, 1);
    assert!(!tally.quorum_reached);

    // Tracker rejects forged/non-validator votes outright and records
    // no equivocation for a forged conflicting vote.
    let mut tracker = VoteTracker::new();
    tracker.record_vote(&genuine_seventh, &validators).unwrap();
    let mut forged_conflict = votes_for(&[6], VotePhase::Precommit, height, 0, "0xconflict", state)
        .into_iter()
        .next()
        .unwrap();
    let last = forged_conflict.signature.pop().unwrap();
    forged_conflict
        .signature
        .push(if last == '0' { '1' } else { '0' });
    assert!(tracker.record_vote(&forged_conflict, &validators).is_err());
    assert_eq!(tracker.equivocation_count(), 0);
    let outsider =
        sign_vote_with_state_hash(&key(200), VotePhase::Precommit, height, 0, block, state);
    assert!(tracker.record_vote(&outsider, &validators).is_err());

    // Forged / wrong-proposer proposals are rejected too.
    let proposer_idx = 5usize;
    let mut proposal = sign_proposal_v3(
        &key(proposer_idx as u8 + 1),
        height,
        0,
        "0xparent",
        block,
        1_700_000_000,
        Vec::new(),
        Vec::new(),
        "0xprev".to_string(),
        state.to_string(),
        None,
        Vec::new(),
        None,
    );
    proposal.verify_proposal(&validators).unwrap();
    let mut tampered = proposal.clone();
    tampered.txs.push("0xdeadbeef".to_string());
    assert!(tampered.verify_proposal(&validators).is_err());
    proposal.block_hash = "0xswapped".to_string();
    assert!(proposal.verify_proposal(&validators).is_err());
    let wrong_proposer = sign_proposal_v3(
        &key(1), // validators[0], not the designated proposer for h5 r0
        height,
        0,
        "0xparent",
        block,
        1_700_000_000,
        Vec::new(),
        Vec::new(),
        "0xprev".to_string(),
        state.to_string(),
        None,
        Vec::new(),
        None,
    );
    assert!(wrong_proposer.verify_proposal(&validators).is_err());
}

// ---------------------------------------------------------------------
// Gate 1 negative: diverged replica cannot vote; tampered post-hash
// payload is rolled back; conflicting finalized block is rejected
// ---------------------------------------------------------------------

#[tokio::test]
async fn gate1_diverged_replica_and_tampered_payload_rejected() {
    let (validators, replicas) = make_replicas();
    fund_genesis(&replicas, &validators).await;
    let ts = base_ts() + 1;
    let mut sequences = HashMap::new();
    let txs = height_txs(1, &mut sequences);
    // Height 1 proposer is validators[1].
    let proposal = build_proposal(&replicas[1], &validators, 1, ts, &txs, &[], &[]).await;

    // A replica whose genesis differs by 1 base unit for one user has a
    // different prev-state hash and computes a different post-state
    // hash: under on_proposal rules it must not prevote.
    let diverged = make_replica(3, &validators);
    fund_genesis(std::slice::from_ref(&diverged), &validators).await;
    diverged.state.create_account(addr(222), 1).await;
    assert_ne!(state_hash(&diverged).await, proposal.module_state_hash_prev);
    let diverged_post = {
        let _guard = execution_guard().await;
        speculative_execute_with_context(
            &diverged.state,
            None,
            None,
            &txs,
            &[],
            1,
            ts,
            Some(&validators[1]),
            None,
        )
        .await
        .unwrap()
        .post_state_hash
    };
    assert_ne!(diverged_post, proposal.module_state_hash_post);

    // Tampered post-state hash payload: block hash recomputed to match
    // the lie and 7 genuine precommits for that hash — apply must still
    // fail at execution-vs-commitment check and leave state untouched.
    let wrong_post = "0x000000000000000000000000000000000000000000000000000000000000dead";
    let mut evil_block = Block::new(1, proposal.prev_hash.clone(), validators[1].clone());
    evil_block.timestamp = ts;
    evil_block.hash = evil_block.calculate_hash();
    for tx in &txs {
        evil_block.add_transaction(tx.clone());
    }
    evil_block.set_module_state_hashes(
        proposal.module_state_hash_prev.clone(),
        wrong_post.to_string(),
    );
    let evil_payload = BlockPayload {
        height: 1,
        hash: evil_block.hash.clone(),
        prev_hash: proposal.prev_hash.clone(),
        timestamp: ts,
        proposer: validators[1].clone(),
        block_proposer: None,
        round: 0,
        txs: proposal.txs.clone(),
        precommits: votes_for(
            &(0..7).collect::<Vec<_>>(),
            VotePhase::Precommit,
            1,
            0,
            &evil_block.hash,
            wrong_post,
        ),
        module_ops: Vec::new(),
        module_state_hash_prev: proposal.module_state_hash_prev.clone(),
        module_state_hash: String::new(),
        module_state_hash_post: wrong_post.to_string(),
        last_commit_signers: Vec::new(),
    };
    let before_hash = state_hash(&replicas[0]).await;
    let before_balance = replicas[0].state.get_balance(&addr(USER_SEEDS[0])).await;
    let err = replicas[0]
        .node
        .apply_block_payload(evil_payload, true)
        .await
        .unwrap_err();
    assert!(err.contains("post-state hash mismatch"), "{}", err);
    assert_eq!(replicas[0].state.latest_block().await.unwrap().height, 0);
    assert_eq!(state_hash(&replicas[0]).await, before_hash);
    assert_eq!(
        replicas[0].state.get_balance(&addr(USER_SEEDS[0])).await,
        before_balance,
        "rolled-back apply must not move balances"
    );

    // Finalize the genuine block on replica 0, then a conflicting
    // block at the same height is rejected as conflicting.
    let good_payload = BlockPayload {
        height: 1,
        hash: proposal.block_hash.clone(),
        prev_hash: proposal.prev_hash.clone(),
        timestamp: ts,
        proposer: validators[1].clone(),
        block_proposer: None,
        round: 0,
        txs: proposal.txs.clone(),
        precommits: votes_for(
            &(0..7).collect::<Vec<_>>(),
            VotePhase::Precommit,
            1,
            0,
            &proposal.block_hash,
            &proposal.module_state_hash_post,
        ),
        module_ops: Vec::new(),
        module_state_hash_prev: proposal.module_state_hash_prev.clone(),
        module_state_hash: String::new(),
        module_state_hash_post: proposal.module_state_hash_post.clone(),
        last_commit_signers: Vec::new(),
    };
    replicas[0]
        .node
        .apply_block_payload(good_payload, true)
        .await
        .unwrap();
    assert_eq!(
        state_hash(&replicas[0]).await,
        proposal.module_state_hash_post
    );
    // Re-applying the same finalized block is idempotent...
    let again = BlockPayload {
        height: 1,
        hash: proposal.block_hash.clone(),
        prev_hash: proposal.prev_hash.clone(),
        timestamp: ts,
        proposer: validators[1].clone(),
        block_proposer: None,
        round: 0,
        txs: proposal.txs.clone(),
        precommits: Vec::new(),
        module_ops: Vec::new(),
        module_state_hash_prev: proposal.module_state_hash_prev.clone(),
        module_state_hash: String::new(),
        module_state_hash_post: proposal.module_state_hash_post.clone(),
        last_commit_signers: Vec::new(),
    };
    replicas[0]
        .node
        .apply_block_payload(again, true)
        .await
        .unwrap();
    // ...but a different hash at height 1 conflicts.
    let conflict = BlockPayload {
        height: 1,
        hash: "0xconflictingfinalized".to_string(),
        prev_hash: proposal.prev_hash.clone(),
        timestamp: ts,
        proposer: validators[1].clone(),
        block_proposer: None,
        round: 0,
        txs: Vec::new(),
        precommits: Vec::new(),
        module_ops: Vec::new(),
        module_state_hash_prev: String::new(),
        module_state_hash: String::new(),
        module_state_hash_post: String::new(),
        last_commit_signers: Vec::new(),
    };
    let err = replicas[0]
        .node
        .apply_block_payload(conflict, true)
        .await
        .unwrap_err();
    assert!(err.contains("conflicting block"), "{}", err);
    assert_eq!(
        state_hash(&replicas[0]).await,
        proposal.module_state_hash_post
    );
}
