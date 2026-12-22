#![allow(dead_code)]

//! Governance RPC (Postgres + in-memory backends; batch 20 added
//! the in-memory store so governance-op determinism is provable
//! in-process — validation/escrow/tally logic is shared, only the
//! persistence seams branch, with identical error strings).
//!
//! All SQL in this module is parameterized (`$1`, `$2`, ...) and runs
//! through `WorldState::with_db_unit` (phase 6): inside block apply /
//! speculative execution each unit is a SAVEPOINT in the ambient block
//! transaction, so governance writes commit/roll back atomically with
//! the block (the old raw `pool()` queries autocommitted and survived
//! rollbacks). Balance transfers (escrow/refund/payout) stay outside
//! the units — they join the ambient transaction through their own
//! savepoint via `WorldState::transfer_balance`. No user input is ever
//! interpolated into a query string. On the in-memory backend the
//! same records live in `WorldState`'s memory store (batch 20),
//! bound into `module_state_hash` identically to the PG rows.
//!
//! ## Escrow funding model
//!
//! The treasury is the internal account [`GOVERNANCE_TREASURY`]
//! (`system:governance:treasury`). It is *not* a bech32 `nusa1...`
//! address, so it cannot be funded by the dev faucet or genesis
//! allocations (both only accept `nusa1...`). Instead proposals are
//! self-funded by escrow:
//!
//! 1. `create_proposal` with `amount > 0` first transfers `amount` from
//!    the proposer into the treasury escrow, and only then inserts the
//!    proposal row. If the escrow transfer fails (insufficient balance)
//!    no proposal is created. If the insert fails after a successful
//!    escrow, the escrow is refunded to the proposer.
//! 2. `execute_proposal` on a passed proposal pays `amount` from the
//!    treasury escrow to the recipient. If that transfer fails (e.g.
//!    escrow drained) the proposal is put back to `active` — it is
//!    never marked executed without payment.
//! 3. A proposal that ends without passing (majority or quorum) is
//!    marked `rejected` and its escrow is refunded to the proposer.
//!    `cancel_proposal` (proposer only, while `active`) does the same.
//!    Note the refund/rejection happens when `execute_proposal` (or
//!    cancel) is called after voting ends; until then the escrow stays
//!    locked in the treasury.
//!
//! All proposals share one pooled treasury account; there is no
//! per-proposal sub-account. Accounting relies on the proposal rows
//! (amount/status) plus the claim-then-pay status transitions below,
//! which prevent double execution / double refund under concurrency.
//! A crash between claiming `executing` and marking `executed` leaves
//! the proposal in `executing` for manual reconciliation (it cannot be
//! re-executed automatically, by design, to avoid double payment).
//!
//! ## Voting model
//!
//! One account, one vote: `votes_for` / `votes_against` increment by 1
//! per voter, enforced by `UNIQUE(proposal_id, voter)` in
//! `governance_votes` (schema has no weight column). There is no
//! balance/stake weighting or snapshot — batch 30 adds a Sybil
//! cost (minimum voter balance, production quorum floor 3,
//! zero-period instant-execute banned in production; all bound
//! into the consensus config hash), but production governance
//! still needs stake-weighted, snapshot-based voting and
//! signed votes before real value depends on it. Likewise `executor` / cancel caller are plain
//! strings here: this layer has no signature auth and must stay behind
//! the RPC API key / trusted-RPC boundary, never exposed raw.
//!
//! ## Timing / dev mode
//!
//! `voting_period_days` defaults to 7. `0` is an explicit dev mode:
//! `voting_ends_at == created_at`, voting stays open while the proposal
//! is `active`, and `execute_proposal` may run immediately. A failed
//! execute in zero-period mode is non-terminal (more votes may still
//! arrive). For a normal period, votes after `voting_ends_at` are
//! rejected, execute before it is rejected, and a failed execute after
//! it is terminal (`rejected` + escrow refund).
//!
//! ## Environment
//!
//! - `GOVERNANCE_MIN_PROPOSER_BALANCE`: anti-spam minimum proposer
//!   balance in base units (1 NUSA = 1_000_000_000_000 units).
//!   Default 1 NUSA (lowered from the old hardcoded 100 NUSA so a
//!   faucet-funded dev account can propose). The proposer must also
//!   cover the escrow `amount` itself.
//! - `GOVERNANCE_QUORUM`: minimum total votes (for + against) required
//!   to execute. Default 1. Majority (`votes_for > votes_against`) is
//!   always required as well.

use bigdecimal::BigDecimal;
use num_traits::ToPrimitive;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use std::sync::Arc;

use crate::core::WorldState;

/// Internal escrow account holding proposal funds between creation and
/// execution/refund. Not a `nusa1...` address; see module docs.
pub const GOVERNANCE_TREASURY: &str = "system:governance:treasury";

/// 1 NUSA in base units.
const UNITS_PER_NUSA: u128 = 1_000_000_000_000;
/// Default anti-spam proposer minimum: 1 NUSA.
const DEFAULT_MIN_PROPOSER_BALANCE: u128 = UNITS_PER_NUSA;
/// Default quorum: at least one vote cast (dev). Production
/// floor is higher — see `resolve_quorum`.
const DEFAULT_QUORUM: i64 = 1;
/// Batch 30: production quorum floor. One Sybil account must
/// never be able to pass a proposal alone on a production
/// network; 3 is an interim safe default, final governance
/// parameters remain the Director's decision.
pub const PRODUCTION_MIN_QUORUM: i64 = 3;
/// Batch 30: default minimum voter balance (1 NUSA). Voting
/// used to be free for any fresh account, so Sybil votes cost
/// nothing; now each voting account must hold real balance,
/// making vote count cost linear in locked-up funds. This is
/// a Sybil *cost*, not stake-weighting (still 1 account 1
/// vote, documented honestly).
pub const DEFAULT_MIN_VOTER_BALANCE: u128 = UNITS_PER_NUSA;
const DEFAULT_VOTING_PERIOD_DAYS: i64 = 7;
const MAX_VOTING_PERIOD_DAYS: i64 = 3650;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateProposalRequest {
    pub title: String,
    pub description: String,
    pub proposer: String,
    pub amount: Option<u128>,
    pub recipient: Option<String>,
    pub voting_period_days: Option<i64>, // Default: 7 days; 0 = dev mode
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoteRequest {
    pub proposal_id: i64,
    pub voter: String,
    pub vote_for: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: i64,
    pub title: String,
    pub description: String,
    pub proposer: String,
    pub amount: u128,
    pub recipient: Option<String>,
    pub votes_for: i64,
    pub votes_against: i64,
    pub status: String,
    pub created_at: String,
    pub voting_ends_at: String,
    pub executed_at: Option<String>,
}

/// Row shape shared by every proposal SELECT/RETURNING in this module.
/// Timestamps are cast to text in SQL (sqlx is built without the chrono
/// feature), and `voting_ended` / `zero_period` are computed by Postgres
/// so no timestamp parsing happens in Rust.
#[derive(Debug, FromRow)]
struct ProposalRow {
    id: i64,
    title: String,
    description: String,
    proposer: String,
    amount: BigDecimal,
    recipient: Option<String>,
    votes_for: i64,
    votes_against: i64,
    status: String,
    created_at: String,
    voting_ends_at: String,
    executed_at: Option<String>,
    voting_ended: bool,
    zero_period: bool,
}

impl ProposalRow {
    /// Batch 39 fail-closed: a corrupt (negative /
    /// fractional / overflowing) proposal amount is not 0 —
    /// executing/cancelling at 0 would mark the proposal
    /// terminal and strand the escrowed funds forever.
    fn amount_u128(&self) -> Result<u128, String> {
        if !self.amount.is_integer() {
            return Err(format!(
                "corrupt governance_proposals.amount for proposal {}: {}",
                self.id, self.amount
            ));
        }
        self.amount.to_u128().ok_or_else(|| {
            format!(
                "corrupt governance_proposals.amount for proposal {}: {}",
                self.id, self.amount
            )
        })
    }

    fn to_json(&self) -> Result<serde_json::Value, String> {
        Ok(json!({
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "proposer": self.proposer,
            "amount": amount_json(self.amount_u128()?),
            "recipient": self.recipient,
            "votes_for": self.votes_for,
            "votes_against": self.votes_against,
            "status": self.status,
            "created_at": self.created_at,
            "voting_ends_at": self.voting_ends_at,
            "executed_at": self.executed_at,
        }))
    }
}

/// JSON number when the amount fits in u64 (the normal case, matching the
/// historical response shape), decimal string otherwise instead of
/// silently truncating.
fn amount_json(amount: u128) -> serde_json::Value {
    match u64::try_from(amount) {
        Ok(v) => json!(v),
        Err(_) => json!(amount.to_string()),
    }
}

/// Minimum address sanity: bech32 `nusa1...` shape, rejecting `0x...`
/// and other formats. Full bech32 checksum validation lives in
/// `NusaTxV1::address_to_bytes`; the prefix/charset check here matches
/// what the task specifies for governance accounts.
fn validate_nusa_address(field: &str, address: &str) -> Result<(), String> {
    let valid = address.starts_with("nusa1")
        && address.len() >= 10
        && address.len() <= 100
        && address
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if valid {
        Ok(())
    } else {
        Err(format!(
            "Invalid {} address: expected bech32 nusa1... address",
            field
        ))
    }
}

/// Phase 4 deterministic clock: block timestamp during replicated
/// execution, wall clock for reads. All governance timestamps and
/// voting-ended decisions derive from this, never DB NOW(), so every
/// validator (and a later sync replay) computes identical state.
fn det_now() -> i64 {
    crate::core::module_log::deterministic_now_secs()
}

pub fn resolve_min_proposer_balance(raw: Option<&str>, production: bool) -> u128 {
    let v = raw.and_then(|r| r.trim().parse::<u128>().ok())
        .unwrap_or(DEFAULT_MIN_PROPOSER_BALANCE)
        .min(crate::core::state::MAX_SUPPLY);
    if production { v.max(DEFAULT_MIN_PROPOSER_BALANCE) } else { v }
}
fn min_proposer_balance() -> Result<u128, String> {
    Ok(resolve_min_proposer_balance(
        std::env::var("GOVERNANCE_MIN_PROPOSER_BALANCE").ok().as_deref(), production(),
    ))
}

fn production() -> bool {
    crate::consensus::p2p::production_network(&|k| std::env::var(k).ok())
}

/// Batch 30: resolve governance quorum. Dev default 1 (tests/
/// local), production default AND floor
/// `PRODUCTION_MIN_QUORUM` — an explicit env value below the
/// floor is clamped up in production, never honored.
pub fn resolve_quorum(raw: Option<&str>, production: bool) -> Result<i64, String> {
    let parsed = match raw {
        Some(v) => {
            let value = v.trim().parse::<i64>().map_err(|_| {
                "Invalid GOVERNANCE_QUORUM: expected a non-negative integer".to_string()
            })?;
            if value < 0 {
                return Err(
                    "Invalid GOVERNANCE_QUORUM: expected a non-negative integer".to_string(),
                );
            }
            value
        }
        None => {
            if production {
                PRODUCTION_MIN_QUORUM
            } else {
                DEFAULT_QUORUM
            }
        }
    };
    Ok(if production {
        parsed.max(PRODUCTION_MIN_QUORUM)
    } else {
        parsed
    }
    .min(1_000_000))
}

fn quorum() -> Result<i64, String> {
    resolve_quorum(
        std::env::var("GOVERNANCE_QUORUM").ok().as_deref(),
        production(),
    )
}

/// Batch 30: resolve minimum voter balance. Default 1 NUSA
/// everywhere; explicit `0` is a dev-only opt-out and is
/// clamped back to the default in production.
pub fn resolve_min_voter_balance(
    raw: Option<&str>,
    production: bool,
) -> Result<u128, String> {
    let parsed = match raw {
        Some(v) => v.trim().parse::<u128>().map_err(|_| {
            "Invalid GOVERNANCE_MIN_VOTER_BALANCE: expected base units \
             (1 NUSA = 1000000000000)"
                .to_string()
        })?,
        None => DEFAULT_MIN_VOTER_BALANCE,
    };
    Ok(if production {
        parsed.max(DEFAULT_MIN_VOTER_BALANCE)
    } else {
        parsed
    }
    .min(crate::core::state::MAX_SUPPLY))
}

fn min_voter_balance() -> Result<u128, String> {
    resolve_min_voter_balance(
        std::env::var("GOVERNANCE_MIN_VOTER_BALANCE").ok().as_deref(),
        production(),
    )
}

/// Batch 30: zero-period (instant-execute) proposals are a dev
/// convenience. In production they are never allowed — a
/// proposal must have a real voting window so other voters
/// can react before escrow pays out.
pub fn resolve_zero_period_allowed(raw: Option<&str>, production: bool) -> bool {
    if production {
        return false;
    }
    !matches!(raw, Some("0") | Some("false") | Some("FALSE"))
}

fn zero_period_allowed() -> bool {
    resolve_zero_period_allowed(
        std::env::var("GOVERNANCE_ALLOW_ZERO_PERIOD").ok().as_deref(),
        production(),
    )
}

pub struct GovernanceRpc {
    state: Arc<WorldState>,
}

impl Clone for GovernanceRpc {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

impl GovernanceRpc {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self { state }
    }

    /// Batch 20: in-memory record -> the same row shape the PG
    /// SELECTs return (timestamps rendered PG-text UTC,
    /// voting_ended/zero_period computed from the deterministic
    /// clock exactly as the SQL expressions do).
    fn row_from_record(
        rec: crate::core::state::GovernanceProposalRecord,
        now_epoch: i64,
    ) -> ProposalRow {
        ProposalRow {
            id: rec.id,
            title: rec.title,
            description: rec.description,
            proposer: rec.proposer,
            amount: BigDecimal::from(rec.amount),
            recipient: rec.recipient,
            votes_for: rec.votes_for,
            votes_against: rec.votes_against,
            status: rec.status,
            created_at: crate::core::state::format_epoch_pg_text(rec.created_epoch),
            voting_ends_at: crate::core::state::format_epoch_pg_text(rec.voting_ends_epoch),
            executed_at: rec
                .executed_epoch
                .map(crate::core::state::format_epoch_pg_text),
            voting_ended: now_epoch >= rec.voting_ends_epoch,
            zero_period: rec.voting_ends_epoch <= rec.created_epoch + 1,
        }
    }

    async fn fetch_proposal(
        &self,
        proposal_id: i64,
    ) -> Result<Option<ProposalRow>, String> {
        if !self.state.is_postgres() {
            let now = det_now();
            return Ok(self
                .state
                .governance_proposal(proposal_id)
                .await?
                .map(|rec| Self::row_from_record(rec, now)));
        }
        let now = det_now() as f64;
        // Static query text; the id is bound as $1. Owned captures
        // only: with_db_unit bodies must not borrow the handler.
        self.state
            .with_db_unit(move |conn| {
                Box::pin(async move {
                    sqlx::query_as::<_, ProposalRow>(
                        "SELECT id, title, description, proposer, amount, recipient, \
                         votes_for, votes_against, status, created_at::text AS created_at, \
                         voting_ends_at::text AS voting_ends_at, \
                         executed_at::text AS executed_at, \
                         (to_timestamp($2::double precision) >= voting_ends_at) AS voting_ended, \
                         (voting_ends_at <= created_at + INTERVAL '1 second') AS zero_period \
                         FROM governance_proposals WHERE id = $1",
                    )
                    .bind(proposal_id)
                    .bind(now)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| {
                        format!("Failed to load proposal {}: {}", proposal_id, e)
                    })
                })
            })
            .await
    }

    /// Atomically move a proposal from `from_status` to `to_status`.
    /// Returns false when another caller already claimed it. Both
    /// statuses are bound parameters, never interpolated.
    async fn transition_status(
        &self,
        proposal_id: i64,
        from_status: &str,
        to_status: &str,
    ) -> Result<bool, String> {
        if !self.state.is_postgres() {
            return self
                .state
                .governance_transition_status(proposal_id, from_status, to_status)
                .await;
        }
        let from_status = from_status.to_string();
        let to_status = to_status.to_string();
        self.state
            .with_db_unit(move |conn| {
                Box::pin(async move {
                    let result = sqlx::query(
                        "UPDATE governance_proposals SET status = $1 \
                         WHERE id = $2 AND status = $3",
                    )
                    .bind(&to_status)
                    .bind(proposal_id)
                    .bind(&from_status)
                    .execute(&mut *conn)
                    .await
                    .map_err(|e| {
                        format!(
                            "Failed to update proposal {} status: {}",
                            proposal_id, e
                        )
                    })?;
                    Ok(result.rows_affected() == 1)
                })
            })
            .await
    }

    /// Refund escrowed funds from the treasury to the proposer.
    async fn refund_escrow(&self, proposer: &str, amount: u128) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        self.state
            .transfer_balance(GOVERNANCE_TREASURY, proposer, amount)
            .await
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "Escrow refund of {} units from {} to proposer {} failed: {}",
                    amount, GOVERNANCE_TREASURY, proposer, e
                )
            })
    }

    /// Create a new governance proposal, escrowing `amount` from the
    /// proposer into the treasury first (see module docs).
    pub async fn create_proposal(
        &self,
        req: CreateProposalRequest,
    ) -> Result<serde_json::Value, String> {

        let title = req.title.trim().to_string();
        let description = req.description.trim().to_string();
        if title.is_empty() || title.chars().count() > 200 {
            return Err("Proposal title must be 1-200 characters".to_string());
        }
        if description.is_empty() || description.chars().count() > 5000 {
            return Err("Proposal description must be 1-5000 characters".to_string());
        }
        validate_nusa_address("proposer", &req.proposer)?;

        let amount = req.amount.unwrap_or(0);
        let recipient = req
            .recipient
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_string);
        if let Some(recipient) = &recipient {
            validate_nusa_address("recipient", recipient)?;
        }
        if amount > 0 && recipient.is_none() {
            return Err("Proposal with amount > 0 requires a nusa1... recipient".to_string());
        }

        let voting_period_days = req.voting_period_days.unwrap_or(DEFAULT_VOTING_PERIOD_DAYS);
        if voting_period_days == 0 && !zero_period_allowed() {
            return Err(
                "voting_period_days=0 (instant execute) is disabled on production                  networks; use at least 1 day"
                    .to_string(),
            );
        }
        if !(0..=MAX_VOTING_PERIOD_DAYS).contains(&voting_period_days) {
            return Err(format!(
                "voting_period_days must be between 0 and {}",
                MAX_VOTING_PERIOD_DAYS
            ));
        }

        // Anti-spam minimum (env-configurable, default 1 NUSA) plus the
        // proposer must actually cover the escrow amount.
        let min_balance = min_proposer_balance()?;
        let balance = self.state.try_get_balance(&req.proposer).await?.unwrap_or(0);
        if balance < min_balance {
            return Err(format!(
                "Proposer must have at least {} units ({} NUSA) to create proposals; \
                 balance is {} units",
                min_balance,
                min_balance / UNITS_PER_NUSA,
                balance
            ));
        }
        if balance < amount {
            return Err(format!(
                "Proposer balance {} units cannot cover escrow amount {} units",
                balance, amount
            ));
        }

        // Escrow first: if this fails, no proposal row is created.
        if amount > 0 {
            self.state
                .transfer_balance(&req.proposer, GOVERNANCE_TREASURY, amount)
                .await
                .map_err(|e| format!("Failed to escrow proposal amount: {}", e))?;
        }

        // Insert as one db unit (savepoint inside the ambient
        // block transaction); the escrow transfer above and any
        // refund below stay outside the unit. In-memory backend
        // (batch 20): same record in the memory store; the ambient
        // clone/rollback covers it like the PG transaction does.
        let proposer = req.proposer.clone();
        let now = det_now() as f64;
        let insert = if !self.state.is_postgres() {
            let now_epoch = det_now();
            self.state
                .governance_insert_proposal(
                    &title,
                    &description,
                    &proposer,
                    amount,
                    recipient.as_deref(),
                    now_epoch,
                    now_epoch + voting_period_days * 86_400,
                )
                .await
                .map(|rec| Self::row_from_record(rec, now_epoch))
        } else {
            self
            .state
            .with_db_unit(move |conn| {
                Box::pin(async move {
                    sqlx::query_as::<_, ProposalRow>(
                        "INSERT INTO governance_proposals \
                         (title, description, proposer, amount, recipient, created_at, voting_ends_at) \
                         VALUES ($1, $2, $3, $4, $5, to_timestamp($7::double precision), \
                                 to_timestamp($7::double precision + ($6::bigint * 86400))) \
                         RETURNING id, title, description, proposer, amount, recipient, \
                         votes_for, votes_against, status, created_at::text AS created_at, \
                         voting_ends_at::text AS voting_ends_at, \
                         executed_at::text AS executed_at, \
                         (to_timestamp($7::double precision) >= voting_ends_at) AS voting_ended, \
                         (voting_ends_at <= created_at + INTERVAL '1 second') AS zero_period",
                    )
                    .bind(&title)
                    .bind(&description)
                    .bind(&proposer)
                    .bind(BigDecimal::from(amount))
                    .bind(&recipient)
                    .bind(voting_period_days)
                    .bind(now)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())
                })
            })
            .await
        };

        let row = match insert {
            Ok(row) => row,
            Err(e) => {
                // Roll the escrow back so a failed insert never strands
                // the proposer's funds in the treasury.
                if let Err(refund_err) = self.refund_escrow(&req.proposer, amount).await {
                    return Err(format!(
                        "Failed to create proposal: {}. {} \
                         Funds remain in {} and need manual recovery.",
                        e, refund_err, GOVERNANCE_TREASURY
                    ));
                }
                return Err(format!("Failed to create proposal: {}", e));
            }
        };

        Ok(json!({
            "proposal_id": row.id,
            "title": row.title,
            "proposer": row.proposer,
            "amount": amount_json(amount),
            "recipient": row.recipient,
            "escrow_account": GOVERNANCE_TREASURY,
            "status": row.status,
            "voting_ends_at": row.voting_ends_at,
            "message": "Proposal created successfully; amount escrowed in treasury"
        }))
    }

    /// Vote on a proposal. One account, one vote (weight 1), enforced
    /// by `UNIQUE(proposal_id, voter)`; see module docs.
    pub async fn vote(&self, req: VoteRequest) -> Result<serde_json::Value, String> {
        validate_nusa_address("voter", &req.voter)?;
        // Batch 30 Sybil cost: voter must hold a minimum real
        // balance (deterministic: balance is replicated state,
        // checked identically on every validator at execution).
        let min_voter = min_voter_balance()?;
        if min_voter > 0 {
            let balance = self.state.try_get_balance(&req.voter).await?.unwrap_or(0);
            if balance < min_voter {
                return Err(format!(
                    "Voter must hold at least {} units ({} NUSA) to vote;                      balance is {} units",
                    min_voter,
                    min_voter / UNITS_PER_NUSA,
                    balance
                ));
            }
        }
        let proposal_id = req.proposal_id;
        let voter = req.voter.clone();
        let vote_for = req.vote_for;
        if !self.state.is_postgres() {
            let tally = self
                .state
                .governance_record_vote(proposal_id, &voter, vote_for, det_now())
                .await?;
            return Ok(json!({
                "success": true,
                "proposal_id": req.proposal_id,
                "voter": req.voter,
                "vote": if req.vote_for { "FOR" } else { "AGAINST" },
                "voting_power": 1,
                "votes_for": tally.0,
                "votes_against": tally.1,
                "message": "Vote recorded successfully"
            }));
        }
        let now = det_now() as f64;
        // Whole vote (lock proposal, insert vote, bump tally) as
        // one db unit: a savepoint inside the ambient block
        // transaction, its own transaction outside it. Any error
        // rolls the unit back, exactly like the old explicit tx.
        let tally: (i64, i64) = self
            .state
            .with_db_unit(move |conn| {
                Box::pin(async move {
                    let proposal = sqlx::query_as::<_, ProposalRow>(
                        "SELECT id, title, description, proposer, amount, recipient, \
                         votes_for, votes_against, status, created_at::text AS created_at, \
                         voting_ends_at::text AS voting_ends_at, \
                         executed_at::text AS executed_at, \
                         (to_timestamp($2::double precision) >= voting_ends_at) AS voting_ended, \
                         (voting_ends_at <= created_at + INTERVAL '1 second') AS zero_period \
                         FROM governance_proposals WHERE id = $1 FOR UPDATE",
                    )
                    .bind(proposal_id)
                    .bind(now)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(|e| {
                        format!("Failed to load proposal {}: {}", proposal_id, e)
                    })?
                    .ok_or_else(|| "Proposal not found".to_string())?;

                    if proposal.status != "active" {
                        return Err(format!(
                            "Proposal is not active (status: {})",
                            proposal.status
                        ));
                    }
                    // Zero-period (dev) proposals stay open for
                    // voting while active; normal proposals close
                    // at voting_ends_at.
                    if proposal.voting_ended && !proposal.zero_period {
                        return Err(format!(
                            "Voting period has ended (voting_ends_at: {})",
                            proposal.voting_ends_at
                        ));
                    }

                    // UNIQUE(proposal_id, voter) is the authority
                    // on double voting; a 23505 here means this
                    // voter already voted.
                    let insert_vote = sqlx::query(
                        "INSERT INTO governance_votes (proposal_id, voter, vote_for, created_at) \
                         VALUES ($1, $2, $3, to_timestamp($4::double precision))",
                    )
                    .bind(proposal_id)
                    .bind(&voter)
                    .bind(vote_for)
                    .bind(now)
                    .execute(&mut *conn)
                    .await;
                    if let Err(e) = insert_vote {
                        let is_unique_violation = e
                            .as_database_error()
                            .and_then(|db_err| db_err.code())
                            .map(|code| code == "23505")
                            .unwrap_or(false);
                        if is_unique_violation {
                            return Err(
                                "Voter has already voted on this proposal"
                                    .to_string(),
                            );
                        }
                        return Err(format!("Failed to record vote: {}", e));
                    }

                    // Two static statements (no interpolated
                    // column name); each increments the tally by 1.
                    let tally: (i64, i64) = if vote_for {
                        sqlx::query_as(
                            "UPDATE governance_proposals \
                             SET votes_for = votes_for + 1 \
                             WHERE id = $1 AND status = 'active' \
                             RETURNING votes_for, votes_against",
                        )
                        .bind(proposal_id)
                        .fetch_one(&mut *conn)
                        .await
                    } else {
                        sqlx::query_as(
                            "UPDATE governance_proposals \
                             SET votes_against = votes_against + 1 \
                             WHERE id = $1 AND status = 'active' \
                             RETURNING votes_for, votes_against",
                        )
                        .bind(proposal_id)
                        .fetch_one(&mut *conn)
                        .await
                    }
                    .map_err(|e| format!("Failed to update vote tally: {}", e))?;
                    Ok(tally)
                })
            })
            .await?;

        Ok(json!({
            "success": true,
            "proposal_id": req.proposal_id,
            "voter": req.voter,
            "vote": if req.vote_for { "FOR" } else { "AGAINST" },
            "voting_power": 1,
            "votes_for": tally.0,
            "votes_against": tally.1,
            "message": "Vote recorded successfully"
        }))
    }

    /// Get proposal details.
    pub async fn get_proposal(&self, proposal_id: i64) -> Result<serde_json::Value, String> {
        let row = self
            .fetch_proposal(proposal_id)
            .await?
            .ok_or_else(|| "Proposal not found".to_string())?;
        row.to_json()
    }

    /// Get all proposals (with optional status filter), newest first.
    pub async fn get_proposals(&self, status: Option<String>) -> Result<serde_json::Value, String> {
        if !self.state.is_postgres() {
            let now = det_now();
            let rows = self.state.governance_proposals(status.as_deref()).await?;
            let proposals: Vec<serde_json::Value> = rows
                .into_iter()
                .map(|rec| Self::row_from_record(rec, now).to_json())
                .collect::<Result<Vec<_>, String>>()?;
            return Ok(json!({
                "proposals": proposals,
                "count": proposals.len()
            }));
        }
        let now = det_now() as f64;
        let rows: Vec<ProposalRow> = self
            .state
            .with_db_unit(move |conn| {
                Box::pin(async move {
                    sqlx::query_as::<_, ProposalRow>(
                        "SELECT id, title, description, proposer, amount, recipient, \
                         votes_for, votes_against, status, created_at::text AS created_at, \
                         voting_ends_at::text AS voting_ends_at, \
                         executed_at::text AS executed_at, \
                         (to_timestamp($2::double precision) >= voting_ends_at) AS voting_ended, \
                         (voting_ends_at <= created_at + INTERVAL '1 second') AS zero_period \
                         FROM governance_proposals \
                         WHERE ($1::text IS NULL OR status = $1) \
                         ORDER BY id DESC LIMIT 100",
                    )
                    .bind(&status)
                    .bind(now)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| format!("Failed to list proposals: {}", e))
                })
            })
            .await?;

        let proposals: Vec<serde_json::Value> = rows
            .iter()
            .map(|row| row.to_json())
            .collect::<Result<Vec<_>, String>>()?;
        Ok(json!({
            "proposals": proposals,
            "count": proposals.len()
        }))
    }

    /// Execute a proposal whose voting has ended (or a zero-period dev
    /// proposal). Requires majority and quorum; pays the escrowed
    /// amount from the treasury to the recipient. Terminal failure
    /// (normal period, voting over, not passed) marks the proposal
    /// `rejected` and refunds the escrow to the proposer.
    pub async fn execute_proposal(
        &self,
        proposal_id: i64,
        executor: String,
    ) -> Result<serde_json::Value, String> {
        let proposal = self
            .fetch_proposal(proposal_id)
            .await?
            .ok_or_else(|| "Proposal not found".to_string())?;

        if proposal.status != "active" {
            return Err(format!(
                "Proposal cannot be executed (status: {})",
                proposal.status
            ));
        }
        if !proposal.voting_ended && !proposal.zero_period {
            return Err(format!(
                "Voting period has not ended yet (voting_ends_at: {})",
                proposal.voting_ends_at
            ));
        }

        let amount = proposal.amount_u128()?;
        let required_quorum = quorum()?;
        // Batch 7: the single tally rule lives in core::governance.
        let outcome = crate::core::governance::tally(
            proposal.votes_for,
            proposal.votes_against,
            required_quorum,
        );

        if !outcome.passed() {
            let reason = outcome.failure_reason().unwrap_or_default();
            // Zero-period dev proposals can still collect votes while
            // active, so a failed execute there is non-terminal (use
            // cancel_proposal to abandon one and recover the escrow).
            if proposal.zero_period {
                return Err(format!("Proposal has not passed yet: {}", reason));
            }
            // Terminal: claim active -> rejected, then refund escrow.
            if !self
                .transition_status(proposal_id, "active", "rejected")
                .await?
            {
                return Err("Proposal is no longer active (concurrent update)".to_string());
            }
            if let Err(refund_err) = self.refund_escrow(&proposal.proposer, amount).await {
                // Put it back to active so the rejection/refund can be
                // retried instead of stranding the escrow as 'rejected'.
                let _ = self
                    .transition_status(proposal_id, "rejected", "active")
                    .await;
                return Err(format!(
                    "Proposal did not pass: {}. {} Proposal left active for retry.",
                    reason, refund_err
                ));
            }
            // Batch 23: terminal rejection is a successful,
            // state-changing execution (status -> rejected +
            // escrow refund), so it must return Ok — returning
            // Err would make the per-op savepoint roll the
            // rejection/refund back and the proposal could never
            // reach its terminal state.
            return Ok(json!({
                "success": true,
                "executed": false,
                "proposal_id": proposal_id,
                "status": "rejected",
                "amount_refunded": amount_json(amount),
                "message": format!(
                    "Proposal did not pass: {}. Escrow refunded to proposer.",
                    reason
                )
            }));
        }

        if amount > 0 && proposal.recipient.is_none() {
            return Err(
                "Proposal has amount > 0 but no recipient; cancel it to refund the escrow"
                    .to_string(),
            );
        }

        // Claim before paying so a concurrent execute cannot double-pay.
        if !self
            .transition_status(proposal_id, "active", "executing")
            .await?
        {
            return Err("Proposal is no longer active (concurrent update)".to_string());
        }

        if amount > 0 {
            let recipient = proposal.recipient.as_deref().unwrap_or_default();
            if let Err(e) = self
                .state
                .transfer_balance(GOVERNANCE_TREASURY, recipient, amount)
                .await
            {
                // Payment failed: proposal stays unexecuted (back to
                // active) with its escrow claim intact.
                let _ = self
                    .transition_status(proposal_id, "executing", "active")
                    .await;
                return Err(format!(
                    "Failed to pay {} units from {} to recipient {}: {}. \
                     Proposal left active and unexecuted.",
                    amount, GOVERNANCE_TREASURY, recipient, e
                ));
            }
        }

        let now = det_now() as f64;
        // Batch 20: normalize both backends to Result<bool, String>
        // (true = the executing row was marked executed).
        let marked: Result<bool, String> = if !self.state.is_postgres() {
            self.state
                .governance_mark_executed(proposal_id, det_now())
                .await
        } else {
            self.state
                .with_db_unit(move |conn| {
                    Box::pin(async move {
                        sqlx::query(
                            "UPDATE governance_proposals \
                             SET status = 'executed', executed_at = to_timestamp($2::double precision) \
                             WHERE id = $1 AND status = 'executing'",
                        )
                        .bind(proposal_id)
                        .bind(now)
                        .execute(&mut *conn)
                        .await
                        .map_err(|e| e.to_string())
                    })
                })
                .await
                .map(|result| result.rows_affected() == 1)
        };
        match marked {
            Ok(true) => {}
            Ok(_) => {
                return Err(format!(
                    "Proposal {} payment was sent but marking it executed matched no row; \
                     do not re-execute, reconcile manually",
                    proposal_id
                ));
            }
            Err(e) => {
                return Err(format!(
                    "Proposal {} payment was sent but marking it executed failed: {}; \
                     do not re-execute, reconcile manually",
                    proposal_id, e
                ));
            }
        }

        Ok(json!({
            "success": true,
            "proposal_id": proposal_id,
            "status": "executed",
            "amount": amount_json(amount),
            "recipient": proposal.recipient,
            "votes_for": proposal.votes_for,
            "votes_against": proposal.votes_against,
            "executor": executor,
            "message": "Proposal executed successfully"
        }))
    }

    /// Cancel an active proposal (proposer only) and refund its escrow.
    /// Wired as `POST /governance/cancel/{id}` with body
    /// `{"proposer": "nusa1..."}`: signed-request auth (Ed25519, nonce
    /// anti-replay) plus actor binding require the signer to be the
    /// named proposer, and this handler re-checks ownership and that
    /// the proposal is still `active` (a finalized/executed/rejected/
    /// cancelled proposal cannot be cancelled). Conservative reading:
    /// cancel is allowed any time while `active`, including after
    /// voting ends but before execute finalizes it — matching the
    /// pre-existing implementation and module docs.
    pub async fn cancel_proposal(
        &self,
        proposal_id: i64,
        caller: String,
    ) -> Result<serde_json::Value, String> {
        let proposal = self
            .fetch_proposal(proposal_id)
            .await?
            .ok_or_else(|| "Proposal not found".to_string())?;

        if proposal.status != "active" {
            return Err(format!(
                "Proposal cannot be cancelled (status: {})",
                proposal.status
            ));
        }
        if caller != proposal.proposer {
            return Err("Only the proposer can cancel this proposal".to_string());
        }

        let amount = proposal.amount_u128()?;
        if !self
            .transition_status(proposal_id, "active", "cancelled")
            .await?
        {
            return Err("Proposal is no longer active (concurrent update)".to_string());
        }
        if let Err(refund_err) = self.refund_escrow(&proposal.proposer, amount).await {
            let _ = self
                .transition_status(proposal_id, "cancelled", "active")
                .await;
            return Err(format!("{} Proposal left active for retry.", refund_err));
        }

        Ok(json!({
            "success": true,
            "proposal_id": proposal_id,
            "status": "cancelled",
            "amount_refunded": amount_json(amount),
            "proposer": proposal.proposer,
            "message": "Proposal cancelled; escrow refunded to proposer"
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Batch 20: governance works on the in-memory backend with
    /// the same semantics as Postgres (escrow, proposer-only
    /// cancel, refund, no double-cancel). Full two-replica
    /// determinism proof lives in consensus::gate_tests.

    /// Batch 39: corrupt proposal amount errors instead of
    /// executing/cancelling at 0 and stranding escrow.
    #[test]
    fn proposal_amount_corrupt_fails_closed() {
        let row = |amount: &str| ProposalRow {
            id: 1,
            title: String::new(),
            description: String::new(),
            proposer: String::new(),
            amount: amount.parse::<BigDecimal>().unwrap(),
            recipient: None,
            votes_for: 0,
            votes_against: 0,
            status: "active".to_string(),
            created_at: String::new(),
            voting_ends_at: String::new(),
            executed_at: None,
            voting_ended: false,
            zero_period: false,
        };
        assert_eq!(row("42").amount_u128().unwrap(), 42);
        assert!(row("-5").amount_u128().is_err());
        assert!(row("1.5").amount_u128().is_err());
        assert!(row("-5").to_json().is_err());
    }

    #[tokio::test]
    async fn cancel_proposal_in_memory_refunds_escrow() {
        let state = Arc::new(WorldState::new_in_memory());
        let gov = GovernanceRpc::new(state.clone());
        let proposer = "nusa1cancelproposer";
        let amount: u128 = 5 * UNITS_PER_NUSA;
        state
            .create_account(proposer.to_string(), 100 * UNITS_PER_NUSA)
            .await;
        let created = gov
            .create_proposal(CreateProposalRequest {
                title: "cancel test".to_string(),
                description: "escrow refund on cancel".to_string(),
                proposer: proposer.to_string(),
                amount: Some(amount),
                recipient: Some("nusa1cancelrecipient".to_string()),
                voting_period_days: Some(7),
            })
            .await
            .unwrap();
        let id = created["proposal_id"].as_i64().unwrap();
        assert_eq!(id, 1);
        assert_eq!(
            state.get_balance(proposer).await,
            Some(100 * UNITS_PER_NUSA - amount)
        );
        let err = gov
            .cancel_proposal(id, "nusa1mallory".to_string())
            .await
            .unwrap_err();
        assert!(err.contains("Only the proposer"), "{err}");
        let cancelled = gov
            .cancel_proposal(id, proposer.to_string())
            .await
            .unwrap();
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(
            state.get_balance(proposer).await,
            Some(100 * UNITS_PER_NUSA)
        );
        let err = gov
            .cancel_proposal(id, proposer.to_string())
            .await
            .unwrap_err();
        assert!(err.contains("cannot be cancelled"), "{err}");
        // Unknown proposal: same error as PG.
        let err = gov
            .cancel_proposal(999, proposer.to_string())
            .await
            .unwrap_err();
        assert!(err.contains("Proposal not found"), "{err}");
    }

    #[test]
    fn batch30_governance_resolvers_production_floors() {
        // Quorum: dev default 1, production default+floor 3,
        // explicit below-floor clamped in production only.
        assert_eq!(resolve_quorum(None, false).unwrap(), 1);
        assert_eq!(resolve_quorum(None, true).unwrap(), 3);
        assert_eq!(resolve_quorum(Some("1"), true).unwrap(), 3);
        assert_eq!(resolve_quorum(Some("0"), true).unwrap(), 3);
        assert_eq!(resolve_quorum(Some("5"), true).unwrap(), 5);
        assert_eq!(resolve_quorum(Some("1"), false).unwrap(), 1);
        assert!(resolve_quorum(Some("-1"), false).is_err());
        assert!(resolve_quorum(Some("x"), true).is_err());
        // Min voter balance: default 1 NUSA, dev 0 opt-out,
        // production clamps 0 back up.
        assert_eq!(resolve_min_voter_balance(None, false).unwrap(), UNITS_PER_NUSA);
        assert_eq!(resolve_min_voter_balance(Some("0"), false).unwrap(), 0);
        assert_eq!(
            resolve_min_voter_balance(Some("0"), true).unwrap(),
            UNITS_PER_NUSA
        );
        assert!(resolve_min_voter_balance(Some("x"), false).is_err());
        // Zero period: dev allowed, production never.
        assert!(resolve_zero_period_allowed(None, false));
        assert!(!resolve_zero_period_allowed(Some("0"), false));
        assert!(!resolve_zero_period_allowed(None, true));
        assert!(!resolve_zero_period_allowed(Some("1"), true));
    }

    #[tokio::test]
    async fn batch30_sybil_voter_without_balance_cannot_vote() {
        let state = Arc::new(WorldState::new_in_memory());
        let gov = GovernanceRpc::new(state.clone());
        let proposer = "nusa1govproposer30";
        state
            .create_account(proposer.to_string(), 100 * UNITS_PER_NUSA)
            .await;
        let created = gov
            .create_proposal(CreateProposalRequest {
                title: "sybil test".to_string(),
                description: "empty accounts must not vote".to_string(),
                proposer: proposer.to_string(),
                amount: Some(0),
                recipient: None,
                voting_period_days: Some(7),
            })
            .await
            .unwrap();
        let id = created["proposal_id"].as_i64().unwrap();
        // Fresh Sybil account, zero balance: rejected.
        let err = gov
            .vote(VoteRequest {
                proposal_id: id,
                voter: "nusa1sybilfresh".to_string(),
                vote_for: true,
            })
            .await
            .unwrap_err();
        assert!(err.contains("must hold at least"), "{err}");
        // Dust balance below 1 NUSA: rejected.
        state
            .create_account("nusa1sybildust".to_string(), UNITS_PER_NUSA - 1)
            .await;
        assert!(gov
            .vote(VoteRequest {
                proposal_id: id,
                voter: "nusa1sybildust".to_string(),
                vote_for: true,
            })
            .await
            .is_err());
        // Funded voter: accepted, tally moves exactly once.
        state
            .create_account("nusa1realvoter".to_string(), UNITS_PER_NUSA)
            .await;
        let ok = gov
            .vote(VoteRequest {
                proposal_id: id,
                voter: "nusa1realvoter".to_string(),
                vote_for: true,
            })
            .await
            .unwrap();
        assert_eq!(ok["votes_for"], 1);
    }

    /// Escrow refund / ownership / finalization integration test.
    /// Ignored by default (governance is Postgres-only); run against
    /// a scratch DB:
    ///   NUSA_TEST_DATABASE_URL=postgres://... \
    ///     cargo test pg_governance_cancel -- --ignored --nocapture
    /// Proves: non-proposer cancel is rejected with escrow intact,
    /// proposer cancel refunds the full escrow, and cancelling an
    /// already-finalized (cancelled) proposal is rejected.
    #[tokio::test]
    #[ignore]
    async fn pg_governance_cancel_refunds_escrow_proposer_only() {
        let url = std::env::var("NUSA_TEST_DATABASE_URL")
            .expect("set NUSA_TEST_DATABASE_URL to a scratch Postgres DB");
        std::env::set_var("DATABASE_URL", &url);
        let state = Arc::new(WorldState::new().await);
        let gov = GovernanceRpc::new(state.clone());

        let proposer = "nusa1cancelproposer";
        let recipient = "nusa1cancelrecipient";
        let amount: u128 = 5 * UNITS_PER_NUSA;
        state.create_account(proposer.to_string(), 100 * UNITS_PER_NUSA).await;
        state.set_balance(proposer, 100 * UNITS_PER_NUSA).await;
        let treasury_before = state.get_balance(GOVERNANCE_TREASURY).await.unwrap_or(0);

        let created = gov
            .create_proposal(CreateProposalRequest {
                title: "cancel test".to_string(),
                description: "escrow refund on cancel".to_string(),
                proposer: proposer.to_string(),
                amount: Some(amount),
                recipient: Some(recipient.to_string()),
                voting_period_days: Some(7),
            })
            .await
            .unwrap();
        let id = created["proposal_id"].as_i64().unwrap();
        assert_eq!(
            state.get_balance(proposer).await,
            Some(100 * UNITS_PER_NUSA - amount)
        );
        assert_eq!(
            state.get_balance(GOVERNANCE_TREASURY).await,
            Some(treasury_before + amount)
        );

        // Non-proposer cannot cancel; escrow stays locked.
        let err = gov
            .cancel_proposal(id, "nusa1mallory".to_string())
            .await
            .unwrap_err();
        assert!(err.contains("Only the proposer"), "{err}");
        assert_eq!(
            state.get_balance(GOVERNANCE_TREASURY).await,
            Some(treasury_before + amount)
        );

        // Proposer cancels: full escrow refunded, status cancelled.
        let cancelled = gov
            .cancel_proposal(id, proposer.to_string())
            .await
            .unwrap();
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(
            state.get_balance(proposer).await,
            Some(100 * UNITS_PER_NUSA)
        );
        assert_eq!(
            state.get_balance(GOVERNANCE_TREASURY).await,
            Some(treasury_before)
        );

        // Already finalized: a second cancel is rejected, no double refund.
        let err = gov
            .cancel_proposal(id, proposer.to_string())
            .await
            .unwrap_err();
        assert!(err.contains("cannot be cancelled"), "{err}");
        assert_eq!(
            state.get_balance(proposer).await,
            Some(100 * UNITS_PER_NUSA)
        );
    }
}
