#![allow(dead_code)]

use sqlx::postgres::{PgArguments, PgPoolOptions, PgQueryResult, PgRow};
use sqlx::{PgConnection, PgPool, Postgres, Row};
use bigdecimal::BigDecimal;
use num_traits::ToPrimitive;
use sha2::{Digest, Sha256};
use sqlx::FromRow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// prev_hash of the genesis block (height 0).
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

#[derive(Clone, Default)]
struct MemAccount {
    balance: u128,
    nonce: u128,
    sequence: u64,
}

#[derive(Default, Clone)]
struct MemoryDb {
    accounts: HashMap<String, MemAccount>,
    blocks: Vec<BlockInfo>,
    transactions: HashMap<String, TxInfo>,
    wasm_contracts: HashMap<String, WasmContractInfo>,
    module_state: HashMap<String, serde_json::Value>,
    auth_nonces: HashSet<(String, u64)>,
    block_data: HashMap<u128, serde_json::Value>,
    // Phase 5.
    pending_ops: HashMap<String, crate::core::module_log::ModuleOp>,
    module_receipts: HashMap<String, crate::core::module_log::ModuleReceipt>,
    validator_stakes: HashMap<String, ValidatorStake>,
    unbonding: Vec<UnbondingEntry>,
    slashed_evidence: HashSet<String>,
    validator_epochs: HashMap<u64, ValidatorEpochRecord>,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorStake {
    pub validator: String,
    pub stake: u128,
    pub status: String,
    pub updated_height: u64,
    pub suspended_at_height: Option<u64>,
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ValidatorEpochRecord {
    pub epoch: u64,
    pub validators: Vec<String>,
    pub weights: HashMap<String, u128>,
    pub suspended: Vec<String>,
    pub effective_height: u64,
}

/// Phase 5: stake withdrawn via validator/unstake, credited back to
/// the account when a block at height >= `release_height` applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnbondingEntry {
    pub validator: String,
    pub amount: u128,
    pub release_height: u64,
}

#[derive(Clone)]
enum Backend {
    Pg(PgPool),
    Memory(Arc<Mutex<MemoryDb>>),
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
}

enum AmbientTx {
    Pg(sqlx::Transaction<'static, Postgres>),
    /// In-memory backend (tests/dev only): pre-transaction clone,
    /// restored on rollback. The Postgres path above is the real
    /// single-transaction mechanism; the memory backend has no
    /// transaction log to roll back, so it still clones.
    Memory(Box<MemoryDb>),
}

#[derive(Clone)]
pub struct WorldState {
    backend: Backend,
    /// Shared by every clone, so handlers/executor/producer clones
    /// all join the same ambient transaction.
    tx_ctx: Arc<TxContext>,
}


impl WorldState {
    /// Whether an ambient block transaction is currently open on
    /// this state (shared across clones).
    pub fn ambient_tx_active(&self) -> bool {
        self.tx_ctx.active.load(Ordering::SeqCst)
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
        let mut guard = self.tx_ctx.inner.lock().await;
        if guard.is_some() {
            return Err("ambient block transaction already active (nested begin)".to_string());
        }
        match &self.backend {
            Backend::Memory(db) => {
                let snapshot = db.lock().unwrap().clone();
                *guard = Some(AmbientTx::Memory(Box::new(snapshot)));
            }
            Backend::Pg(pool) => {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|e| format!("begin ambient tx: {}", e))?;
                // Perf (20 Dec): one round-trip for all three sequence
                // resets instead of three; identical setval semantics.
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
        let ambient = {
            let mut guard = self.tx_ctx.inner.lock().await;
            self.tx_ctx.active.store(false, Ordering::SeqCst);
            guard.take()
        };
        match ambient {
            Some(AmbientTx::Pg(tx)) => tx
                .commit()
                .await
                .map_err(|e| format!("commit ambient tx: {}", e)),
            Some(AmbientTx::Memory(_)) => Ok(()),
            None => Err("commit with no ambient transaction active".to_string()),
        }
    }

    /// Roll the ambient transaction back: no block, no effects, no
    /// nonce claims, no receipts survive. In-memory module handler
    /// state is NOT touched here — the caller reloads it via the
    /// restore hook after rollback (module_log does).
    pub async fn rollback_ambient_tx(&self) -> Result<(), String> {
        let ambient = {
            let mut guard = self.tx_ctx.inner.lock().await;
            self.tx_ctx.active.store(false, Ordering::SeqCst);
            guard.take()
        };
        match ambient {
            Some(AmbientTx::Pg(tx)) => tx
                .rollback()
                .await
                .map_err(|e| format!("rollback ambient tx: {}", e)),
            Some(AmbientTx::Memory(snapshot)) => {
                if let Backend::Memory(db) = &self.backend {
                    *db.lock().unwrap() = *snapshot;
                }
                Ok(())
            }
            None => Err("rollback with no ambient transaction active".to_string()),
        }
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
        ) -> Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'c>>,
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
            let sp = format!(
                "nusa_sp_{}",
                self.tx_ctx.savepoint_seq.fetch_add(1, Ordering::SeqCst)
            );
            sqlx::query(&format!("SAVEPOINT {}", sp))
                .execute(&mut **tx)
                .await
                .map_err(|e| format!("savepoint: {}", e))?;
            match body(&mut **tx).await {
                Ok(value) => {
                    sqlx::query(&format!("RELEASE SAVEPOINT {}", sp))
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| format!("release savepoint: {}", e))?;
                    Ok(value)
                }
                Err(e) => {
                    // Undo only this unit; keep the block tx usable.
                    let _ = sqlx::query(&format!("ROLLBACK TO SAVEPOINT {}", sp))
                        .execute(&mut **tx)
                        .await;
                    let _ = sqlx::query(&format!("RELEASE SAVEPOINT {}", sp))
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
                    Ok(value)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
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
        self.execute(state.pg().expect("exec_on on memory backend")).await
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

trait FetchOneOn<'q, T> {
    async fn fetch_one_on(self, state: &WorldState) -> Result<T, sqlx::Error>;
}
impl<'q, T> FetchOneOn<'q, T> for sqlx::query::QueryAs<'q, Postgres, T, PgArguments>
where
    T: for<'r> sqlx::FromRow<'r, PgRow> + Send + Unpin,
{
    async fn fetch_one_on(self, state: &WorldState) -> Result<T, sqlx::Error> {
        if state.ambient_tx_active() {
            let mut guard = state.tx_ctx.inner.lock().await;
            if let Some(AmbientTx::Pg(tx)) = guard.as_mut() {
                return self.fetch_one(&mut **tx).await;
            }
        }
        self.fetch_one(state.pg().expect("fetch_one_on on memory backend"))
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
async fn transfer_balance_pg(conn: &mut PgConnection, from: String, to: String, amount: u128) -> Result<(), String> {

    let from_row: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address=$1 FOR UPDATE"#
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let (from_balance, _from_nonce) = match from_row {
        Some(r) => (r.balance.to_u128().unwrap_or(0), r.nonce.to_u128().unwrap_or(0)),
        None => (0, 0),
    };

    if from_balance < amount {
        return Err(format!("Insufficient balance: has {}, needs {}", from_balance, amount));
    }

    let new_from = BigDecimal::from(from_balance - amount);
    if from != to {
        // Perf (20 Dec): debit + credit in one statement (was UPDATE +
        // SELECT FOR UPDATE + upsert). Distinct rows only; the
        // self-transfer path below keeps the sequential form, since
        // data-modifying CTEs must not touch the same row twice.
        // Credit is an atomic increment, equivalent to the previous
        // locked read + absolute set.
        sqlx::query(
            r#"WITH debit AS (
                   UPDATE accounts SET balance=$1, nonce = nonce + 1
                   WHERE address=$2 RETURNING address
               )
               INSERT INTO accounts (address, balance)
               VALUES ($3, $4)
               ON CONFLICT (address) DO UPDATE
               SET balance = accounts.balance + EXCLUDED.balance"#
        )
        .bind(new_from)
        .bind(&from)
        .bind(&to)
        .bind(BigDecimal::from(amount))
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        return Ok(());
    }
    sqlx::query(
        r#"UPDATE accounts SET balance=$1, nonce = nonce + 1 WHERE address=$2"#
    )
    .bind(new_from)
    .bind(&from)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let to_balance: Option<u128> = sqlx::query_as::<_, BalanceRow>(
        r#"SELECT balance FROM accounts WHERE address=$1 FOR UPDATE"#
    )
    .bind(&to)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?
    .map(|r| r.balance.to_u128().unwrap_or(0));

    let to_balance = to_balance.unwrap_or(0);
    let new_to = BigDecimal::from(to_balance + amount);

    sqlx::query(
        r#"
        INSERT INTO accounts (address, balance)
        VALUES ($1, $2)
        ON CONFLICT (address) DO UPDATE
        SET balance = EXCLUDED.balance
        "#
    )
    .bind(&to)
    .bind(new_to)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(())
}

async fn apply_transaction_with_fee_pg(conn: &mut PgConnection, from: String, to: String, nonce: u128, value: u128, fee: u128) -> Result<(), String> {

    let sender: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1 FOR UPDATE"#
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let sender = sender.ok_or_else(|| "Sender not found".to_string())?;
    let sender_balance = sender.balance.to_u128().unwrap_or(0);
    let sender_nonce = sender.nonce.to_u128().unwrap_or(0);

    if sender_nonce != nonce {
        return Err(format!("Invalid nonce: expected {}, got {}", sender_nonce, nonce));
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
        // Perf (20 Dec): debit + credit in one statement; distinct
        // rows only (see transfer_balance_pg).
        sqlx::query(
            r#"WITH debit AS (
                   UPDATE accounts SET balance = $1, nonce = $2
                   WHERE address = $3 RETURNING address
               )
               INSERT INTO accounts (address, balance, nonce, sequence)
               VALUES ($4, $5, 0, 0)
               ON CONFLICT (address) DO UPDATE
               SET balance = accounts.balance + EXCLUDED.balance"#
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
    sqlx::query(
        r#"UPDATE accounts SET balance = $1, nonce = $2 WHERE address = $3"#
    )
    .bind(BigDecimal::from(remaining))
    .bind(BigDecimal::from(sender_nonce + 1))
    .bind(&from)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    sqlx::query(
        r#"
        INSERT INTO accounts (address, balance, nonce, sequence)
        VALUES ($1, $2, 0, 0)
        ON CONFLICT (address) DO UPDATE
        SET balance = accounts.balance + EXCLUDED.balance
        "#
    )
    .bind(&to)
    .bind(BigDecimal::from(value))
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(())
}

async fn apply_nusa_tx_pg(conn: &mut PgConnection, from: String, to: String, sequence: u64, amount: u128, fee: u128) -> Result<(), String> {

    let sender: Option<AccountRow> = sqlx::query_as::<_, AccountRow>(
        r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1 FOR UPDATE"#
    )
    .bind(&from)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    let sender = sender.ok_or_else(|| "Sender not found".to_string())?;
    let sender_balance = sender.balance.to_u128().unwrap_or(0);
    let sender_seq = sender.sequence.max(0) as u64;

    if sender_seq != sequence {
        return Err(format!("Invalid sequence: expected {}, got {}", sender_seq, sequence));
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
    if from != to {
        // Perf (20 Dec): debit + credit in one statement; distinct
        // rows only (see transfer_balance_pg). Self-transfer keeps
        // the sequential form below (net effect: -fee, sequence+1).
        sqlx::query(
            r#"WITH debit AS (
                   UPDATE accounts SET balance = $1, sequence = $2
                   WHERE address = $3 RETURNING address
               )
               INSERT INTO accounts (address, balance, nonce, sequence)
               VALUES ($4, $5, 0, 0)
               ON CONFLICT (address) DO UPDATE
               SET balance = accounts.balance + EXCLUDED.balance"#
        )
        .bind(BigDecimal::from(remaining))
        .bind((sender_seq + 1) as i64)
        .bind(&from)
        .bind(&to)
        .bind(BigDecimal::from(amount))
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
        return Ok(());
    }
    sqlx::query(
        r#"UPDATE accounts SET balance = $1, sequence = $2 WHERE address = $3"#
    )
    .bind(BigDecimal::from(remaining))
    .bind((sender_seq + 1) as i64)
    .bind(&from)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    sqlx::query(
        r#"
        INSERT INTO accounts (address, balance, nonce, sequence)
        VALUES ($1, $2, 0, 0)
        ON CONFLICT (address) DO UPDATE
        SET balance = accounts.balance + EXCLUDED.balance
        "#
    )
    .bind(&to)
    .bind(BigDecimal::from(amount))
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(())
}

async fn persist_receipts_pg(conn: &mut PgConnection, ops: Vec<crate::core::module_log::ModuleOp>, receipts: Vec<crate::core::module_log::ModuleReceipt>, retention: i64) -> Result<(), String> {
    // Perf (20 Dec): one batched upsert per chunk instead of one
    // INSERT per receipt, and op ids hashed once into a map instead
    // of an O(n^2) linear find that re-hashed every op id per
    // receipt. Duplicate op_ids keep the LAST receipt, matching the
    // previous sequential upsert semantics (a single multi-row
    // ON CONFLICT DO UPDATE must not touch the same row twice).
    let op_by_id: HashMap<String, &crate::core::module_log::ModuleOp> =
        ops.iter().map(|o| (o.id(), o)).collect();
    let mut deduped: Vec<&crate::core::module_log::ModuleReceipt> = Vec::with_capacity(receipts.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(receipts.len());
    for receipt in receipts.iter().rev() {
        if seen.insert(receipt.op_id.as_str()) {
            deduped.push(receipt);
        }
    }
    deduped.reverse();
    for chunk in deduped.chunks(500) {
        let op_ids: Vec<String> = chunk.iter().map(|r| r.op_id.clone()).collect();
        let heights: Vec<i64> = chunk.iter().map(|r| r.height as i64).collect();
        let idxs: Vec<i64> = chunk.iter().map(|r| r.index as i64).collect();
        let successes: Vec<bool> = chunk.iter().map(|r| r.success).collect();
        let statuses: Vec<i32> = chunk.iter().map(|r| r.http_status as i32).collect();
        let responses: Vec<String> = chunk.iter().map(|r| r.response.to_string()).collect();
        let signers: Vec<String> = chunk.iter()
            .map(|r| op_by_id.get(&r.op_id).map(|o| o.signer.clone()).unwrap_or_default())
            .collect();
        let paths: Vec<String> = chunk.iter()
            .map(|r| op_by_id.get(&r.op_id).map(|o| o.path.clone()).unwrap_or_default())
            .collect();
        sqlx::query(
            "INSERT INTO module_receipts (op_id, height, idx, success, \
             http_status, response, signer, path) \
             SELECT r.op_id, r.height, r.idx, r.success, r.http_status, \
             r.response::jsonb, r.signer, r.path \
             FROM UNNEST($1::text[], $2::bigint[], $3::bigint[], \
             $4::bool[], $5::int[], $6::text[], $7::text[], $8::text[]) \
             AS r(op_id, height, idx, success, http_status, response, signer, path) \
             ON CONFLICT (op_id) DO UPDATE SET height = EXCLUDED.height, \
             idx = EXCLUDED.idx, success = EXCLUDED.success, \
             http_status = EXCLUDED.http_status, response = EXCLUDED.response, \
             signer = EXCLUDED.signer, path = EXCLUDED.path",
        )
        .bind(&op_ids)
        .bind(&heights)
        .bind(&idxs)
        .bind(&successes)
        .bind(&statuses)
        .bind(&responses)
        .bind(&signers)
        .bind(&paths)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("persist_receipts: {}", e))?;
    }
    let mut ids: Vec<String> = receipts.iter().map(|r| r.op_id.clone()).collect();
    ids.extend(op_by_id.into_keys());
    sqlx::query("DELETE FROM module_ops_pending WHERE op_id = ANY($1)")
        .bind(&ids)
        .execute(&mut *conn)
        .await
        .map_err(|e| format!("persist_receipts delete pending: {}", e))?;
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

async fn validator_stake_pg(conn: &mut PgConnection, validator: String, amount: u128, height: u64) -> Result<u128, String> {
    let balance: Option<String> = sqlx::query_scalar(
        "SELECT balance::text FROM accounts WHERE address = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let balance: u128 = balance.and_then(|b| b.parse().ok()).unwrap_or(0);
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
    .bind(height as i64)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok(total.parse().unwrap_or(0))
}

async fn validator_unstake_pg(conn: &mut PgConnection, validator: String, amount: u128, height: u64, release_height: u64) -> Result<(u128, u64), String> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT stake::text, status FROM validator_stakes WHERE validator = $1 FOR UPDATE",
    )
    .bind(&validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let (stake, status) = match row {
        Some((s, status)) => (s.parse::<u128>().unwrap_or(0), status),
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
    .bind(height as i64)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO validator_unbonding (validator, amount, release_height) \
         VALUES ($1, $2::numeric, $3)",
    )
    .bind(&validator)
    .bind(amount.to_string())
    .bind(release_height as i64)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok((stake - amount, release_height))
}

async fn validator_slash_pg(conn: &mut PgConnection, validator: String, percent: u64, height: u64, evidence_hash: String) -> Result<(u128, u128), String> {
    let inserted = sqlx::query(
        "INSERT INTO slashed_evidence (evidence_hash, validator, height) \
         VALUES ($1,$2,$3) ON CONFLICT (evidence_hash) DO NOTHING",
    )
    .bind(&evidence_hash)
    .bind(&validator)
    .bind(height as i64)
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
    .bind(height as i64)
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
    let stake: u128 = stake.parse().unwrap_or(0);
    let slashed = stake * (percent.min(100) as u128) / 100;
    sqlx::query(
        "UPDATE validator_stakes SET stake = stake - $2::numeric, \
         status = 'suspended', updated_height = $3, \
         suspended_at_height = $3 WHERE validator = $1",
    )
    .bind(&validator)
    .bind(slashed.to_string())
    .bind(height as i64)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    if slashed > 0 {
        sqlx::query(
            "INSERT INTO accounts (address, balance, nonce, sequence) \
             VALUES ('system:treasury', $1::numeric, 0, 0) \
             ON CONFLICT (address) DO UPDATE \
             SET balance = accounts.balance + EXCLUDED.balance",
        )
        .bind(slashed.to_string())
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok((slashed, stake - slashed))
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
            s.parse::<u128>().unwrap_or(0),
            status,
            updated.max(0) as u64,
            suspended.map(|h| h.max(0) as u64),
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
    .bind(height as i64)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok((stake, suspended_at))
}

async fn process_unbonding_pg(conn: &mut PgConnection, height: u64) -> Result<Vec<(String, u128)>, String> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, validator, amount::text FROM validator_unbonding \
         WHERE release_height <= $1 ORDER BY id ASC FOR UPDATE",
    )
    .bind(height as i64)
    .fetch_all(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    // Perf (20 Dec): aggregate per validator, then one batched
    // credit + one batched delete instead of two queries per entry.
    // Released list keeps the original row order.
    let mut totals: HashMap<&str, BigDecimal> = HashMap::new();
    let mut released = Vec::with_capacity(rows.len());
    for (_, validator, amount) in &rows {
        // Credit the exact numeric amount (as before); the released
        // list keeps the previous u128 parse for reporting.
        let dec: BigDecimal = amount.parse().unwrap_or_default();
        *totals.entry(validator.as_str()).or_default() += dec;
        released.push((validator.clone(), amount.parse().unwrap_or(0)));
    }
    let validators: Vec<String> = totals.keys().map(|v| v.to_string()).collect();
    let amounts: Vec<String> = validators.iter().map(|v| totals[v.as_str()].to_string()).collect();
    sqlx::query(
        "INSERT INTO accounts (address, balance, nonce, sequence) \
         SELECT r.address, r.amount::numeric, 0, 0 \
         FROM UNNEST($1::text[], $2::text[]) AS r(address, amount) \
         ON CONFLICT (address) DO UPDATE \
         SET balance = accounts.balance + EXCLUDED.balance",
    )
    .bind(&validators)
    .bind(&amounts)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let ids: Vec<i64> = rows.iter().map(|(id, _, _)| *id).collect();
    sqlx::query("DELETE FROM validator_unbonding WHERE id = ANY($1)")
        .bind(&ids)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(released)
}

#[derive(Debug, FromRow)]
struct AccountRow {
    balance: BigDecimal,
    nonce: BigDecimal,
    sequence: i64,
}

#[derive(Debug, FromRow)]
struct BalanceRow {
    balance: BigDecimal,
}

#[derive(Debug, FromRow)]
struct NonceRow {
    nonce: BigDecimal,
}

#[derive(Debug, FromRow)]
struct SequenceRow {
    sequence: i64,
}

#[derive(Debug, FromRow)]
struct BlockRow {
    height: i64,
    hash: String,
    prev_hash: String,
    ts: i64,
    tx_count: i32,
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

#[derive(Debug, Clone)]
pub struct BlockInfo {
    pub height: u128,
    pub hash: String,
    pub prev_hash: String,
    pub ts: i64,
    pub tx_count: i32,
}

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
pub struct WasmContractInfo {
    pub contract_id: String,
    pub bytecode: Vec<u8>,
    pub commitment: Vec<u8>,
}

impl WorldState {
    pub async fn new() -> Self {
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
            "#
        )
        .execute(&db)
        .await
        .expect("Gagal memastikan schema accounts");
        // Backfill if column added later
        sqlx::query(r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS nonce NUMERIC(78,0) NOT NULL DEFAULT 0"#)
            .execute(&db)
            .await
            .expect("Gagal menambah kolom nonce");
        sqlx::query(r#"ALTER TABLE accounts ADD COLUMN IF NOT EXISTS sequence BIGINT NOT NULL DEFAULT 0"#)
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
            "#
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
            "#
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
            "#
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
              release_height BIGINT NOT NULL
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
            "ALTER TABLE validator_epochs \
             ADD COLUMN IF NOT EXISTS weights JSONB NOT NULL DEFAULT '{}'::jsonb",
        ] {
            sqlx::query(ddl)
                .execute(&db)
                .await
                .expect("Gagal memastikan schema phase6");
        }

        let state = Self {
            backend: Backend::Pg(db),
            tx_ctx: Arc::new(TxContext::default()),
        };
        state.ensure_genesis_block().await;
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

    /// Perf (20 Dec): persist many module snapshots in one batched
    /// upsert instead of one query per module (the per-block flush
    /// writes 10 snapshots on every execution, speculative + apply,
    /// on every node). On batch error the caller may fall back to
    /// per-module `save_module_state` to preserve the previous
    /// one-failure-does-not-stop-the-rest behavior.
    pub async fn save_module_states(
        &self,
        snaps: &[(&str, serde_json::Value)],
    ) -> Result<(), String> {
        if snaps.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for (module, state) in snaps {
                db.module_state.insert(module.to_string(), state.clone());
            }
            return Ok(());
        }
        let modules: Vec<String> = snaps.iter().map(|(m, _)| m.to_string()).collect();
        let states: Vec<String> = snaps.iter().map(|(_, v)| v.to_string()).collect();
        sqlx::query(
            r#"INSERT INTO module_state (module, state, updated_at)
               SELECT r.module, r.state::jsonb, NOW()
               FROM UNNEST($1::text[], $2::text[]) AS r(module, state)
               ON CONFLICT (module) DO UPDATE
               SET state = EXCLUDED.state, updated_at = NOW()"#,
        )
        .bind(&modules)
        .bind(&states)
        .exec_on(self)
        .await
        .map_err(|e| format!("save_module_states: {}", e))?;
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

    /// Claim a signed-request nonce for `address` (phase 3 replay
    /// protection). Returns `true` if the nonce was newly claimed (the
    /// request may proceed) and `false` if it was already used (replay —
    /// reject the request). Callers must claim only after the signature
    /// has verified, so attackers cannot burn someone else's nonces.
    pub async fn claim_auth_nonce(
        &self,
        address: &str,
        nonce: u64,
    ) -> Result<bool, String> {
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
    pub async fn auth_nonce_claimed(
        &self,
        address: &str,
        nonce: u64,
    ) -> Result<bool, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return Ok(db.auth_nonces.contains(&(address.to_string(), nonce)));
        }
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM auth_nonces WHERE address = $1 AND nonce = $2",
        )
        .bind(address)
        .bind(nonce as i64)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("auth_nonce_claimed: {}", e))?;
        Ok(row.is_some())
    }

    /// Phase 4: deterministic hash of replicated module state —
    /// persisted module snapshots (module_state table) + governance
    /// proposals/votes + account balances/nonces/sequences (escrow
    /// effects included). Computed from the persisted form so it is
    /// identical across restarts; callers should persist in-memory
    /// snapshots first. Auth nonces are deliberately excluded:
    /// excluded endpoints (wasm/privacy/zkvm) claim nonces locally,
    /// which must not look like replicated-state divergence.
    pub async fn module_state_hash(&self) -> Result<String, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut snapshots: Vec<(String, serde_json::Value)> = db
                .module_state
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            snapshots.sort_by(|a, b| a.0.cmp(&b.0));
            let mut accounts: Vec<(String, String, String, i64)> = db
                .accounts
                .iter()
                .map(|(addr, a)| {
                    (
                        addr.clone(),
                        a.balance.to_string(),
                        a.nonce.to_string(),
                        a.sequence as i64,
                    )
                })
                .collect();
            accounts.sort();
            let validators = validators_hash_json(
                &db.validator_stakes.values().cloned().collect::<Vec<_>>(),
                &db.unbonding,
                &db.slashed_evidence.iter().cloned().collect::<Vec<_>>(),
            );
            return Ok(crate::core::module_log::compute_module_state_hash(
                &snapshots,
                &serde_json::json!({"proposals": [], "votes": []}),
                &accounts,
                &validators,
            ));
        }
        let snapshots: Vec<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT module, state FROM module_state ORDER BY module ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("module_state_hash snapshots: {}", e))?;
        // Perf (20 Dec): governance proposals/votes + validator
        // stakes/unbonding/evidence in ONE query instead of five
        // sequential ones (this runs on every block execution,
        // speculative + apply, on every node). The structures fed
        // to compute_module_state_hash are rebuilt identically:
        // same fields, same ordering, same parsing (stake/amount
        // text -> u128 unwrap_or(0), heights clamped at 0), so the
        // resulting hash is unchanged.
        // Timestamps as epoch seconds: canonical regardless of the DB
        // session timezone (created/ends/executed are pinned to the
        // block timestamp at execution, phase 4).
        let combined: (serde_json::Value,) = sqlx::query_as(
            "SELECT jsonb_build_object(\
             'proposals', COALESCE((SELECT jsonb_agg(row_to_json(p) ORDER BY p.id) FROM (\
                 SELECT id, title, description, proposer, amount::text AS amount,\
                        recipient, votes_for, votes_against, status,\
                        EXTRACT(EPOCH FROM created_at)::bigint AS created_epoch,\
                        EXTRACT(EPOCH FROM voting_ends_at)::bigint AS ends_epoch,\
                        EXTRACT(EPOCH FROM executed_at)::bigint AS executed_epoch \
                 FROM governance_proposals) p), '[]'::jsonb),\
             'votes', COALESCE((SELECT jsonb_agg(row_to_json(v) ORDER BY v.proposal_id, v.voter) FROM (\
                 SELECT proposal_id, voter, vote_for FROM governance_votes) v), '[]'::jsonb),\
             'stakes', COALESCE((SELECT jsonb_agg(row_to_json(st) ORDER BY st.validator) FROM (\
                 SELECT validator, stake::text AS stake, status, updated_height,\
                        suspended_at_height FROM validator_stakes) st), '[]'::jsonb),\
             'unbonding', COALESCE((SELECT jsonb_agg(row_to_json(u) ORDER BY u.validator, u.release_height, u.id) FROM (\
                 SELECT id, validator, amount::text AS amount, release_height \
                 FROM validator_unbonding) u), '[]'::jsonb),\
             'evidence', COALESCE((SELECT jsonb_agg(evidence_hash ORDER BY evidence_hash)\
                 FROM slashed_evidence), '[]'::jsonb))",
        )
        .fetch_one_on(self)
        .await
        .map_err(|e| format!("module_state_hash combined: {}", e))?;
        let combined = combined.0;
        let arr = |key: &str| -> Vec<serde_json::Value> {
            combined.get(key).and_then(|v| v.as_array()).cloned().unwrap_or_default()
        };
        let governance = serde_json::json!({
            "proposals": arr("proposals").iter().map(|p| serde_json::json!({
                "id": p["id"], "title": p["title"], "description": p["description"],
                "proposer": p["proposer"], "amount": p["amount"],
                "recipient": p["recipient"], "votes_for": p["votes_for"],
                "votes_against": p["votes_against"], "status": p["status"],
                "created_at": p["created_epoch"], "voting_ends_at": p["ends_epoch"],
                "executed_at": p["executed_epoch"],
            })).collect::<Vec<_>>(),
            "votes": arr("votes").iter().map(|v| serde_json::json!({
                "proposal_id": v["proposal_id"], "voter": v["voter"],
                "vote_for": v["vote_for"],
            })).collect::<Vec<_>>(),
        });
        let accounts: Vec<(String, String, String, i64)> = sqlx::query_as(
            "SELECT address, balance::text, nonce::text, sequence \
             FROM accounts ORDER BY address ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("module_state_hash accounts: {}", e))?;
        // Phase 5: validator stakes/unbonding/slashed-evidence are
        // replicated state and part of the committed hash.
        let stakes: Vec<ValidatorStake> = arr("stakes").iter().map(|st| ValidatorStake {
            validator: st["validator"].as_str().unwrap_or_default().to_string(),
            stake: st["stake"].as_str().unwrap_or_default().parse().unwrap_or(0),
            status: st["status"].as_str().unwrap_or_default().to_string(),
            updated_height: st["updated_height"].as_i64().unwrap_or(0).max(0) as u64,
            suspended_at_height: st["suspended_at_height"].as_i64().map(|h| h.max(0) as u64),
        }).collect();
        let unbonding: Vec<UnbondingEntry> = arr("unbonding").iter().map(|u| UnbondingEntry {
            validator: u["validator"].as_str().unwrap_or_default().to_string(),
            amount: u["amount"].as_str().unwrap_or_default().parse().unwrap_or(0),
            release_height: u["release_height"].as_i64().unwrap_or(0).max(0) as u64,
        }).collect();
        let evidence: Vec<String> = arr("evidence").iter()
            .filter_map(|e| e.as_str().map(|s| s.to_string()))
            .collect();
        let validators = validators_hash_json(&stakes, &unbonding, &evidence);
        Ok(crate::core::module_log::compute_module_state_hash(
            &snapshots,
            &governance,
            &accounts,
            &validators,
        ))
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
        .bind(height as i64)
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
                .bind(height as i64)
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
        .bind(from_height as i64)
        .bind(limit as i64)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("load_block_payloads({}): {}", from_height, e))?;
        Ok(rows
            .into_iter()
            .map(|(height, payload)| (height.max(0) as u128, payload))
            .collect())
    }

    /// In-memory world state for tests and local experiments. Same account /
    /// block / tx semantics as the Postgres backend, including the genesis
    /// block and sequential, hash-linked block insertion — no database
    /// required, nothing persists across restarts.
    pub fn new_in_memory() -> Self {
        let state = Self {
            backend: Backend::Memory(Arc::new(Mutex::new(MemoryDb::default()))),
            tx_ctx: Arc::new(TxContext::default()),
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
            Backend::Memory(_) => None,
        }
    }

    fn mem(&self) -> Option<&Arc<Mutex<MemoryDb>>> {
        match &self.backend {
            Backend::Memory(db) => Some(db),
            Backend::Pg(_) => None,
        }
    }

    /// Insert the genesis block (height 0) if the chain is empty. Existing
    /// chains are left untouched.
    pub async fn ensure_genesis_block(&self) {
        if self.latest_block().await.is_some() {
            return;
        }
        let _ = self
            .insert_block(0, &genesis_block_hash(), GENESIS_PREV_HASH, 0, 0)
            .await;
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
        let tip: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(height), 0) FROM blocks")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
        for (table, col) in [("module_receipts", "height"), ("block_data", "height")] {
            let sql = format!(
                "SELECT COUNT(*) FROM {} WHERE {} > $1",
                table, col
            );
            if let Ok(n) = sqlx::query_scalar::<_, i64>(&sql)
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
    pub async fn latest_block(&self) -> Option<BlockInfo> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.blocks.iter().max_by_key(|b| b.height).cloned();
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks ORDER BY height DESC LIMIT 1"#
        )
        .fetch_optional_on(self)
        .await
        .ok()??;
        Some(BlockInfo {
            height: row.height.max(0) as u128,
            hash: row.hash,
            prev_hash: row.prev_hash,
            ts: row.ts,
            tx_count: row.tx_count,
        })
    }

    pub async fn create_account(&self, address: String, balance: u128) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address).or_insert(MemAccount {
                balance,
                nonce: 0,
                sequence: 0,
            });
            return;
        }
        let b = BigDecimal::from(balance);
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO NOTHING
            "#
        )
        .bind(address)
        .bind(b)
        .exec_on(self)
        .await;
    }

    /// Test/dev helper: set an account balance directly (creates the
    /// account if needed). Not exposed over RPC.
    pub async fn set_balance(&self, address: &str, balance: u128) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address.to_string()).or_default().balance = balance;
            return;
        }
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO UPDATE SET balance = EXCLUDED.balance
            "#
        )
        .bind(address)
        .bind(BigDecimal::from(balance))
        .exec_on(self)
        .await;
    }

    /// Test/dev helper: set an account sequence directly.
    pub async fn set_sequence(&self, address: &str, sequence: u64) {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            db.accounts.entry(address.to_string()).or_default().sequence = sequence;
            return;
        }
        let _ = sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, 0, 0, $2)
            ON CONFLICT (address) DO UPDATE SET sequence = EXCLUDED.sequence
            "#
        )
        .bind(address)
        .bind(sequence as i64)
        .exec_on(self)
        .await;
    }

    pub async fn get_balance(&self, address: &str) -> Option<u128> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.accounts.get(address).map(|a| a.balance);
        }
        let row = sqlx::query_as::<_, BalanceRow>(
            r#"SELECT balance FROM accounts WHERE address = $1"#
        )
        .bind(address)
        .fetch_optional_on(self)
        .await
        .ok()??;

        row.balance.to_u128()
    }

    /// Add balance to account (mining rewards, dev faucet).
    /// Creates the account if it does not exist yet.
    pub async fn add_balance(&self, address: &str, amount: u128) -> Result<(), String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let acc = db.accounts.entry(address.to_string()).or_default();
            acc.balance = acc
                .balance
                .checked_add(amount)
                .ok_or_else(|| "Balance overflow".to_string())?;
            return Ok(());
        }
        let amount_dec = BigDecimal::from(amount);
        sqlx::query(
            r#"
            INSERT INTO accounts (address, balance, nonce, sequence)
            VALUES ($1, $2, 0, 0)
            ON CONFLICT (address) DO UPDATE
            SET balance = accounts.balance + EXCLUDED.balance
            "#
        )
        .bind(address)
        .bind(&amount_dec)
        .exec_on(self)
        .await
        .map_err(|e| format!("Failed to add balance: {}", e))?;

        Ok(())
    }

    pub async fn get_nonce(&self, address: &str) -> Option<u128> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.accounts.get(address).map(|a| a.nonce);
        }
        let row = sqlx::query_as::<_, NonceRow>(
            r#"SELECT nonce FROM accounts WHERE address = $1"#
        )
        .bind(address)
        .fetch_optional_on(self)
        .await
        .ok()??;

        row.nonce.to_u128()
    }

    pub async fn get_sequence(&self, address: &str) -> Option<u64> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.accounts.get(address).map(|a| a.sequence);
        }
        let row = sqlx::query_as::<_, SequenceRow>(
            r#"SELECT sequence FROM accounts WHERE address = $1"#
        )
        .bind(address)
        .fetch_optional_on(self)
        .await
        .ok()??;

        Some(row.sequence.max(0) as u64)
    }

    /// Perf (20 Dec): balance + sequence in one query (admission
    /// previously issued two). Returns None if the account does not
    /// exist, matching get_balance/get_sequence.
    pub async fn get_balance_and_sequence(
        &self,
        address: &str,
    ) -> Option<(Option<u128>, u64)> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.accounts.get(address).map(|a| (Some(a.balance), a.sequence));
        }
        let row = sqlx::query_as::<_, AccountRow>(
            r#"SELECT balance, nonce, sequence FROM accounts WHERE address = $1"#,
        )
        .bind(address)
        .fetch_optional_on(self)
        .await
        .ok()??;
        Some((row.balance.to_u128(), row.sequence.max(0) as u64))
    }

    pub async fn transfer_balance(&self, from: &str, to: &str, amount: u128) -> Result<String, String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let from_balance = db.accounts.get(from).map(|a| a.balance).unwrap_or(0);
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
            return Ok(format!("0x{}", hex::encode(Sha256::digest(
                format!("{}:{}:{}", from, to, amount).as_bytes(),
            ))));
        }
        let from = from.to_string();
        let to = to.to_string();
        self.with_db_unit(move |conn| Box::pin(transfer_balance_pg(conn, from, to, amount)))
            .await?;

        use std::time::{SystemTime, UNIX_EPOCH};
        use rand::Rng;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let r = rand::rng().random::<u32>();
        Ok(format!("0x{:x}{:x}", ts, r))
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
            return Ok(());
        }
        let from = from.to_string();
        let to = to.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(apply_transaction_with_fee_pg(conn, from, to, nonce, value, fee))
        })
        .await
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
            return Ok(());
        }
        let from = from.to_string();
        let to = to.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(apply_nusa_tx_pg(conn, from, to, sequence, amount, fee))
        })
        .await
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
        match self.latest_block().await {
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
        .bind(height as i64)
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
        // Perf (20 Dec): one batched INSERT per chunk instead of one
        // query per tx. ON CONFLICT DO NOTHING semantics unchanged
        // (duplicate hashes, in-batch or pre-existing, are skipped).
        let pairs: Vec<_> = txs.iter().zip(receipts.iter()).collect();
        for chunk in pairs.chunks(500) {
            let hashes: Vec<String> = chunk.iter().map(|(tx, _)| tx.hash.clone()).collect();
            let heights: Vec<i64> = chunk.iter().map(|_| height as i64).collect();
            let froms: Vec<String> = chunk.iter().map(|(tx, _)| tx.from.clone()).collect();
            let tos: Vec<String> = chunk.iter().map(|(tx, _)| tx.to.clone()).collect();
            let amounts: Vec<String> = chunk.iter().map(|(tx, _)| tx.amount.to_string()).collect();
            let fees: Vec<String> = chunk.iter().map(|(tx, _)| tx.fee.to_string()).collect();
            let sequences: Vec<i64> = chunk.iter().map(|(tx, _)| tx.sequence as i64).collect();
            let statuses: Vec<String> = chunk.iter()
                .map(|(_, r)| if r.status { "success".to_string() } else { "failed".to_string() })
                .collect();
            let tss: Vec<i64> = chunk.iter().map(|(_, r)| r.ts).collect();
            sqlx::query(
                r#"
                INSERT INTO transactions
                  (hash, height, from_addr, to_addr, amount, fee, sequence, status, ts)
                SELECT r.hash, r.height, r.from_addr, r.to_addr,
                       r.amount::numeric, r.fee::numeric, r.sequence, r.status, r.ts
                FROM UNNEST($1::text[], $2::bigint[], $3::text[], $4::text[],
                            $5::text[], $6::text[], $7::bigint[], $8::text[],
                            $9::bigint[])
                     AS r(hash, height, from_addr, to_addr, amount, fee,
                          sequence, status, ts)
                ON CONFLICT (hash) DO NOTHING
                "#
            )
            .bind(&hashes)
            .bind(&heights)
            .bind(&froms)
            .bind(&tos)
            .bind(&amounts)
            .bind(&fees)
            .bind(&sequences)
            .bind(&statuses)
            .bind(&tss)
            .exec_on(self)
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub async fn get_block(&self, height: u128) -> Option<BlockInfo> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.blocks.iter().find(|b| b.height == height).cloned();
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks WHERE height = $1"#
        )
        .bind(height as i64)
        .fetch_optional_on(self)
        .await
        .ok()??;
        Some(BlockInfo {
            height: row.height.max(0) as u128,
            hash: row.hash,
            prev_hash: row.prev_hash,
            ts: row.ts,
            tx_count: row.tx_count,
        })
    }

    /// Additive lookup for the Ethereum RPC adapter
    /// (eth_getBlockByHash); read-only.
    pub async fn get_block_by_hash(&self, hash: &str) -> Option<BlockInfo> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.blocks.iter().find(|b| b.hash == hash).cloned();
        }
        let row = sqlx::query_as::<_, BlockRow>(
            r#"SELECT height, hash, prev_hash, ts, tx_count FROM blocks WHERE hash = $1"#
        )
        .bind(hash)
        .fetch_optional_on(self)
        .await
        .ok()??;
        Some(BlockInfo {
            height: row.height.max(0) as u128,
            hash: row.hash,
            prev_hash: row.prev_hash,
            ts: row.ts,
            tx_count: row.tx_count,
        })
    }

    pub async fn get_tx(&self, hash: &str) -> Option<TxInfo> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            return db.transactions.get(hash).cloned();
        }
        let row = sqlx::query_as::<_, TxRow>(
            r#"SELECT hash, height, from_addr, to_addr, amount, fee, sequence, status, ts FROM transactions WHERE hash = $1"#
        )
        .bind(hash)
        .fetch_optional_on(self)
        .await
        .ok()??;
        Some(TxInfo {
            hash: row.hash,
            height: row.height.max(0) as u128,
            from_addr: row.from_addr,
            to_addr: row.to_addr,
            amount: row.amount.to_string(),
            fee: row.fee.to_string(),
            sequence: row.sequence,
            status: row.status,
            ts: row.ts,
        })
    }

    pub async fn get_chain_metrics(&self) -> (u128, u128) {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let height = db.blocks.iter().map(|b| b.height).max().unwrap_or(0);
            return (height, db.transactions.len() as u128);
        }
        let height: Option<(i64,)> = sqlx::query_as::<_, (i64,)>(
            r#"SELECT COALESCE(MAX(height), 0) as height FROM blocks"#
        )
        .fetch_optional_on(self)
        .await
        .ok()
        .flatten();

        let tx_count: Option<(i64,)> = sqlx::query_as::<_, (i64,)>(
            r#"SELECT COUNT(*) as count FROM transactions"#
        )
        .fetch_optional_on(self)
        .await
        .ok()
        .flatten();

        (
            height.map(|h| h.0.max(0) as u128).unwrap_or(0),
            tx_count.map(|c| c.0.max(0) as u128).unwrap_or(0),
        )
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
            "#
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
            r#"SELECT contract_id, bytecode, commitment FROM wasm_contracts ORDER BY contract_id"#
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
    pub async fn db_query(&self, query: &str) -> Result<Vec<Vec<String>>, String> {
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

    pub async fn db_execute(&self, query: &str) -> Result<(), String> {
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
            return Ok(());
        }
        // Get balances
        let from_balance = self.get_balance(from).await
            .ok_or_else(|| format!("From account not found: {}", from))?;

        if from_balance < amount {
            return Err(format!("Insufficient balance: {} < {}", from_balance, amount));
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
            "#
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
    transactions: Vec<(String, i64, String, String, String, String, i64, String, i64)>,
    block_data: Vec<(i64, serde_json::Value)>,
    pending: Vec<(String, serde_json::Value, String)>,
    // op_id,height,idx,success,http_status,response,signer,path
    receipts: Vec<(String, i64, i64, bool, i32, serde_json::Value, String, String)>,
    stakes: Vec<(String, String, String, i64, Option<i64>)>,
    unbonding: Vec<(i64, String, String, i64)>,
    evidence: Vec<(String, String, i64)>,
    epochs: Vec<(i64, serde_json::Value, i64, serde_json::Value)>,
}

/// Canonical JSON of validator state for the module state hash.
/// Sorted by validator / (validator, release_height, amount) so the
/// encoding is identical on every node.
fn validators_hash_json(
    stakes: &[ValidatorStake],
    unbonding: &[UnbondingEntry],
    evidence: &[String],
) -> serde_json::Value {
    let mut stakes: Vec<&ValidatorStake> = stakes.iter().collect();
    stakes.sort_by(|a, b| a.validator.cmp(&b.validator));
    let mut unbonding: Vec<&UnbondingEntry> = unbonding.iter().collect();
    unbonding.sort_by(|a, b| {
        (&a.validator, a.release_height, a.amount).cmp(&(
            &b.validator,
            b.release_height,
            b.amount,
        ))
    });
    let mut evidence: Vec<&String> = evidence.iter().collect();
    evidence.sort();
    serde_json::json!({
        "stakes": stakes.iter().map(|s| serde_json::json!({
            "validator": s.validator, "stake": s.stake.to_string(),
            "status": s.status, "updated_height": s.updated_height,
            "suspended_at_height": s.suspended_at_height,
        })).collect::<Vec<_>>(),
        "unbonding": unbonding.iter().map(|u| serde_json::json!({
            "validator": u.validator, "amount": u.amount.to_string(),
            "release_height": u.release_height,
        })).collect::<Vec<_>>(),
        "slashed_evidence": evidence,
    })
}

/// Encode epoch weights + suspended set for the `weights` JSONB
/// column: `{"v":1,"weights":{"<addr>":"<base units>"},"suspended":[...]}`.
/// Keys sorted (serde_json Map preserves insertion order as built
/// here from a BTreeMap) so the stored form is canonical.
fn epoch_weights_json(
    weights: &HashMap<String, u128>,
    suspended: &[String],
) -> serde_json::Value {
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
/// default `'{}'` and a bare `{addr: "weight"}` map, returning
/// empty weights/suspended for anything unrecognized (quorum then
/// uses the equal-weight fallback rather than failing).
fn parse_epoch_weights_json(
    value: &serde_json::Value,
) -> (HashMap<String, u128>, Vec<String>) {
    let parse_map = |obj: &serde_json::Map<String, serde_json::Value>| {
        obj.iter()
            .filter_map(|(addr, w)| {
                let weight = w
                    .as_str()
                    .and_then(|s| s.trim().parse::<u128>().ok())
                    .or_else(|| w.as_u64().map(|n| n as u128))?;
                Some((addr.clone(), weight))
            })
            .collect::<HashMap<String, u128>>()
    };
    match value.get("weights").and_then(|w| w.as_object()) {
        Some(obj) => {
            let suspended = value
                .get("suspended")
                .and_then(|s| serde_json::from_value::<Vec<String>>(s.clone()).ok())
                .unwrap_or_default();
            (parse_map(obj), suspended)
        }
        None => match value.as_object() {
            Some(obj) if !obj.is_empty() => (parse_map(obj), Vec::new()),
            _ => (HashMap::new(), Vec::new()),
        },
    }
}

impl WorldState {
    /// All persisted module snapshots, sorted by module name. This is
    /// what the RPC restore hook needs to rebuild in-memory module
    /// services after a rollback.
    pub async fn load_all_module_states(
        &self,
    ) -> Result<Vec<(String, serde_json::Value)>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<(String, serde_json::Value)> = db
                .module_state
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(out);
        }
        sqlx::query_as("SELECT module, state FROM module_state ORDER BY module ASC")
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
                 suspended_at_height FROM validator_stakes"
            ),
            unbonding: q!(
                "SELECT id, validator, amount::text, release_height FROM validator_unbonding"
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
                for table in [
                    "governance_votes",
                    "governance_proposals",
                    "accounts",
                    "module_state",
                    "auth_nonces",
                    "blocks",
                    "transactions",
                    "block_data",
                    "module_ops_pending",
                    "module_receipts",
                    "validator_stakes",
                    "validator_unbonding",
                    "slashed_evidence",
                    "validator_epochs",
                ] {
                    let sql = format!("DELETE FROM {}", table);
                    exec!(sqlx::query(&sql));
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
                    exec!(sqlx::query(
                        "INSERT INTO module_state (module, state) VALUES ($1, $2)"
                    )
                    .bind(module)
                    .bind(state));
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
                    exec!(sqlx::query(
                        "INSERT INTO auth_nonces (address, nonce) VALUES ($1, $2)"
                    )
                    .bind(address)
                    .bind(nonce));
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
                for t in &s.transactions {
                    exec!(sqlx::query(
                        "INSERT INTO transactions (hash, height, from_addr, to_addr, \
                         amount, fee, sequence, status, ts) VALUES \
                         ($1,$2,$3,$4,$5::numeric,$6::numeric,$7,$8,$9)"
                    )
                    .bind(&t.0)
                    .bind(t.1)
                    .bind(&t.2)
                    .bind(&t.3)
                    .bind(&t.4)
                    .bind(&t.5)
                    .bind(t.6)
                    .bind(&t.7)
                    .bind(t.8));
                }
                for (height, payload) in &s.block_data {
                    exec!(sqlx::query(
                        "INSERT INTO block_data (height, payload) VALUES ($1, $2)"
                    )
                    .bind(height)
                    .bind(payload));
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
                for r in &s.receipts {
                    exec!(sqlx::query(
                        "INSERT INTO module_receipts (op_id, height, idx, success, \
                         http_status, response, signer, path) VALUES \
                         ($1,$2,$3,$4,$5,$6,$7,$8)"
                    )
                    .bind(&r.0)
                    .bind(r.1)
                    .bind(r.2)
                    .bind(r.3)
                    .bind(r.4)
                    .bind(&r.5)
                    .bind(&r.6)
                    .bind(&r.7));
                }
                for st in &s.stakes {
                    exec!(sqlx::query(
                        "INSERT INTO validator_stakes (validator, stake, status, \
                         updated_height, suspended_at_height) \
                         VALUES ($1,$2::numeric,$3,$4,$5)"
                    )
                    .bind(&st.0)
                    .bind(&st.1)
                    .bind(&st.2)
                    .bind(st.3)
                    .bind(st.4));
                }
                for u in &s.unbonding {
                    exec!(sqlx::query(
                        "INSERT INTO validator_unbonding (id, validator, amount, \
                         release_height) VALUES ($1,$2,$3::numeric,$4)"
                    )
                    .bind(u.0)
                    .bind(&u.1)
                    .bind(&u.2)
                    .bind(u.3));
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
                for table in [
                    "governance_proposals",
                    "governance_votes",
                    "validator_unbonding",
                ] {
                    let sql = format!(
                        "SELECT setval(pg_get_serial_sequence('{0}', 'id'), \
                         COALESCE((SELECT MAX(id) FROM {0}), 1), \
                         EXISTS(SELECT 1 FROM {0}))",
                        table
                    );
                    exec!(sqlx::query(&sql));
                }
                tx.commit().await.map_err(|e| e.to_string())
            }
            _ => Err("snapshot backend mismatch".to_string()),
        }
    }
}

impl WorldState {
    // ---- Phase 5: persisted pending module ops + receipts ----

    /// Persist a pending module op before admission is acknowledged /
    /// gossiped. Returns true if newly inserted, false if the same
    /// op id was already pending.
    pub async fn persist_pending_op(
        &self,
        op: &crate::core::module_log::ModuleOp,
    ) -> Result<bool, String> {
        let op_id = op.id();
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            if db.pending_ops.contains_key(&op_id) {
                return Ok(false);
            }
            db.pending_ops.insert(op_id, op.clone());
            return Ok(true);
        }
        let payload = serde_json::to_value(op).map_err(|e| e.to_string())?;
        let res = sqlx::query(
            "INSERT INTO module_ops_pending (op_id, payload, status) \
             VALUES ($1, $2, 'pending') ON CONFLICT (op_id) DO NOTHING",
        )
        .bind(&op_id)
        .bind(payload)
        .exec_on(self)
        .await
        .map_err(|e| format!("persist_pending_op: {}", e))?;
        Ok(res.rows_affected() == 1)
    }

    /// All persisted pending ops, oldest first (restart recovery).
    pub async fn load_pending_ops(
        &self,
    ) -> Result<Vec<crate::core::module_log::ModuleOp>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut ops: Vec<_> = db.pending_ops.values().cloned().collect();
            ops.sort_by_key(|op| (op.timestamp, op.id()));
            return Ok(ops);
        }
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT payload FROM module_ops_pending WHERE status = 'pending' \
             ORDER BY received_at ASC, op_id ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("load_pending_ops: {}", e))?;
        Ok(rows
            .into_iter()
            .filter_map(|(v,)| serde_json::from_value(v).ok())
            .collect())
    }

    /// Drop pending rows without receipts (expired ops pruned by the
    /// proposer; clients may resubmit with a fresh nonce/timestamp).
    pub async fn delete_pending_ops(&self, op_ids: &[String]) -> Result<(), String> {
        if op_ids.is_empty() {
            return Ok(());
        }
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            for id in op_ids {
                db.pending_ops.remove(id);
            }
            return Ok(());
        }
        sqlx::query("DELETE FROM module_ops_pending WHERE op_id = ANY($1)")
            .bind(op_ids)
            .exec_on(self)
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
        let retention: i64 = std::env::var("MODULE_RECEIPT_RETENTION_BLOCKS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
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
                    let cutoff = (max_h as i64 - retention).max(0) as u64;
                    db.module_receipts.retain(|_, r| r.height >= cutoff);
                }
            }
            return Ok(());
        }
        let ops = ops.to_vec();
        let receipts = receipts.to_vec();
        self.with_db_unit(move |conn| {
            Box::pin(persist_receipts_pg(conn, ops, receipts, retention))
        })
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
        Ok(row.map(|(height, idx, success, http_status, response)| {
            crate::core::module_log::ModuleReceipt {
                op_id: op_id.to_string(),
                height: height.max(0) as u64,
                index: idx.max(0) as usize,
                success,
                http_status: http_status.max(0) as u16,
                response,
            }
        }))
    }

    // ---- Phase 5: validator staking / unbonding / slashing ----

    pub async fn list_validator_stakes(&self) -> Result<Vec<ValidatorStake>, String> {
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut out: Vec<_> = db.validator_stakes.values().cloned().collect();
            out.sort_by(|a, b| a.validator.cmp(&b.validator));
            return Ok(out);
        }
        let rows: Vec<(String, String, String, i64, Option<i64>)> = sqlx::query_as(
            "SELECT validator, stake::text, status, updated_height, \
             suspended_at_height \
             FROM validator_stakes ORDER BY validator ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("list_validator_stakes: {}", e))?;
        Ok(rows
            .into_iter()
            .map(
                |(validator, stake, status, updated_height, suspended_at_height)| {
                    ValidatorStake {
                        validator,
                        stake: stake.parse().unwrap_or(0),
                        status,
                        updated_height: updated_height.max(0) as u64,
                        suspended_at_height: suspended_at_height
                            .map(|h| h.max(0) as u64),
                    }
                },
            )
            .collect())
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
            return Ok(db.unbonding.clone());
        }
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT validator, amount::text, release_height FROM validator_unbonding \
             ORDER BY validator ASC, release_height ASC, id ASC",
        )
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("list_unbonding: {}", e))?;
        Ok(rows
            .into_iter()
            .map(|(validator, amount, release_height)| UnbondingEntry {
                validator,
                amount: amount.parse().unwrap_or(0),
                release_height: release_height.max(0) as u64,
            })
            .collect())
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
            let entry = db
                .validator_stakes
                .entry(validator.to_string())
                .or_insert(ValidatorStake {
                    validator: validator.to_string(),
                    stake: 0,
                    status: "active".to_string(),
                    updated_height: height,
                    suspended_at_height: None,
                });
            entry.stake += amount;
            entry.updated_height = height;
            return Ok(entry.stake);
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_stake_pg(conn, validator, amount, height))
        })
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
        if amount == 0 {
            return Err("unstake amount must be > 0".to_string());
        }
        let release_height = height + unbonding_blocks;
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
            });
            return Ok((remaining, release_height));
        }
        let validator = validator.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_unstake_pg(conn, validator, amount, height, release_height))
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
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            if !db.slashed_evidence.insert(evidence_hash.to_string()) {
                return Err("evidence already slashed".to_string());
            }
            let entry = db
                .validator_stakes
                .entry(validator.to_string())
                .or_insert(ValidatorStake {
                    validator: validator.to_string(),
                    stake: 0,
                    status: "active".to_string(),
                    updated_height: height,
                    suspended_at_height: None,
                });
            let slashed = entry.stake * (percent.min(100) as u128) / 100;
            entry.stake -= slashed;
            entry.status = "suspended".to_string();
            entry.updated_height = height;
            entry.suspended_at_height = Some(height);
            let remaining = entry.stake;
            if slashed > 0 {
                db.accounts
                    .entry("system:treasury".to_string())
                    .or_default()
                    .balance += slashed;
            }
            return Ok((slashed, remaining));
        }
        let validator = validator.to_string();
        let evidence_hash = evidence_hash.to_string();
        self.with_db_unit(move |conn| {
            Box::pin(validator_slash_pg(conn, validator, percent, height, evidence_hash))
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

    /// Credit unbonding entries maturing at or before `height` back
    /// to their accounts. Called deterministically at the start of
    /// every block execution (speculative and real) for that height.
    /// Returns the released (validator, amount) pairs.
    pub async fn process_unbonding(
        &self,
        height: u64,
    ) -> Result<Vec<(String, u128)>, String> {
        if let Some(db) = self.mem() {
            let mut db = db.lock().unwrap();
            let mut released = Vec::new();
            let mut keep = Vec::new();
            for entry in std::mem::take(&mut db.unbonding) {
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
            db.unbonding = keep;
            return Ok(released);
        }
        self.with_db_unit(move |conn| Box::pin(process_unbonding_pg(conn, height)))
            .await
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
        .bind(epoch as i64)
        .bind(serde_json::json!(validators))
        .bind(effective_height as i64)
        .bind(epoch_weights_json(weights, &suspended_sorted))
        .exec_on(self)
        .await
        .map_err(|e| format!("save_validator_epoch: {}", e))?;
        Ok(())
    }

    /// Load the epoch snapshot recorded at the previous boundary.
    /// `None` = no row (epoch 0, EPOCH_BLOCKS changed, or boundary
    /// predates recording); callers fall back to deriving from
    /// current stakes. A phase 5 row (weights `'{}'`) loads with
    /// empty weights/suspended, which quorum treats as the
    /// equal-weight fallback.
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
        .bind(epoch as i64)
        .fetch_optional_on(self)
        .await
        .map_err(|e| format!("load_validator_epoch: {}", e))?;
        Ok(row.map(|(validators, effective_height, weights)| {
            let (weights, suspended) = parse_epoch_weights_json(&weights);
            ValidatorEpochRecord {
                epoch,
                validators: serde_json::from_value(validators).unwrap_or_default(),
                weights,
                suspended,
                effective_height: effective_height.max(0) as u64,
            }
        }))
    }

    // ---- Phase 5: explorer read helpers (rpc wires the routes) ----

    /// Stored block payload JSON at `height` (txs, module ops,
    /// precommits, state hashes), if present.
    pub async fn block_payload(
        &self,
        height: u64,
    ) -> Result<Option<serde_json::Value>, String> {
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
        .bind(height as i64)
        .fetch_all_on(self)
        .await
        .map_err(|e| format!("txs_at_height: {}", e))?;
        Ok(rows
            .into_iter()
            .map(|row| TxInfo {
                hash: row.hash,
                height: row.height.max(0) as u128,
                from_addr: row.from_addr,
                to_addr: row.to_addr,
                amount: row.amount.to_string(),
                fee: row.fee.to_string(),
                sequence: row.sequence,
                status: row.status,
                ts: row.ts,
            })
            .collect())
    }

    /// Module ops executed at `height` with their receipts, as JSON:
    /// `[{op_id, index, path, signer, success, http_status, response}]`
    /// ordered by index. Sourced from persisted receipts (signer/path
    /// recorded at finalization).
    pub async fn ops_at_height(
        &self,
        height: u64,
    ) -> Result<Vec<serde_json::Value>, String> {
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
            .bind(height as i64)
            .fetch_all_on(self)
            .await
            .map_err(|e| format!("ops_at_height: {}", e))?;
        Ok(rows
            .into_iter()
            .map(|(op_id, idx, success, http_status, response, signer, path)| {
                serde_json::json!({
                    "op_id": op_id, "index": idx, "height": height,
                    "path": path, "signer": signer, "success": success,
                    "http_status": http_status, "response": response,
                })
            })
            .collect())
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
        let balance = self.get_balance(addr).await.map(|b| b.to_string());
        if let Some(db) = self.mem() {
            let db = db.lock().unwrap();
            let mut txs: Vec<&TxInfo> = db
                .transactions
                .values()
                .filter(|t| t.from_addr == addr || t.to_addr == addr)
                .collect();
            txs.sort_by(|a, b| b.height.cmp(&a.height));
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
            .map(|row| {
                tx_info_json(&TxInfo {
                    hash: row.hash,
                    height: row.height.max(0) as u128,
                    from_addr: row.from_addr,
                    to_addr: row.to_addr,
                    amount: row.amount.to_string(),
                    fee: row.fee.to_string(),
                    sequence: row.sequence,
                    status: row.status,
                    ts: row.ts,
                })
            })
            .collect();
        let ops: Vec<(String, i64, i64, bool, i32, serde_json::Value, String)> =
            sqlx::query_as(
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
            "module_ops": ops.into_iter().map(
                |(op_id, height, idx, success, http_status, response, path)| {
                    serde_json::json!({
                        "op_id": op_id, "height": height, "index": idx,
                        "path": path, "success": success,
                        "http_status": http_status, "response": response,
                    })
                },
            ).collect::<Vec<_>>(),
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
        let v = serde_json::json!({"v": 1, "pools": {"NUSA-NUSD": {"reserve_a": 10000}}});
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
        assert_eq!(state.load_block_payload(1).await.unwrap(), Some(p1b.clone()));

        // Range load: ascending order, from_height filter, limit.
        let all = state.load_block_payloads(1, 10).await.unwrap();
        assert_eq!(
            all,
            vec![(1, p1b), (2, p2.clone()), (3, p3.clone())]
        );
        let tail = state.load_block_payloads(2, 1).await.unwrap();
        assert_eq!(tail, vec![(2, p2)]);
        assert!(state.load_block_payloads(99, 10).await.unwrap().is_empty());
    }
}

#[cfg(test)]
mod phase5_state_tests {
    use super::*;
    use crate::core::module_log::{ModuleOp, ModuleReceipt};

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
        // Nonce claim rolled back: claimable again.
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert!(state.list_validator_stakes().await.unwrap().is_empty());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
    }

    #[tokio::test]
    async fn pending_and_receipt_persistence_in_memory() {
        let state = WorldState::new_in_memory();
        let o = op(1);
        assert!(state.persist_pending_op(&o).await.unwrap());
        assert!(!state.persist_pending_op(&o).await.unwrap());
        assert_eq!(state.load_pending_ops().await.unwrap().len(), 1);
        let receipt = ModuleReceipt {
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
            state.validator_stake_apply("nusa1val", 4_000, 1).await.unwrap(),
            4_000
        );
        assert_eq!(state.get_balance("nusa1val").await, Some(6_000));
        // Over-stake and over-unstake rejected without state change.
        assert!(state.validator_stake_apply("nusa1val", 99_000, 1).await.is_err());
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
        let stake = state.get_validator_stake("nusa1val").await.unwrap().unwrap();
        assert_eq!(stake.status, "suspended");
        assert!(state
            .validator_slash_apply("nusa1val", 50, 21, "0xevidence")
            .await
            .is_err());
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
        state.validator_stake_apply("nusa1alice", 1, 1).await.unwrap();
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
        assert!(state.claim_auth_nonce("nusa1alice", 7).await.unwrap());
        assert_eq!(state.latest_block().await.unwrap().height, 0);
        assert!(state.list_validator_stakes().await.unwrap().is_empty());
        assert!(state.load_pending_ops().await.unwrap().is_empty());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
        // Commit: writes persist. (Nonce 7 was claimed above, after
        // rollback, so it is part of committed state now.)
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
        state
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
        state.set_balance("nusa1pgtx", 4900).await;
        state.commit_ambient_tx().await.unwrap();
        assert_eq!(state.get_balance("nusa1pgtx").await, Some(4900));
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
        for m in ["token", "dex", "lending", "stablecoin", "bridge", "marketplace", "rollups", "gamefi", "oracle"] {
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
    }
}

#[cfg(test)]
mod phase6_state_tests {
    use super::*;

    #[tokio::test]
    async fn unsuspend_cooldown_min_stake_and_unstake_lock() {
        let state = WorldState::new_in_memory();
        state.create_account("nusa1val".to_string(), 10_000).await;
        state.validator_stake_apply("nusa1val", 4_000, 1).await.unwrap();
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
        let stake = state.get_validator_stake("nusa1val").await.unwrap().unwrap();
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
        state.validator_stake_apply("nusa1val", 1_500, 121).await.unwrap();
        let stake = state.get_validator_stake("nusa1val").await.unwrap().unwrap();
        assert_eq!(stake.status, "suspended");
        assert_eq!(stake.suspended_at_height, Some(20));
        let (stake_amount, suspended_at) = state
            .validator_unsuspend_apply("nusa1val", 122, 100, 3_000)
            .await
            .unwrap();
        assert_eq!((stake_amount, suspended_at), (3_500, 20));
        let stake = state.get_validator_stake("nusa1val").await.unwrap().unwrap();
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
                &["nusa1a".to_string(), "nusa1b".to_string(), "nusa1c".to_string()],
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
        let (decoded, suspended) = parse_epoch_weights_json(&encoded);
        assert_eq!(decoded, weights);
        assert_eq!(suspended, record.suspended);
        let (empty, none) = parse_epoch_weights_json(&serde_json::json!({}));
        assert!(empty.is_empty() && none.is_empty());
    }
}
