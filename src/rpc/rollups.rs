// REST API wrapper for Rollups (Layer 2 Scaling)
// Supports: Optimistic Rollups, ZK Rollups, Sovereign Rollups
//
// Phase 2 (persistence + real balance effects):
// - All amounts are native NUSA base units (1 NUSA = 1_000_000_000_000 units).
// - `bridge_deposit` debits the user into the per-rollup escrow account
//   `system:rollup:{rollup_id}` and records the deposit per address;
//   `bridge_withdraw` credits escrow -> user, capped by that address's
//   recorded deposits. Both validate first, transfer second, mutate
//   bookkeeping last, so a failed transfer leaves state unchanged. They
//   are async (balance transfers await WorldState) and serialized by an
//   internal value lock so concurrent deposit/withdraw cannot race the
//   bookkeeping.
// - Rollup-internal transactions/batches remain bookkeeping only: submitting
//   a rollup transaction moves no L1 balance, and fraud/validity "proofs"
//   are still only checked for non-emptiness (real proof verification is a
//   later phase).
// - Internal state can be persisted via `snapshot`/`restore` (versioned
//   JSON, `{"v":1,...}`; restore fully replaces current state). These are
//   synchronous and must be called while no value-moving operation is in
//   flight (e.g. at startup/shutdown), otherwise a snapshot could capture
//   bookkeeping from before an in-flight transfer lands. Escrow balances
//   themselves live in WorldState and persist with it.
//
// Lock ordering (std Mutexes; never hold a guard across `.await`):
// rollups -> deposits -> total_rollups -> total_transactions.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use warp::{Filter, Rejection, Reply};

use crate::core::WorldState;

/// Native-balance escrow account for a rollup's bridged deposits.
pub fn rollup_escrow(rollup_id: &str) -> String {
    format!("system:rollup:{}", rollup_id)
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
// ROLLUP SERVICE (CORE LOGIC)
// ========================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RollupType {
    Optimistic,  // Fraud proofs, 7-day challenge
    ZkRollup,    // Validity proofs, instant finality
    Sovereign,   // App-specific
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rollup {
    pub rollup_id: String,
    pub rollup_type: RollupType,
    pub name: String,
    pub operator: String,
    pub state_root: String,
    pub transactions: Vec<RollupTransaction>,
    pub batches: Vec<RollupBatch>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupTransaction {
    pub tx_hash: String,
    pub from: String,
    pub to: String,
    #[serde(with = "u128_flex")]
    pub value: u128,
    pub data: Vec<u8>,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupBatch {
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    pub tx_count: usize,
    pub state_root: String,
    pub proof: Option<Vec<u8>>,
    #[serde(with = "u128_flex")]
    pub timestamp: u128,
    pub finalized: bool,
    #[serde(with = "u128_flex")]
    pub challenge_period_end: u128,
}

pub struct RollupService {
    rollups: Arc<Mutex<HashMap<String, Rollup>>>,
    /// Recorded bridge deposits: rollup_id -> address -> base units.
    /// Withdrawals are capped by this bookkeeping.
    deposits: Arc<Mutex<HashMap<String, HashMap<String, u128>>>>,
    total_rollups: Arc<Mutex<u128>>,
    total_transactions: Arc<Mutex<u128>>,
    state: Arc<WorldState>,
    /// Serializes value-moving operations (deposit/withdraw) across their
    /// validate -> transfer -> mutate sequence.
    value_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Clone for RollupService {
    fn clone(&self) -> Self {
        Self {
            rollups: self.rollups.clone(),
            deposits: self.deposits.clone(),
            total_rollups: self.total_rollups.clone(),
            total_transactions: self.total_transactions.clone(),
            state: self.state.clone(),
            value_lock: self.value_lock.clone(),
        }
    }
}

/// Versioned snapshot of all rollup bookkeeping. u128 counters/deposits
/// are string-encoded (serde_json::Value cannot hold integers > u64::MAX);
/// u128 fields inside Rollup use `u128_flex` for the same reason.
#[derive(Debug, Serialize, Deserialize)]
struct RollupSnapshot {
    v: u32,
    rollups: HashMap<String, Rollup>,
    deposits: HashMap<String, HashMap<String, String>>,
    total_rollups: String,
    total_transactions: String,
}

impl RollupService {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            rollups: Arc::new(Mutex::new(HashMap::new())),
            deposits: Arc::new(Mutex::new(HashMap::new())),
            total_rollups: Arc::new(Mutex::new(0)),
            total_transactions: Arc::new(Mutex::new(0)),
            state,
            value_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Snapshot all internal state as versioned JSON (`{"v":1,...}`).
    /// Synchronous; call only while no deposit/withdraw is in flight.
    pub fn snapshot(&self) -> serde_json::Value {
        let rollups = self.rollups.lock().unwrap();
        let deposits = self.deposits.lock().unwrap();
        let total_rollups = self.total_rollups.lock().unwrap();
        let total_transactions = self.total_transactions.lock().unwrap();
        let snap = RollupSnapshot {
            v: 1,
            rollups: rollups.clone(),
            deposits: deposits
                .iter()
                .map(|(rid, per_addr)| {
                    (
                        rid.clone(),
                        per_addr
                            .iter()
                            .map(|(addr, amt)| (addr.clone(), amt.to_string()))
                            .collect(),
                    )
                })
                .collect(),
            total_rollups: total_rollups.to_string(),
            total_transactions: total_transactions.to_string(),
        };
        // Infallible: u128s are string- or flex-encoded (see above).
        serde_json::to_value(snap).expect("rollup snapshot serialization")
    }

    /// Restore a snapshot produced by `snapshot`, fully replacing all
    /// internal state. Parses and validates everything before touching
    /// live state, so a bad snapshot leaves the service unchanged.
    /// Synchronous; call only while no deposit/withdraw is in flight.
    pub fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let snap: RollupSnapshot =
            serde_json::from_value(v).map_err(|e| format!("Invalid rollup snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!("Unsupported rollup snapshot version: {}", snap.v));
        }
        let mut deposits: HashMap<String, HashMap<String, u128>> =
            HashMap::with_capacity(snap.deposits.len());
        for (rollup_id, per_addr) in snap.deposits {
            let mut parsed = HashMap::with_capacity(per_addr.len());
            for (addr, amount) in per_addr {
                let amount: u128 = amount.parse().map_err(|_| {
                    format!("Invalid deposit amount for {} in {}", addr, rollup_id)
                })?;
                parsed.insert(addr, amount);
            }
            deposits.insert(rollup_id, parsed);
        }
        let total_rollups: u128 = snap
            .total_rollups
            .parse()
            .map_err(|_| "Invalid total_rollups in rollup snapshot".to_string())?;
        let total_transactions: u128 = snap
            .total_transactions
            .parse()
            .map_err(|_| "Invalid total_transactions in rollup snapshot".to_string())?;

        let mut rollups = self.rollups.lock().unwrap();
        let mut deposits_guard = self.deposits.lock().unwrap();
        let mut total_rollups_guard = self.total_rollups.lock().unwrap();
        let mut total_transactions_guard = self.total_transactions.lock().unwrap();
        *rollups = snap.rollups;
        *deposits_guard = deposits;
        *total_rollups_guard = total_rollups;
        *total_transactions_guard = total_transactions;
        Ok(())
    }

    // Deploy new rollup
    pub fn deploy_rollup(
        &self,
        name: String,
        rollup_type: RollupType,
        operator: String,
    ) -> Result<String, String> {
        // Lock order: rollups -> total_rollups (see file header).
        let mut rollups = self.rollups.lock().unwrap();
        let mut total = self.total_rollups.lock().unwrap();
        let rollup_id = format!("rollup_{}", *total + 1);

        let rollup = Rollup {
            rollup_id: rollup_id.clone(),
            rollup_type: rollup_type.clone(),
            name: name.clone(),
            operator,
            state_root: "genesis_root".to_string(),
            transactions: Vec::new(),
            batches: Vec::new(),
            active: true,
        };

        rollups.insert(rollup_id.clone(), rollup);
        *total += 1;

        println!("🚀 Rollup deployed: {} ({:?})", name, rollup_type);

        Ok(rollup_id)
    }

    // Submit transaction to rollup
    pub fn submit_transaction(
        &self,
        rollup_id: String,
        from: String,
        to: String,
        value: u128,
        data: Vec<u8>,
    ) -> Result<String, String> {
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups
            .get_mut(&rollup_id)
            .ok_or("Rollup not found")?;

        if !rollup.active {
            return Err("Rollup not active".to_string());
        }

        let mut total_tx = self.total_transactions.lock().unwrap();
        let tx_hash = format!("tx_{}", *total_tx + 1);

        let tx = RollupTransaction {
            tx_hash: tx_hash.clone(),
            from,
            to,
            value,
            data,
            batch_id: 0, // Will be assigned when batched
        };

        rollup.transactions.push(tx);
        *total_tx += 1;

        println!("📝 Transaction submitted to rollup: {}", rollup_id);

        Ok(tx_hash)
    }

    // Create batch (operator)
    pub fn create_batch(
        &self,
        rollup_id: String,
        tx_count: usize,
        new_state_root: String,
    ) -> Result<u128, String> {
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups
            .get_mut(&rollup_id)
            .ok_or("Rollup not found")?;

        let batch_id = rollup.batches.len() as u128 + 1;
        let current_time = Self::current_timestamp();

        let batch = RollupBatch {
            batch_id,
            tx_count,
            state_root: new_state_root.clone(),
            proof: None,
            timestamp: current_time,
            finalized: false,
            challenge_period_end: current_time + 604800, // 7 days
        };

        rollup.batches.push(batch);
        rollup.state_root = new_state_root;

        println!(
            "📦 Batch created: {} in rollup {} ({} txs)",
            batch_id, rollup_id, tx_count
        );

        Ok(batch_id)
    }

    // Submit fraud proof (Optimistic Rollup)
    pub fn submit_fraud_proof(
        &self,
        rollup_id: String,
        batch_id: u128,
        fraud_proof: Vec<u8>,
    ) -> Result<String, String> {
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups
            .get_mut(&rollup_id)
            .ok_or("Rollup not found")?;

        match rollup.rollup_type {
            RollupType::Optimistic => {
                // Find batch
                let batch = rollup
                    .batches
                    .iter_mut()
                    .find(|b| b.batch_id == batch_id)
                    .ok_or("Batch not found")?;

                if batch.finalized {
                    return Err("Batch already finalized".to_string());
                }

                // Verify fraud proof
                if Self::verify_fraud_proof(&fraud_proof) {
                    println!("🚨 FRAUD DETECTED! Batch {} reverted", batch_id);

                    // Revert batch
                    batch.finalized = false;
                    batch.proof = Some(fraud_proof);

                    Ok("Fraud proven, batch reverted".to_string())
                } else {
                    Err("Invalid fraud proof".to_string())
                }
            }
            _ => Err("Not an optimistic rollup".to_string()),
        }
    }

    // Submit validity proof (ZK Rollup)
    pub fn submit_validity_proof(
        &self,
        rollup_id: String,
        batch_id: u128,
        validity_proof: Vec<u8>,
    ) -> Result<String, String> {
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups
            .get_mut(&rollup_id)
            .ok_or("Rollup not found")?;

        match rollup.rollup_type {
            RollupType::ZkRollup => {
                let batch = rollup
                    .batches
                    .iter_mut()
                    .find(|b| b.batch_id == batch_id)
                    .ok_or("Batch not found")?;

                // Verify ZK proof
                if Self::verify_validity_proof(&validity_proof) {
                    batch.proof = Some(validity_proof);
                    batch.finalized = true;

                    println!("✅ Validity proof verified: Batch {} finalized", batch_id);

                    Ok("Batch finalized instantly".to_string())
                } else {
                    Err("Invalid validity proof".to_string())
                }
            }
            _ => Err("Not a ZK rollup".to_string()),
        }
    }

    // Finalize batch (after challenge period)
    pub fn finalize_batch(&self, rollup_id: String, batch_id: u128) -> Result<String, String> {
        let mut rollups = self.rollups.lock().unwrap();
        let rollup = rollups
            .get_mut(&rollup_id)
            .ok_or("Rollup not found")?;

        let batch = rollup
            .batches
            .iter_mut()
            .find(|b| b.batch_id == batch_id)
            .ok_or("Batch not found")?;

        if batch.finalized {
            return Err("Already finalized".to_string());
        }

        let current_time = Self::current_timestamp();

        match rollup.rollup_type {
            RollupType::Optimistic => {
                // Check challenge period
                if current_time < batch.challenge_period_end {
                    return Err("Challenge period not ended".to_string());
                }

                batch.finalized = true;

                println!("✅ Batch finalized: {} (challenge period ended)", batch_id);
                Ok("Batch finalized after challenge period".to_string())
            }
            RollupType::ZkRollup => {
                // ZK rollups finalize immediately with valid proof
                if batch.proof.is_none() {
                    return Err("No validity proof".to_string());
                }

                batch.finalized = true;

                println!("✅ Batch finalized: {} (validity proof)", batch_id);
                Ok("Batch finalized with validity proof".to_string())
            }
            RollupType::Sovereign => {
                batch.finalized = true;
                Ok("Sovereign rollup batch finalized".to_string())
            }
        }
    }

    // Bridge deposit L1 -> Rollup: debit `from` into the rollup escrow
    // (`system:rollup:{rollup_id}`) and record the deposit. Async because
    // the balance transfer awaits WorldState. Validate -> transfer ->
    // mutate; a failed transfer records nothing.
    pub async fn bridge_deposit(
        &self,
        rollup_id: String,
        from: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if from.is_empty() || is_system_address(&from) {
            return Err("Invalid from address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        // Validate (guards dropped before the await below).
        let (rollup_name, new_deposit_total) = {
            let rollups = self.rollups.lock().unwrap();
            let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;
            if !rollup.active {
                return Err("Rollup not active".to_string());
            }
            let deposits = self.deposits.lock().unwrap();
            let current = deposits
                .get(&rollup_id)
                .and_then(|per_addr| per_addr.get(&from))
                .copied()
                .unwrap_or(0);
            let new_total = current
                .checked_add(amount)
                .ok_or("Deposit total overflow")?;
            (rollup.name.clone(), new_total)
        };

        // Real balance effect: user -> rollup escrow.
        self.state
            .transfer_balance(&from, &rollup_escrow(&rollup_id), amount)
            .await?;

        // Mutate bookkeeping only after the transfer succeeded. The value
        // lock guarantees the recorded total still matches validation.
        let tx_hash = {
            let mut deposits = self.deposits.lock().unwrap();
            deposits
                .entry(rollup_id.clone())
                .or_default()
                .insert(from.clone(), new_deposit_total);
            let mut total_tx = self.total_transactions.lock().unwrap();
            let tx_hash = format!("deposit_{}", *total_tx);
            *total_tx += 1;
            tx_hash
        };

        println!(
            "🌉 Deposit: {} base units → rollup {} by {}",
            amount, rollup_name, from
        );
        Ok(tx_hash)
    }

    // Bridge withdraw Rollup -> L1: credit escrow -> `to`, capped by the
    // address's recorded deposits for this rollup. Async; validate ->
    // transfer -> mutate, so failures leave bookkeeping unchanged.
    // Withdrawals are allowed even if the rollup is inactive (exit path).
    pub async fn bridge_withdraw(
        &self,
        rollup_id: String,
        to: String,
        amount: u128,
    ) -> Result<String, String> {
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if to.is_empty() || is_system_address(&to) {
            return Err("Invalid to address".to_string());
        }
        let _value_guard = self.value_lock.lock().await;

        // Validate (guards dropped before the await below).
        let (rollup_name, remaining_deposit) = {
            let rollups = self.rollups.lock().unwrap();
            let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;
            let deposits = self.deposits.lock().unwrap();
            let recorded = deposits
                .get(&rollup_id)
                .and_then(|per_addr| per_addr.get(&to))
                .copied()
                .unwrap_or(0);
            if amount > recorded {
                return Err(format!(
                    "Withdrawal exceeds recorded deposits: has {}, needs {}",
                    recorded, amount
                ));
            }
            (rollup.name.clone(), recorded - amount)
        };

        // Real balance effect: rollup escrow -> user.
        self.state
            .transfer_balance(&rollup_escrow(&rollup_id), &to, amount)
            .await?;

        // Mutate bookkeeping only after the transfer succeeded.
        let tx_hash = {
            let mut deposits = self.deposits.lock().unwrap();
            if let Some(per_addr) = deposits.get_mut(&rollup_id) {
                if remaining_deposit == 0 {
                    per_addr.remove(&to);
                } else {
                    per_addr.insert(to.clone(), remaining_deposit);
                }
            }
            let mut total_tx = self.total_transactions.lock().unwrap();
            let tx_hash = format!("withdraw_{}", *total_tx);
            *total_tx += 1;
            tx_hash
        };

        println!(
            "🌉 Withdraw: {} base units ← rollup {} to {}",
            amount, rollup_name, to
        );
        Ok(tx_hash)
    }

    // Get rollup info
    pub fn get_rollup(&self, rollup_id: String) -> Result<Rollup, String> {
        let rollups = self.rollups.lock().unwrap();
        rollups
            .get(&rollup_id)
            .cloned()
            .ok_or("Rollup not found".to_string())
    }

    // Get all rollups
    pub fn list_rollups(&self) -> Vec<Rollup> {
        let rollups = self.rollups.lock().unwrap();
        rollups.values().cloned().collect()
    }

    // Get batch info
    pub fn get_batch(&self, rollup_id: String, batch_id: u128) -> Result<RollupBatch, String> {
        let rollups = self.rollups.lock().unwrap();
        let rollup = rollups.get(&rollup_id).ok_or("Rollup not found")?;

        rollup
            .batches
            .iter()
            .find(|b| b.batch_id == batch_id)
            .cloned()
            .ok_or("Batch not found".to_string())
    }

    // Get stats
    pub fn get_stats(&self) -> HashMap<String, u128> {
        let rollups = self.rollups.lock().unwrap();
        let deposits = self.deposits.lock().unwrap();
        let total = self.total_rollups.lock().unwrap();
        let total_tx = self.total_transactions.lock().unwrap();

        let active_rollups = rollups.values().filter(|r| r.active).count() as u128;
        let total_batches: u128 = rollups.values().map(|r| r.batches.len() as u128).sum();
        let total_deposits: u128 = deposits
            .values()
            .flat_map(|per_addr| per_addr.values())
            .fold(0u128, |acc, amt| acc.saturating_add(*amt));

        let mut stats = HashMap::new();
        stats.insert("total_rollups".to_string(), *total);
        stats.insert("active_rollups".to_string(), active_rollups);
        stats.insert("total_transactions".to_string(), *total_tx);
        stats.insert("total_batches".to_string(), total_batches);
        stats.insert("total_deposits".to_string(), total_deposits);

        stats
    }

    // Helper functions
    fn verify_fraud_proof(proof: &[u8]) -> bool {
        // Simplified: In production, re-execute transaction and compare state
        !proof.is_empty()
    }

    fn verify_validity_proof(proof: &[u8]) -> bool {
        // Simplified: In production, verify ZK-SNARK/STARK proof
        !proof.is_empty()
    }

    fn current_timestamp() -> u128 {
        crate::core::module_log::deterministic_now_secs() as u128
    }
}

// ========================================
// REQUEST/RESPONSE MODELS
// ========================================

#[derive(Deserialize)]
pub struct DeployRollupRequest {
    pub name: String,
    pub rollup_type: String, // "optimistic" | "zk" | "sovereign"
    pub operator: String,
}

#[derive(Deserialize)]
pub struct SubmitTransactionRequest {
    pub rollup_id: String,
    pub from: String,
    pub to: String,
    #[serde(with = "u128_flex")]
    pub value: u128,
    #[serde(default)]
    pub data: Vec<u8>,
}

#[derive(Deserialize)]
pub struct CreateBatchRequest {
    pub rollup_id: String,
    pub tx_count: usize,
    pub new_state_root: String,
}

#[derive(Deserialize)]
pub struct SubmitProofRequest {
    pub rollup_id: String,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
    pub proof: Vec<u8>,
}

#[derive(Deserialize)]
pub struct FinalizeBatchRequest {
    pub rollup_id: String,
    #[serde(with = "u128_flex")]
    pub batch_id: u128,
}

#[derive(Deserialize)]
pub struct BridgeRequest {
    pub rollup_id: String,
    pub address: String,
    #[serde(with = "u128_flex")]
    pub amount: u128,
}

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

// ========================================
// REST API HANDLERS
// ========================================

pub fn rollup_routes(
    service: Arc<RollupService>,
) -> impl Filter<Extract = impl Reply, Error = Rejection> + Clone {
    let deploy = warp::path!("rollups" / "deploy")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_deploy_rollup);

    let submit_tx = warp::path!("rollups" / "transaction" / "submit")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_submit_transaction);

    let create_batch = warp::path!("rollups" / "batch" / "create")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_create_batch);

    let fraud_proof = warp::path!("rollups" / "proof" / "fraud")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_fraud_proof);

    let validity_proof = warp::path!("rollups" / "proof" / "validity")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_validity_proof);

    let finalize = warp::path!("rollups" / "batch" / "finalize")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_finalize_batch);

    let deposit = warp::path!("rollups" / "bridge" / "deposit")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_bridge_deposit);

    let withdraw = warp::path!("rollups" / "bridge" / "withdraw")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_service(service.clone()))
        .and_then(handle_bridge_withdraw);

    let get_rollup = warp::path!("rollups" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_rollup);

    let list_rollups = warp::path!("rollups")
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_list_rollups);

    let get_batch = warp::path!("rollups" / String / "batch" / String)
        .and(warp::get())
        .and(with_service(service.clone()))
        .and_then(handle_get_batch);

    let stats = warp::path!("rollups" / "stats")
        .and(warp::get())
        .and(with_service(service))
        .and_then(handle_get_stats);

    deploy
        .or(submit_tx)
        .or(create_batch)
        .or(fraud_proof)
        .or(validity_proof)
        .or(finalize)
        .or(deposit)
        .or(withdraw)
        .or(get_rollup)
        .or(list_rollups)
        .or(get_batch)
        .or(stats)
}

fn with_service(
    service: Arc<RollupService>,
) -> impl Filter<Extract = (Arc<RollupService>,), Error = std::convert::Infallible> + Clone {
    warp::any().map(move || service.clone())
}

// Handler implementations
async fn handle_deploy_rollup(
    req: DeployRollupRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    let rollup_type = match req.rollup_type.as_str() {
        "optimistic" => RollupType::Optimistic,
        "zk" => RollupType::ZkRollup,
        "sovereign" => RollupType::Sovereign,
        _ => {
            return Ok(warp::reply::json(&ApiResponse::<String> {
                success: false,
                data: None,
                error: Some("Invalid rollup type".to_string()),
            }))
        }
    };

    match service.deploy_rollup(req.name, rollup_type, req.operator) {
        Ok(rollup_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rollup_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_submit_transaction(
    req: SubmitTransactionRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_transaction(req.rollup_id, req.from, req.to, req.value, req.data) {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_create_batch(
    req: CreateBatchRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.create_batch(req.rollup_id, req.tx_count, req.new_state_root) {
        Ok(batch_id) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(batch_id),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_fraud_proof(
    req: SubmitProofRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_fraud_proof(req.rollup_id, req.batch_id, req.proof) {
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

async fn handle_validity_proof(
    req: SubmitProofRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.submit_validity_proof(req.rollup_id, req.batch_id, req.proof) {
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

async fn handle_finalize_batch(
    req: FinalizeBatchRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.finalize_batch(req.rollup_id, req.batch_id) {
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

async fn handle_bridge_deposit(
    req: BridgeRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.bridge_deposit(req.rollup_id, req.address, req.amount).await {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_bridge_withdraw(
    req: BridgeRequest,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.bridge_withdraw(req.rollup_id, req.address, req.amount).await {
        Ok(tx_hash) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(tx_hash),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<String> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_rollup(
    rollup_id: String,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    match service.get_rollup(rollup_id) {
        Ok(rollup) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(rollup),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<Rollup> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_list_rollups(service: Arc<RollupService>) -> Result<impl Reply, Rejection> {
    let rollups = service.list_rollups();
    Ok(warp::reply::json(&ApiResponse {
        success: true,
        data: Some(rollups),
        error: None::<String>,
    }))
}

async fn handle_get_batch(
    rollup_id: String,
    batch_id: String,
    service: Arc<RollupService>,
) -> Result<impl Reply, Rejection> {
    let batch_id_num = match batch_id.parse::<u128>() {
        Ok(id) => id,
        Err(_) => {
            return Ok(warp::reply::json(&ApiResponse::<RollupBatch> {
                success: false,
                data: None,
                error: Some("Invalid batch ID".to_string()),
            }))
        }
    };

    match service.get_batch(rollup_id, batch_id_num) {
        Ok(batch) => Ok(warp::reply::json(&ApiResponse {
            success: true,
            data: Some(batch),
            error: None,
        })),
        Err(e) => Ok(warp::reply::json(&ApiResponse::<RollupBatch> {
            success: false,
            data: None,
            error: Some(e),
        })),
    }
}

async fn handle_get_stats(service: Arc<RollupService>) -> Result<impl Reply, Rejection> {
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

    #[tokio::test]
    async fn deposit_and_withdraw_move_real_balances_capped_by_deposits() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::Optimistic, "op".to_string())
            .unwrap();

        svc.bridge_deposit(rid.clone(), "alice".to_string(), 400)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(600));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(400));
        assert_eq!(svc.get_stats()["total_deposits"], 400);

        // Withdrawal above recorded deposits is rejected, nothing moves —
        // even for a different address with no deposits at all.
        assert!(svc
            .bridge_withdraw(rid.clone(), "alice".to_string(), 401)
            .await
            .is_err());
        assert!(svc
            .bridge_withdraw(rid.clone(), "mallory".to_string(), 1)
            .await
            .is_err());
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(400));

        svc.bridge_withdraw(rid.clone(), "alice".to_string(), 150)
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(750));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, Some(250));
        assert_eq!(svc.get_stats()["total_deposits"], 250);
    }

    #[tokio::test]
    async fn deposit_with_insufficient_funds_leaves_state_unchanged() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("bob", 10).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::ZkRollup, "op".to_string())
            .unwrap();

        assert!(svc
            .bridge_deposit(rid.clone(), "bob".to_string(), 11)
            .await
            .is_err());
        assert_eq!(state.get_balance("bob").await, Some(10));
        assert_eq!(state.get_balance(&rollup_escrow(&rid)).await, None);
        assert_eq!(svc.get_stats()["total_deposits"], 0);
        assert_eq!(svc.get_stats()["total_transactions"], 0);
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip_and_full_replace() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let svc = RollupService::new(state.clone());
        let rid = svc
            .deploy_rollup("r1".to_string(), RollupType::Sovereign, "op".to_string())
            .unwrap();
        svc.bridge_deposit(rid.clone(), "alice".to_string(), 400)
            .await
            .unwrap();
        svc.submit_transaction(
            rid.clone(),
            "alice".to_string(),
            "bob".to_string(),
            5,
            vec![1, 2, 3],
        )
        .unwrap();

        let snap = svc.snapshot();
        assert_eq!(snap["v"], 1);
        assert_eq!(snap["deposits"][&rid]["alice"], "400");

        // Restore into a service with unrelated state: fully replaced.
        let other_state = Arc::new(WorldState::new_in_memory());
        let restored = RollupService::new(other_state.clone());
        let other_rid = restored
            .deploy_rollup("other".to_string(), RollupType::Optimistic, "op".to_string())
            .unwrap();
        restored.restore(snap).unwrap();
        // The pre-existing rollup had the same generated id (rollup_1), so
        // check by name/content rather than existence.
        assert_eq!(other_rid, rid);
        assert_eq!(restored.get_rollup(rid.clone()).unwrap().name, "r1");
        assert_eq!(restored.get_rollup(rid.clone()).unwrap().transactions.len(), 1);
        assert_eq!(restored.get_stats()["total_deposits"], 400);

        // Deposit bookkeeping survived: fund the escrow in the new
        // WorldState (as persistence of balances would) and withdraw.
        other_state.set_balance(&rollup_escrow(&rid), 400).await;
        restored
            .bridge_withdraw(rid.clone(), "alice".to_string(), 400)
            .await
            .unwrap();
        assert_eq!(other_state.get_balance("alice").await, Some(400));

        // Bad version rejected, state untouched.
        assert!(restored.restore(serde_json::json!({"v": 99})).is_err());
        assert_eq!(restored.get_stats()["total_rollups"], 1);
    }
}
