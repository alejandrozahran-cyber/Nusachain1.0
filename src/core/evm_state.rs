//! Batch 73 — EVM replicated-state bridge.
//!
//! Contract accounts (nonce/code/storage) and EVM receipts
//! (status/gas/contract address/logs) persist in `module_state`
//! under [`EVM_STATE_KEY`], so they are bound into
//! `module_state_hash` and the Merkle state root, snapshot /
//! restore with the rest of replicated state, and converge on
//! every validator that executes the same ordered tx log.
//! Balances are NOT duplicated here: native account balances
//! remain authoritative (supply accounting unchanged), the
//! interpreter reads them through the NeedAccount load/retry
//! contract and commits final touched balances through
//! [`WorldState::apply_account_updates`] inside the ambient
//! block transaction.
//!
//! Transaction semantics match Ethereum receipts: an EVM tx
//! that reverts or halts still consumes its sequence and the
//! fixed wallet fee, with all value/state effects rolled back
//! and receipt status 0. A tx that is invalid before execution
//! (wrong sequence, insufficient balance for amount + fee)
//! fails exactly like a native transfer failure today.
//!
//! Known limits, stated plainly:
//! - The whole EVM state JSON is loaded/saved per EVM tx and
//!   call frames snapshot-clone the world; correct and
//!   deterministic, O(state) per tx. Per-account rows + a
//!   journal are the optimisation path, not yet built.
//! - COINBASE returns the zero address (proposer identity is
//!   not threaded through the executor); PREVRANDAO is the
//!   previous block hash. Both are deterministic across
//!   validators.
//! - Receipts/logs are pruned to the most recent
//!   [`MAX_EVM_RECEIPTS`] entries (deterministic order).

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::nusa_tx::{NusaTxReceipt, NusaTxV1, VERSION_SECP256K1, WALLET_GAS_PRICE_WEI};
#[cfg(test)]
use super::nusa_tx::{MAINNET_CHAIN_ID, WALLET_FIXED_FEE_NATIVE};
use super::state::{WorldState, EVM_STATE_KEY};
use crate::vm::evm::{
    execute_top_level, simulate_call, EvmAccount, EvmLog, EvmStatus, EvmWorld, TopKind,
    TopOutcome, TxContext, U256,
};

pub const MAX_EVM_RECEIPTS: usize = 10_000;
const MAX_ACCOUNT_LOADS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmLogRecord {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmReceiptRecord {
    pub height: u64,
    pub status: bool,
    pub gas_used: u64,
    pub contract_address: Option<String>,
    pub from: String,
    pub to: Option<String>,
    pub logs: Vec<EvmLogRecord>,
}

#[derive(Debug, Clone, Default)]
pub struct EvmStateData {
    pub accounts: BTreeMap<[u8; 20], EvmAccount>,
    pub receipts: BTreeMap<String, EvmReceiptRecord>,
    pub receipt_order: Vec<String>,
}

fn hex_addr(addr: &[u8; 20]) -> String {
    format!("0x{}", hex::encode(addr))
}

fn parse_addr(s: &str) -> Result<[u8; 20], String> {
    let bytes = hex::decode(s.strip_prefix("0x").unwrap_or(s))
        .map_err(|_| format!("evm state: bad address {s}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("evm state: bad address length {s}"))
}

impl EvmStateData {
    pub fn to_json(&self) -> Value {
        let accounts: Vec<Value> = self
            .accounts
            .iter()
            .map(|(addr, account)| {
                let storage: Vec<Value> = account
                    .storage
                    .iter()
                    .map(|(key, value)| {
                        json!([
                            format!("0x{}", hex::encode(key)),
                            format!("0x{}", hex::encode(value.to_be_bytes()))
                        ])
                    })
                    .collect();
                json!({
                    "address": hex_addr(addr),
                    "nonce": account.nonce,
                    "code": format!("0x{}", hex::encode(&account.code)),
                    "storage": storage,
                })
            })
            .collect();
        let receipts: Vec<Value> = self
            .receipt_order
            .iter()
            .filter_map(|hash| self.receipts.get(hash).map(|r| (hash, r)))
            .map(|(hash, r)| {
                json!({
                    "hash": hash,
                    "height": r.height,
                    "status": r.status,
                    "gas_used": r.gas_used,
                    "contract_address": r.contract_address,
                    "from": r.from,
                    "to": r.to,
                    "logs": r.logs.iter().map(|log| json!({
                        "address": log.address,
                        "topics": log.topics,
                        "data": log.data,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({ "version": 1, "accounts": accounts, "receipts": receipts })
    }

    pub fn from_json(value: &Value) -> Result<Self, String> {
        let mut data = EvmStateData::default();
        let accounts = value
            .get("accounts")
            .and_then(|v| v.as_array())
            .ok_or("evm state: missing accounts")?;
        for entry in accounts {
            let addr = parse_addr(
                entry
                    .get("address")
                    .and_then(|v| v.as_str())
                    .ok_or("evm state: account missing address")?,
            )?;
            let nonce = entry
                .get("nonce")
                .and_then(|v| v.as_u64())
                .ok_or("evm state: account missing nonce")?;
            let code_hex = entry
                .get("code")
                .and_then(|v| v.as_str())
                .ok_or("evm state: account missing code")?;
            let code = hex::decode(code_hex.strip_prefix("0x").unwrap_or(code_hex))
                .map_err(|_| "evm state: bad code hex")?;
            if code.len() > crate::vm::evm::MAX_CODE_SIZE {
                return Err("evm state: code exceeds EIP-170 size".to_string());
            }
            let mut storage = BTreeMap::new();
            for pair in entry
                .get("storage")
                .and_then(|v| v.as_array())
                .ok_or("evm state: account missing storage")?
            {
                let pair = pair.as_array().ok_or("evm state: bad storage entry")?;
                if pair.len() != 2 {
                    return Err("evm state: bad storage entry".to_string());
                }
                let key_hex = pair[0].as_str().ok_or("evm state: bad storage key")?;
                let value_hex = pair[1].as_str().ok_or("evm state: bad storage value")?;
                let key: [u8; 32] = hex::decode(key_hex.strip_prefix("0x").unwrap_or(key_hex))
                    .map_err(|_| "evm state: bad storage key hex")?
                    .try_into()
                    .map_err(|_| "evm state: bad storage key length")?;
                let value_bytes =
                    hex::decode(value_hex.strip_prefix("0x").unwrap_or(value_hex))
                        .map_err(|_| "evm state: bad storage value hex")?;
                if value_bytes.len() != 32 {
                    return Err("evm state: bad storage value length".to_string());
                }
                storage.insert(key, U256::from_be_bytes(&value_bytes));
            }
            if data
                .accounts
                .insert(addr, EvmAccount { nonce, code, storage })
                .is_some()
            {
                return Err("evm state: duplicate account".to_string());
            }
        }
        if let Some(receipts) = value.get("receipts").and_then(|v| v.as_array()) {
            for entry in receipts {
                let hash = entry
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .ok_or("evm state: receipt missing hash")?
                    .to_string();
                let logs = entry
                    .get("logs")
                    .and_then(|v| v.as_array())
                    .map(|logs| {
                        logs.iter()
                            .map(|log| EvmLogRecord {
                                address: log
                                    .get("address")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("0x0000000000000000000000000000000000000000")
                                    .to_string(),
                                topics: log
                                    .get("topics")
                                    .and_then(|v| v.as_array())
                                    .map(|topics| {
                                        topics
                                            .iter()
                                            .filter_map(|t| t.as_str().map(|s| s.to_string()))
                                            .collect()
                                    })
                                    .unwrap_or_default(),
                                data: log
                                    .get("data")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("0x")
                                    .to_string(),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let record = EvmReceiptRecord {
                    height: entry.get("height").and_then(|v| v.as_u64()).unwrap_or(0),
                    status: entry.get("status").and_then(|v| v.as_bool()).unwrap_or(false),
                    gas_used: entry.get("gas_used").and_then(|v| v.as_u64()).unwrap_or(0),
                    contract_address: entry
                        .get("contract_address")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    from: entry
                        .get("from")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    to: entry.get("to").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    logs,
                };
                if data.receipts.insert(hash.clone(), record).is_none() {
                    data.receipt_order.push(hash);
                }
            }
        }
        Ok(data)
    }

    fn record_receipt(&mut self, hash: String, record: EvmReceiptRecord) {
        if self.receipts.insert(hash.clone(), record).is_none() {
            self.receipt_order.push(hash);
        }
        while self.receipt_order.len() > MAX_EVM_RECEIPTS {
            let oldest = self.receipt_order.remove(0);
            self.receipts.remove(&oldest);
        }
    }
}

pub async fn load_evm_state(state: &WorldState) -> Result<EvmStateData, String> {
    match state.load_module_state(EVM_STATE_KEY).await? {
        Some(value) => EvmStateData::from_json(&value),
        None => Ok(EvmStateData::default()),
    }
}

async fn save_evm_state(state: &WorldState, data: &EvmStateData) -> Result<(), String> {
    state.save_module_state(EVM_STATE_KEY, &data.to_json()).await
}

async fn block_context(
    state: &WorldState,
    origin: [u8; 20],
    chain_id: u32,
    block_number: u64,
    block_ts: i64,
) -> TxContext {
    let mut block_hashes = BTreeMap::new();
    let start = block_number.saturating_sub(256);
    for height in start..block_number {
        if let Ok(Some(block)) = state.try_get_block(height as u128).await {
            if let Ok(bytes) = hex::decode(block.hash.trim_start_matches("0x")) {
                if bytes.len() == 32 {
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(&bytes);
                    block_hashes.insert(height, hash);
                }
            }
        }
    }
    let prevrandao = block_number
        .checked_sub(1)
        .and_then(|prev| block_hashes.get(&prev).copied())
        .map(|hash| U256::from_be_bytes(&hash))
        .unwrap_or_default();
    TxContext {
        origin,
        chain_id: chain_id as u64,
        timestamp: block_ts.max(0) as u64,
        block_number,
        gas_price: U256::from_u128(WALLET_GAS_PRICE_WEI),
        coinbase: [0u8; 20],
        base_fee: U256::from_u128(WALLET_GAS_PRICE_WEI),
        block_gas_limit: 30_000_000,
        prevrandao,
        block_hashes,
    }
}

type LoadedAccounts = BTreeMap<[u8; 20], Option<(u128, u64)>>;

fn seed_world(data: &EvmStateData, loaded: &LoadedAccounts) -> EvmWorld {
    let mut world = EvmWorld {
        accounts: data.accounts.clone(),
        ..Default::default()
    };
    for (addr, account) in loaded {
        match account {
            Some((balance, sequence)) => {
                world.balances_native.insert(*addr, *balance);
                world.sequences.insert(*addr, *sequence);
            }
            None => {
                world.absent.insert(*addr);
            }
        }
    }
    world
}

async fn load_account(
    state: &WorldState,
    loaded: &mut LoadedAccounts,
    addr: [u8; 20],
) -> Result<(), String> {
    if loaded.contains_key(&addr) {
        return Ok(());
    }
    if loaded.len() >= MAX_ACCOUNT_LOADS {
        return Err("EVM execution touched too many accounts".to_string());
    }
    let bech32 = NusaTxV1::address_from_account_bytes(&addr);
    let account = state.try_get_balance_and_sequence(&bech32).await?;
    loaded.insert(addr, account);
    Ok(())
}

#[derive(Debug, Clone)]
pub struct TxApplyOutcome {
    pub success: bool,
    pub error: Option<String>,
}

/// True if any tx in the batch may execute through the EVM
/// (explicit EVM tx, or a v3 call to an address with code).
/// Executor modes whose optimistic/batched models only know
/// native transfers fall back to sequential execution then, so
/// every mode produces the sequential result.
pub async fn batch_may_touch_evm(state: &WorldState, txs: &[NusaTxV1]) -> bool {
    if txs.iter().any(|tx| tx.is_evm_tx()) {
        return true;
    }
    if !txs.iter().any(|tx| tx.version == VERSION_SECP256K1) {
        return false;
    }
    match load_evm_state(state).await {
        Ok(data) => txs.iter().any(|tx| {
            tx.version == VERSION_SECP256K1
                && NusaTxV1::address_to_bytes(&tx.to)
                    .map(|addr| data.accounts.get(&addr).map(|a| !a.code.is_empty()).unwrap_or(false))
                    .unwrap_or(false)
        }),
        // Corrupt EVM state: force the sequential path, which
        // surfaces the load error deterministically per tx.
        Err(_) => true,
    }
}

/// Apply one tx: native transfer path unchanged, EVM path for
/// deployments / contract calls / calls to coded addresses.
/// `Err` = invalid before execution (sequence/balance/state
/// load), matching native failure semantics; `Ok(success:
/// false)` = executed and reverted/halted (sequence + fee
/// consumed, effects rolled back).
pub async fn apply_tx_full(
    state: &WorldState,
    tx: &NusaTxV1,
    block_number: u64,
    block_ts: i64,
) -> Result<TxApplyOutcome, String> {
    let mut evm_data: Option<EvmStateData> = None;
    let is_evm = if tx.is_evm_tx() {
        true
    } else if tx.version == VERSION_SECP256K1 {
        let data = load_evm_state(state).await?;
        let to_has_code = NusaTxV1::address_to_bytes(&tx.to)
            .map(|addr| data.accounts.get(&addr).map(|a| !a.code.is_empty()).unwrap_or(false))
            .unwrap_or(false);
        evm_data = Some(data);
        to_has_code
    } else {
        false
    };
    if !is_evm {
        state
            .apply_nusa_tx(&tx.from, &tx.to, tx.sequence, tx.amount, tx.fee)
            .await?;
        return Ok(TxApplyOutcome { success: true, error: None });
    }

    let sender = NusaTxV1::address_to_bytes(&tx.from)?;
    let to = NusaTxV1::address_to_bytes(&tx.to)?;
    let (sender_balance, sender_sequence) = state
        .try_get_balance_and_sequence(&tx.from)
        .await?
        .ok_or_else(|| "Sender not found".to_string())?;
    if sender_sequence != tx.sequence {
        return Err(format!(
            "Invalid sequence: expected {}, got {}",
            sender_sequence, tx.sequence
        ));
    }
    let total_cost = tx
        .amount
        .checked_add(tx.fee)
        .ok_or_else(|| "Overflow when computing total cost".to_string())?;
    if sender_balance < total_cost {
        return Err(format!(
            "Insufficient balance: has {}, needs {} (amount {} + fee {})",
            sender_balance, total_cost, tx.amount, tx.fee
        ));
    }

    let mut data = match evm_data {
        Some(data) => data,
        None => load_evm_state(state).await?,
    };
    let ctx = block_context(state, sender, tx.chain_id, block_number, block_ts).await;
    let gas_limit = tx
        .eth_gas_limit
        .unwrap_or(21_000)
        .min(u64::MAX as u128) as u64;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    loaded.insert(sender, Some((sender_balance, sender_sequence)));
    if !tx.eth_create {
        load_account(state, &mut loaded, to).await?;
    }

    let (world, outcome) = loop {
        let mut world = seed_world(&data, &loaded);
        let kind = if tx.eth_create {
            TopKind::Create
        } else {
            TopKind::Call { to }
        };
        let outcome = execute_top_level(
            &mut world,
            &ctx,
            sender,
            tx.sequence,
            kind,
            tx.amount,
            tx.eth_data.clone(),
            gas_limit,
        );
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut loaded, addr).await?;
            continue;
        }
        break (world, outcome);
    };

    let success = outcome.status == EvmStatus::Success;
    // Commit contract accounts (prune truly-empty entries so
    // the canonical state stays minimal).
    data.accounts = world
        .accounts
        .into_iter()
        .filter(|(_, a)| !a.code.is_empty() || a.nonce > 0 || !a.storage.is_empty())
        .collect();
    data.record_receipt(
        tx.hash.clone(),
        EvmReceiptRecord {
            height: block_number,
            status: success,
            gas_used: outcome.gas_used,
            contract_address: outcome.contract_address.map(|a| hex_addr(&a)),
            from: hex_addr(&sender),
            to: if tx.eth_create { None } else { Some(hex_addr(&to)) },
            logs: outcome
                .logs
                .iter()
                .map(|log| EvmLogRecord {
                    address: hex_addr(&log.address),
                    topics: log
                        .topics
                        .iter()
                        .map(|t| format!("0x{}", hex::encode(t.to_be_bytes())))
                        .collect(),
                    data: format!("0x{}", hex::encode(&log.data)),
                })
                .collect(),
        },
    );
    save_evm_state(state, &data).await?;

    // Commit touched native balances; sender also pays the
    // fixed fee and advances sequence regardless of outcome.
    let mut updates: Vec<(String, u128, Option<u64>)> = Vec::new();
    for (addr, final_balance) in &world.balances_native {
        let original = loaded.get(addr).copied().flatten().map(|(b, _)| b);
        if *addr == sender {
            continue; // handled below with fee + sequence
        }
        match original {
            Some(balance) if balance == *final_balance => {}
            None if *final_balance == 0 => {}
            _ => updates.push((
                NusaTxV1::address_from_account_bytes(addr),
                *final_balance,
                None,
            )),
        }
    }
    let sender_final = world
        .balances_native
        .get(&sender)
        .copied()
        .unwrap_or(sender_balance);
    let sender_final = sender_final.checked_sub(tx.fee).ok_or_else(|| {
        "EVM execution left sender unable to pay fee (invariant violation)".to_string()
    })?;
    updates.push((tx.from.clone(), sender_final, Some(tx.sequence + 1)));
    state.apply_account_updates(&updates).await?;

    Ok(TxApplyOutcome {
        success,
        error: if success {
            None
        } else {
            Some(format!("EVM execution failed: {:?}", outcome.status))
        },
    })
}

/// `eth_call` simulation against latest replicated state.
/// Writes are discarded; NeedAccount loads retry like tx
/// execution. Returns the raw top outcome for RPC formatting.
pub async fn simulate_eth_call(
    state: &WorldState,
    from: [u8; 20],
    to: [u8; 20],
    value_wei: U256,
    data: Vec<u8>,
    gas_limit: u64,
    chain_id: u32,
) -> Result<TopOutcome, String> {
    let evm_data = load_evm_state(state).await?;
    let (block_number, block_ts) = match state.try_latest_block().await? {
        Some(tip) => (tip.height as u64, tip.ts),
        None => (0, 0),
    };
    let ctx = block_context(state, from, chain_id, block_number, block_ts).await;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    load_account(state, &mut loaded, from).await?;
    load_account(state, &mut loaded, to).await?;
    loop {
        let mut world = seed_world(&evm_data, &loaded);
        let outcome = simulate_call(&mut world, &ctx, from, to, value_wei, data.clone(), gas_limit);
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut loaded, addr).await?;
            continue;
        }
        return Ok(outcome);
    }
}

pub async fn evm_get_code(state: &WorldState, addr: [u8; 20]) -> Result<Vec<u8>, String> {
    let data = load_evm_state(state).await?;
    Ok(data
        .accounts
        .get(&addr)
        .map(|a| a.code.clone())
        .unwrap_or_default())
}

pub async fn evm_get_storage(
    state: &WorldState,
    addr: [u8; 20],
    slot: U256,
) -> Result<U256, String> {
    let data = load_evm_state(state).await?;
    Ok(data
        .accounts
        .get(&addr)
        .and_then(|a| a.storage.get(&slot.to_be_bytes()).copied())
        .unwrap_or_default())
}

pub async fn evm_get_receipt(
    state: &WorldState,
    hash: &str,
) -> Result<Option<EvmReceiptRecord>, String> {
    let data = load_evm_state(state).await?;
    Ok(data.receipts.get(&hash.to_lowercase()).cloned())
}

/// Logs in receipt order with (height, tx hash, log index),
/// filtered by optional address and first topic.
pub async fn evm_get_logs(
    state: &WorldState,
    from_height: u64,
    to_height: u64,
    address: Option<&str>,
    topic0: Option<&str>,
) -> Result<Vec<(u64, String, usize, EvmLogRecord)>, String> {
    let data = load_evm_state(state).await?;
    let mut out = Vec::new();
    for hash in &data.receipt_order {
        let Some(receipt) = data.receipts.get(hash) else {
            continue;
        };
        if receipt.height < from_height || receipt.height > to_height {
            continue;
        }
        for (index, log) in receipt.logs.iter().enumerate() {
            if let Some(address) = address {
                if !log.address.eq_ignore_ascii_case(address) {
                    continue;
                }
            }
            if let Some(topic0) = topic0 {
                match log.topics.first() {
                    Some(topic) if topic.eq_ignore_ascii_case(topic0) => {}
                    _ => continue,
                }
            }
            out.push((receipt.height, hash.clone(), index, log.clone()));
        }
    }
    Ok(out)
}

pub fn log_record(log: &EvmLog) -> EvmLogRecord {
    EvmLogRecord {
        address: hex_addr(&log.address),
        topics: log
            .topics
            .iter()
            .map(|t| format!("0x{}", hex::encode(t.to_be_bytes())))
            .collect(),
        data: format!("0x{}", hex::encode(&log.data)),
    }
}

#[cfg(test)]
pub(crate) fn signed_evm_tx(
    sequence: u64,
    create: bool,
    to: [u8; 20],
    amount: u128,
    data: Vec<u8>,
) -> NusaTxV1 {
    let mut key = [0u8; 32];
    key[31] = 1;
    let signing_key = k256::ecdsa::SigningKey::from_bytes((&key).into()).unwrap();
    let mut tx = NusaTxV1 {
        version: VERSION_SECP256K1,
        from: String::new(),
        to: NusaTxV1::address_from_account_bytes(&if create { [0u8; 20] } else { to }),
        amount,
        fee: WALLET_FIXED_FEE_NATIVE,
        sequence,
        memo: Vec::new(),
        chain_id: MAINNET_CHAIN_ID,
        pubkey: [0u8; 32],
        signature: [0u8; 64],
        pq_pubkey: None,
        pq_signature: None,
        eth_tx_type: Some(2),
        eth_gas_limit: Some(1_000_000),
        eth_gas_price: None,
        eth_max_priority_fee_per_gas: Some(WALLET_GAS_PRICE_WEI),
        eth_max_fee_per_gas: Some(WALLET_GAS_PRICE_WEI),
        secp256k1_signature: None,
        eth_data: data,
        eth_create: create,
        hash: String::new(),
    };
    let signing_hash = tx.eth_signing_hash().unwrap();
    let (sig, recovery_id) = signing_key.sign_prehash_recoverable(&signing_hash).unwrap();
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    signature[64] = recovery_id.to_byte();
    tx.secp256k1_signature = Some(signature);
    tx.from = tx.expected_from().unwrap();
    tx.hash = tx.calculate_hash();
    tx
}

#[cfg(test)]
pub(crate) fn deploy_initcode(runtime: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x60, runtime.len() as u8, 0x60, 12, 0x60, 0, 0x39,
        0x60, runtime.len() as u8, 0x60, 0, 0xf3,
    ];
    code.extend_from_slice(runtime);
    code
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nusa_tx::{
        MAINNET_CHAIN_ID, VERSION_SECP256K1, WALLET_FIXED_FEE_NATIVE, WALLET_GAS_PRICE_WEI,
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn batch73_replicated_deploy_call_receipt_and_root() {
        let state = Arc::new(WorldState::new_in_memory());
        let sender_eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let sender = NusaTxV1::eth_address_to_bech32(sender_eth).unwrap();
        state.create_account(sender.clone(), 5_000_000_000_000).await;
        let hash_before = state.module_state_hash().await.unwrap();

        // Runtime: SSTORE calldata at slot 0, LOG1 it, return it.
        let runtime = [
            0x60, 0, 0x35, 0x60, 0, 0x55, // store
            0x60, 0, 0x54, 0x60, 0, 0x52, // load + mstore
            0x60, 0xaa, 0x60, 32, 0x60, 0, 0xa1, // LOG1 topic 0xaa
            0x60, 32, 0x60, 0, 0xf3,
        ];
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        let outcome = apply_tx_full(&state, &deploy, 1, 1_700_000_000).await.unwrap();
        assert!(outcome.success, "{:?}", outcome.error);
        let receipt = evm_get_receipt(&state, &deploy.hash).await.unwrap().unwrap();
        assert!(receipt.status);
        let contract = receipt.contract_address.clone().unwrap();
        let contract_bytes = NusaTxV1::eth_address_to_account_bytes(&contract).unwrap();
        assert_eq!(evm_get_code(&state, contract_bytes).await.unwrap(), runtime);
        // State hash moved: EVM state is bound into replicated state.
        assert_ne!(state.module_state_hash().await.unwrap(), hash_before);

        let call = signed_evm_tx(
            1,
            false,
            contract_bytes,
            1_000_000,
            U256::from_u64(42).to_be_bytes().to_vec(),
        );
        let outcome = apply_tx_full(&state, &call, 2, 1_700_000_012).await.unwrap();
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            evm_get_storage(&state, contract_bytes, U256::ZERO).await.unwrap(),
            U256::from_u64(42)
        );
        let receipt = evm_get_receipt(&state, &call.hash).await.unwrap().unwrap();
        assert_eq!(receipt.logs.len(), 1);
        assert_eq!(receipt.logs[0].address, contract);
        // Value + fees moved exactly; supply conserved.
        let contract_bech32 = NusaTxV1::address_from_account_bytes(&contract_bytes);
        assert_eq!(state.get_balance(&contract_bech32).await, Some(1_000_000));
        assert_eq!(
            state.get_balance(&sender).await,
            Some(5_000_000_000_000 - 1_000_000 - 2 * WALLET_FIXED_FEE_NATIVE)
        );
        assert_eq!(state.get_sequence(&sender).await, Some(2));
        // Fees leave accounts here; block economics distributes
        // them (proposer/UBI/burn) at block level.
        assert_eq!(
            state.total_account_balances().await.unwrap(),
            5_000_000_000_000 - 2 * WALLET_FIXED_FEE_NATIVE
        );

        // eth_call simulation reads storage without persisting.
        let sim = simulate_eth_call(
            &state,
            [0u8; 20],
            contract_bytes,
            U256::ZERO,
            U256::from_u64(7).to_be_bytes().to_vec(),
            1_000_000,
            MAINNET_CHAIN_ID,
        )
        .await
        .unwrap();
        assert_eq!(sim.status, EvmStatus::Success);
        assert_eq!(U256::from_be_bytes(&sim.return_data).0[0], 7);
        assert_eq!(
            evm_get_storage(&state, contract_bytes, U256::ZERO).await.unwrap(),
            U256::from_u64(42),
            "eth_call must not persist"
        );
    }

    #[tokio::test]
    async fn batch73_revert_consumes_fee_and_sequence() {
        let state = Arc::new(WorldState::new_in_memory());
        let sender = NusaTxV1::eth_address_to_bech32("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
            .unwrap();
        state.create_account(sender.clone(), 1_000_000_000).await;
        let runtime = [0x60, 0, 0x60, 0, 0xfd]; // REVERT
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        assert!(apply_tx_full(&state, &deploy, 1, 100).await.unwrap().success);
        let contract = evm_get_receipt(&state, &deploy.hash)
            .await
            .unwrap()
            .unwrap()
            .contract_address
            .unwrap();
        let contract_bytes = NusaTxV1::eth_address_to_account_bytes(&contract).unwrap();
        let call = signed_evm_tx(1, false, contract_bytes, 5_000_000, vec![1, 2, 3]);
        let outcome = apply_tx_full(&state, &call, 2, 112).await.unwrap();
        assert!(!outcome.success);
        // Fee + sequence consumed, value rolled back.
        assert_eq!(state.get_sequence(&sender).await, Some(2));
        assert_eq!(
            state.get_balance(&sender).await,
            Some(1_000_000_000 - 2 * WALLET_FIXED_FEE_NATIVE)
        );
        let receipt = evm_get_receipt(&state, &call.hash).await.unwrap().unwrap();
        assert!(!receipt.status);
    }

    #[tokio::test]
    async fn batch73_two_validators_same_state_hash() {
        // Same ordered txs on two independent states => identical
        // module_state_hash (deterministic replicated execution).
        let runtime = [0x60, 0, 0x35, 0x60, 0, 0x55, 0x00];
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        let mut hashes = Vec::new();
        for _ in 0..2 {
            let state = Arc::new(WorldState::new_in_memory());
            let sender =
                NusaTxV1::eth_address_to_bech32("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
                    .unwrap();
            state.create_account(sender, 1_000_000_000).await;
            assert!(apply_tx_full(&state, &deploy, 1, 1_700_000_000).await.unwrap().success);
            let contract = evm_get_receipt(&state, &deploy.hash)
                .await
                .unwrap()
                .unwrap()
                .contract_address
                .unwrap();
            let contract_bytes = NusaTxV1::eth_address_to_account_bytes(&contract).unwrap();
            let call = signed_evm_tx(
                1,
                false,
                contract_bytes,
                0,
                U256::from_u64(123).to_be_bytes().to_vec(),
            );
            assert!(apply_tx_full(&state, &call, 2, 1_700_000_012).await.unwrap().success);
            hashes.push(state.module_state_hash().await.unwrap());
        }
        assert_eq!(hashes[0], hashes[1]);
    }
}

/// Sequential batch execution through [`apply_tx_full`]: the
/// reference semantics every executor mode must match, and the
/// fallback for modes whose optimistic/batched models only
/// understand native transfers when a batch touches the EVM.
pub async fn execute_batch_sequential(
    state: &WorldState,
    transactions: &[NusaTxV1],
    block_number: u64,
    block_ts: i64,
) -> Vec<NusaTxReceipt> {
    let mut receipts = Vec::with_capacity(transactions.len());
    for tx in transactions {
        receipts.push(match apply_tx_full(state, tx, block_number, block_ts).await {
            Ok(outcome) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: outcome.success,
                error: outcome.error,
                ts: block_ts,
                fee_charged: true,
            },
            Err(e) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: false,
                error: Some(format!("Execution failed: {e}")),
                ts: block_ts,
                fee_charged: false,
            },
        });
    }
    receipts
}

/// Deployment simulation for `eth_estimateGas` (no `to`):
/// initcode executes against latest state, writes discarded.
/// The contract address derives from the sender's current
/// sequence, as the real deployment tx would.
pub async fn simulate_eth_deploy(
    state: &WorldState,
    from: [u8; 20],
    value_wei: U256,
    initcode: Vec<u8>,
    gas_limit: u64,
    chain_id: u32,
) -> Result<TopOutcome, String> {
    let Some(value_native) = crate::vm::evm::wei_to_native(&value_wei) else {
        return Ok(TopOutcome {
            status: EvmStatus::Reverted,
            return_data: Vec::new(),
            gas_used: 0,
            logs: Vec::new(),
            contract_address: None,
        });
    };
    let evm_data = load_evm_state(state).await?;
    let (block_number, block_ts) = match state.try_latest_block().await? {
        Some(tip) => (tip.height as u64, tip.ts),
        None => (0, 0),
    };
    let ctx = block_context(state, from, chain_id, block_number, block_ts).await;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    load_account(state, &mut loaded, from).await?;
    let sender_sequence = loaded
        .get(&from)
        .copied()
        .flatten()
        .map(|(_, sequence)| sequence)
        .unwrap_or(0);
    loop {
        let mut world = seed_world(&evm_data, &loaded);
        // Top up simulated sender like eth_call (world discarded).
        let balance = world.balance_native_known(&from).unwrap_or(0);
        if balance < value_native {
            world.balances_native.insert(from, value_native);
            world.absent.remove(&from);
        }
        let outcome = execute_top_level(
            &mut world,
            &ctx,
            from,
            sender_sequence,
            TopKind::Create,
            value_native,
            initcode.clone(),
            gas_limit,
        );
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut loaded, addr).await?;
            continue;
        }
        return Ok(outcome);
    }
}
