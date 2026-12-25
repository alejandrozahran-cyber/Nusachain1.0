//! Batch 73 — EVM replicated-state bridge; batch 78 rows.
//!
//! Contract accounts (nonce/code/storage) persist as
//! per-account `module_state` rows and EVM receipts
//! (status/gas/contract address/logs) in one receipts row, so
//! they are bound into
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
//! - Batch 78: accounts load/save as per-account rows, so an
//!   EVM tx touches O(touched accounts) module-state leaves,
//!   not the whole EVM state. Receipts still share one row
//!   (pruned to [`MAX_EVM_RECEIPTS`]), so recording a receipt
//!   rewrites that row; call frames snapshot-clone the
//!   touched-accounts-only world. A legacy batch-73..77 blob
//!   under [`EVM_STATE_KEY`] migrates to rows on the first EVM
//!   save; the format is bound into `MODULE_STATE_FORMAT` /
//!   the consensus config hash, so pre-78 nodes fail the
//!   handshake instead of diverging on the new leaf set.
//! - COINBASE returns the zero address (proposer identity is
//!   not threaded through the executor); PREVRANDAO is the
//!   previous block hash. Both are deterministic across
//!   validators.
//! - Receipts/logs are pruned to the most recent
//!   [`MAX_EVM_RECEIPTS`] entries (deterministic order).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use super::nusa_tx::{NusaTxReceipt, NusaTxV1, VERSION_SECP256K1, WALLET_GAS_PRICE_WEI};
#[cfg(test)]
use super::nusa_tx::{MAINNET_CHAIN_ID, WALLET_FIXED_FEE_NATIVE};
use super::state::{WorldState, EVM_STATE_KEY};
use crate::vm::evm::{
    execute_top_level_with_access_list, simulate_call_with_access_list, EvmAccount, EvmLog,
    EvmStatus, EvmWorld, TopKind, TopOutcome, TxContext, U256,
};

pub const MAX_EVM_RECEIPTS: usize = 10_000;
/// Batch 78 row keys. Account rows are
/// `evm-account-v2:0x<40 hex>`; receipts share one row; the
/// marker row distinguishes row format from a legacy blob
/// (and from a fresh state, which is row format from birth).
pub const EVM_ACCOUNT_ROW_PREFIX: &str = "evm-account-v2:";
pub const EVM_RECEIPTS_KEY: &str = "evm-receipts-v2";
/// Batch 79: one row per receipt (`evm-receipt-v3:<hash>`)
/// plus a small order row (hashes only, pruned to
/// MAX_EVM_RECEIPTS); recording a receipt no longer rewrites
/// every retained receipt. The batch-78 combined row under
/// EVM_RECEIPTS_KEY migrates on the first EVM save.
pub const EVM_RECEIPT_ROW_PREFIX: &str = "evm-receipt-v3:";
pub const EVM_RECEIPT_ORDER_KEY: &str = "evm-receipt-order-v3";
pub fn evm_receipt_row_key(hash: &str) -> String {
    format!("{EVM_RECEIPT_ROW_PREFIX}{hash}")
}
pub const EVM_FORMAT_MARKER_KEY: &str = "evm-state-format-v2";

pub fn evm_account_row_key(addr: &[u8; 20]) -> String {
    format!("{EVM_ACCOUNT_ROW_PREFIX}{}", hex_addr(addr))
}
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

/// Replicated EVM state (batch 78 per-account rows).
///
/// Row format: one module-state row per contract account
/// (`evm-account-v2:0x…`), one receipts row, one format
/// marker. Accounts load on demand (only the ones execution
/// touches, via `ensure_account`), receipts load only for
/// receipt/log queries or when a new receipt is recorded,
/// and saving writes only changed account rows (deleting
/// pruned ones) plus the receipts row. A legacy batch-73..77
/// blob under `EVM_STATE_KEY` loads read-only in legacy mode
/// and migrates to rows on the first save, deterministically
/// on every validator executing the same tx.
#[derive(Debug, Clone, Default)]
pub struct EvmStateData {
    /// Legacy blob JSON in legacy mode; `None` in row mode.
    source: Option<Value>,
    /// True when accounts live in per-account rows (fresh
    /// state or migrated); false for a legacy blob not yet
    /// migrated by an EVM save.
    row_backed: bool,
    /// Address -> index into the source accounts array.
    account_index: BTreeMap<[u8; 20], usize>,
    /// Parsed account cache. `None` = known absent/pruned.
    accounts: BTreeMap<[u8; 20], Option<EvmAccount>>,
    /// Accounts whose logical value differs from the source.
    changed_accounts: BTreeSet<[u8; 20]>,
    /// Receipt recorded by the current transaction, applied
    /// to the JSON on save.
    pending_receipt: Option<(String, EvmReceiptRecord)>,
    /// Fully parsed receipts, only for log/receipt queries.
    receipts: BTreeMap<String, EvmReceiptRecord>,
    receipt_order: Vec<String>,
    receipts_parsed: bool,
}

fn account_json(addr: &[u8; 20], account: &EvmAccount) -> Value {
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
}

fn receipt_json(hash: &str, r: &EvmReceiptRecord) -> Value {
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
}

fn parse_account_entry(entry: &Value) -> Result<EvmAccount, String> {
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
        let value_bytes = hex::decode(value_hex.strip_prefix("0x").unwrap_or(value_hex))
            .map_err(|_| "evm state: bad storage value hex")?;
        if value_bytes.len() != 32 {
            return Err("evm state: bad storage value length".to_string());
        }
        storage.insert(key, U256::from_be_bytes(&value_bytes));
    }
    Ok(EvmAccount {
        nonce,
        code,
        storage,
    })
}

fn parse_receipt_entry(entry: &Value) -> Result<(String, EvmReceiptRecord), String> {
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
        status: entry
            .get("status")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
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
        to: entry
            .get("to")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        logs,
    };
    Ok((hash, record))
}

impl EvmStateData {
    /// Index the stored JSON without parsing account bodies
    /// or receipts. Address-level corruption (missing/duplicate
    /// accounts) still fails here; body-level corruption fails
    /// deterministically when that account is first touched.
    pub fn from_json(value: Value) -> Result<Self, String> {
        let accounts = value
            .get("accounts")
            .and_then(|v| v.as_array())
            .ok_or("evm state: missing accounts")?;
        let mut account_index = BTreeMap::new();
        for (index, entry) in accounts.iter().enumerate() {
            let addr = parse_addr(
                entry
                    .get("address")
                    .and_then(|v| v.as_str())
                    .ok_or("evm state: account missing address")?,
            )?;
            if account_index.insert(addr, index).is_some() {
                return Err("evm state: duplicate account".to_string());
            }
        }
        Ok(Self {
            source: Some(value),
            account_index,
            ..Default::default()
        })
    }

    fn source_account_entry(&self, addr: &[u8; 20]) -> Option<&Value> {
        let index = self.account_index.get(addr)?;
        self.source
            .as_ref()?
            .get("accounts")?
            .as_array()?
            .get(*index)
    }

    /// Logical account value, parsing from the source JSON on
    /// first access and caching afterwards.
    pub fn account(&mut self, addr: &[u8; 20]) -> Result<Option<EvmAccount>, String> {
        if let Some(cached) = self.accounts.get(addr) {
            return Ok(cached.clone());
        }
        let parsed = match self.source_account_entry(addr) {
            Some(entry) => Some(parse_account_entry(entry)?),
            None => None,
        };
        self.accounts.insert(*addr, parsed.clone());
        Ok(parsed)
    }

    /// Whether the account has deployed code, without parsing
    /// its storage.
    pub fn has_code(&mut self, addr: &[u8; 20]) -> Result<bool, String> {
        if let Some(cached) = self.accounts.get(addr) {
            return Ok(cached.as_ref().map(|a| !a.code.is_empty()).unwrap_or(false));
        }
        match self.source_account_entry(addr) {
            Some(entry) => {
                let code_hex = entry
                    .get("code")
                    .and_then(|v| v.as_str())
                    .ok_or("evm state: account missing code")?;
                let body = code_hex.strip_prefix("0x").unwrap_or(code_hex);
                if body.len() % 2 != 0 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("evm state: bad code hex".to_string());
                }
                Ok(!body.is_empty())
            }
            None => Ok(false),
        }
    }

    /// Set the logical account value (`None` prunes it),
    /// marking it changed only if it actually differs. In row
    /// mode an uncached account (e.g. a freshly created
    /// contract) is conservatively marked changed.
    pub fn set_account(&mut self, addr: [u8; 20], value: Option<EvmAccount>) -> Result<(), String> {
        let differs = if self.row_backed && !self.accounts.contains_key(&addr) {
            value.is_some()
        } else {
            self.account(&addr)? != value
        };
        if differs {
            self.changed_accounts.insert(addr);
        }
        self.accounts.insert(addr, value);
        Ok(())
    }

    /// Load one account into the cache: from its row in row
    /// mode, from the legacy blob otherwise.
    pub async fn ensure_account(
        &mut self,
        state: &WorldState,
        addr: &[u8; 20],
    ) -> Result<(), String> {
        if self.accounts.contains_key(addr) {
            return Ok(());
        }
        if !self.row_backed {
            self.account(addr)?;
            return Ok(());
        }
        let parsed = match state.load_module_state(&evm_account_row_key(addr)).await? {
            Some(entry) => {
                let entry_addr = parse_addr(
                    entry
                        .get("address")
                        .and_then(|v| v.as_str())
                        .ok_or("evm state: account row missing address")?,
                )?;
                if entry_addr != *addr {
                    return Err("evm state: account row address mismatch".to_string());
                }
                Some(parse_account_entry(&entry)?)
            }
            None => None,
        };
        self.accounts.insert(*addr, parsed);
        Ok(())
    }

    pub async fn has_code_in(
        &mut self,
        state: &WorldState,
        addr: &[u8; 20],
    ) -> Result<bool, String> {
        if self.row_backed {
            self.ensure_account(state, addr).await?;
        }
        self.has_code(addr)
    }

    /// Load receipts (row mode: receipts row; legacy: blob).
    pub async fn ensure_receipts(&mut self, state: &WorldState) -> Result<(), String> {
        if self.receipts_parsed {
            return Ok(());
        }
        if self.row_backed {
            if let Some(value) = state.load_module_state(EVM_RECEIPT_ORDER_KEY).await? {
                let order = value
                    .get("order")
                    .and_then(|v| v.as_array())
                    .ok_or("evm state: receipt order row missing order")?;
                for entry in order {
                    let hash = entry
                        .as_str()
                        .ok_or("evm state: bad receipt order entry")?
                        .to_string();
                    if self.receipts.contains_key(&hash) {
                        continue;
                    }
                    let row = state
                        .load_module_state(&evm_receipt_row_key(&hash))
                        .await?
                        .ok_or("evm state: receipt row missing for ordered hash")?;
                    let (row_hash, record) = parse_receipt_entry(&row)?;
                    if row_hash != hash {
                        return Err("evm state: receipt row hash mismatch".to_string());
                    }
                    self.receipts.insert(hash.clone(), record);
                    self.receipt_order.push(hash);
                }
            } else if let Some(value) = state.load_module_state(EVM_RECEIPTS_KEY).await? {
                let receipts = value
                    .get("receipts")
                    .and_then(|v| v.as_array())
                    .ok_or("evm state: receipts row missing receipts")?;
                for entry in receipts {
                    let (hash, record) = parse_receipt_entry(entry)?;
                    if self.receipts.insert(hash.clone(), record).is_none() {
                        self.receipt_order.push(hash);
                    }
                }
            }
            if let Some((hash, record)) = &self.pending_receipt {
                if self.receipts.insert(hash.clone(), record.clone()).is_none() {
                    self.receipt_order.push(hash.clone());
                }
            }
            self.receipts_parsed = true;
            Ok(())
        } else {
            self.parse_all_receipts()
        }
    }

    fn receipts_row_json(&self) -> Value {
        let start = self.receipt_order.len().saturating_sub(MAX_EVM_RECEIPTS);
        let receipts: Vec<Value> = self.receipt_order[start..]
            .iter()
            .filter_map(|hash| self.receipts.get(hash).map(|r| receipt_json(hash, r)))
            .collect();
        json!({ "version": 2, "receipts": receipts })
    }

    fn receipt_order_json(&self) -> Value {
        let start = self.receipt_order.len().saturating_sub(MAX_EVM_RECEIPTS);
        json!({ "version": 3, "order": self.receipt_order[start..].to_vec() })
    }
    fn pruned_receipt_hashes(&self) -> Vec<String> {
        let start = self.receipt_order.len().saturating_sub(MAX_EVM_RECEIPTS);
        self.receipt_order[..start].to_vec()
    }
    fn record_receipt(&mut self, hash: String, record: EvmReceiptRecord) {
        self.pending_receipt = Some((hash, record));
    }

    fn parse_all_receipts(&mut self) -> Result<(), String> {
        if self.receipts_parsed {
            return Ok(());
        }
        if let Some(receipts) = self
            .source
            .as_ref()
            .and_then(|v| v.get("receipts"))
            .and_then(|v| v.as_array())
        {
            for entry in receipts {
                let (hash, record) = parse_receipt_entry(entry)?;
                if self.receipts.insert(hash.clone(), record).is_none() {
                    self.receipt_order.push(hash);
                }
            }
        }
        if let Some((hash, record)) = &self.pending_receipt {
            if self.receipts.insert(hash.clone(), record.clone()).is_none() {
                self.receipt_order.push(hash.clone());
            }
        }
        self.receipts_parsed = true;
        Ok(())
    }

    pub fn receipt(&mut self, hash: &str) -> Result<Option<EvmReceiptRecord>, String> {
        // Preserve batch-73 lookup semantics: the requested
        // hash is lowercased, stored hashes match exactly.
        let wanted = hash.to_lowercase();
        if let Some((pending_hash, record)) = &self.pending_receipt {
            if *pending_hash == wanted {
                return Ok(Some(record.clone()));
            }
        }
        if let Some(record) = self.receipts.get(&wanted) {
            return Ok(Some(record.clone()));
        }
        if let Some(receipts) = self
            .source
            .as_ref()
            .and_then(|v| v.get("receipts"))
            .and_then(|v| v.as_array())
        {
            for entry in receipts {
                if entry.get("hash").and_then(|v| v.as_str()) == Some(wanted.as_str()) {
                    return Ok(Some(parse_receipt_entry(entry)?.1));
                }
            }
        }
        Ok(None)
    }
}

pub async fn load_evm_state(state: &WorldState) -> Result<EvmStateData, String> {
    // Row format wins if the marker exists (a crash between
    // writing rows and deleting the legacy blob must not
    // resurrect the stale blob). No marker + legacy blob =
    // legacy mode until the first EVM save migrates it. No
    // marker + no blob = fresh state, row format from birth.
    if state
        .load_module_state(EVM_FORMAT_MARKER_KEY)
        .await?
        .is_some()
    {
        return Ok(EvmStateData {
            row_backed: true,
            ..Default::default()
        });
    }
    match state.load_module_state(EVM_STATE_KEY).await? {
        Some(value) => EvmStateData::from_json(value),
        None => Ok(EvmStateData {
            row_backed: true,
            ..Default::default()
        }),
    }
}

/// Persist EVM state as per-account rows (batch 78). Legacy
/// mode migrates every account + receipts to rows and deletes
/// the blob; row mode writes only changed account rows
/// (deleting pruned ones) and, when a receipt was recorded,
/// the receipts row. Writes go through the ambient block
/// transaction like every other module-state save. Migration, updates
/// and pruning share one storage mutation even outside a block.
async fn save_evm_state(state: &WorldState, data: &mut EvmStateData) -> Result<(), String> {
    let mut writes: Vec<(String, Value)> =
        vec![(EVM_FORMAT_MARKER_KEY.to_string(), json!({ "version": 2 }))];
    let mut deletes: Vec<String> = Vec::new();
    if data.row_backed {
        for addr in &data.changed_accounts {
            match data.accounts.get(addr) {
                Some(Some(account)) => {
                    writes.push((evm_account_row_key(addr), account_json(addr, account)));
                }
                _ => deletes.push(evm_account_row_key(addr)),
            }
        }
        if let Some((hash, record)) = data.pending_receipt.clone() {
            data.ensure_receipts(state).await?;
            // Batch 79: write only this receipt's row + the
            // hash order row; delete pruned rows and any
            // batch-78 combined row (migrated: ensure_receipts
            // loaded it, so rewrite its receipts as rows once).
            let had_combined = state.load_module_state(EVM_RECEIPTS_KEY).await?.is_some()
                && state
                    .load_module_state(EVM_RECEIPT_ORDER_KEY)
                    .await?
                    .is_none();
            if had_combined {
                for h in &data.receipt_order {
                    if let Some(r) = data.receipts.get(h) {
                        writes.push((evm_receipt_row_key(h), receipt_json(h, r)));
                    }
                }
                deletes.push(EVM_RECEIPTS_KEY.to_string());
            } else {
                writes.push((evm_receipt_row_key(&hash), receipt_json(&hash, &record)));
            }
            for h in data.pruned_receipt_hashes() {
                deletes.push(evm_receipt_row_key(&h));
            }
            writes.push((EVM_RECEIPT_ORDER_KEY.to_string(), data.receipt_order_json()));
        }
    } else {
        let mut addrs: BTreeSet<[u8; 20]> = data.account_index.keys().copied().collect();
        addrs.extend(data.accounts.keys().copied());
        for addr in addrs {
            if let Some(account) = data.account(&addr)? {
                writes.push((evm_account_row_key(&addr), account_json(&addr, &account)));
            }
        }
        data.parse_all_receipts()?;
        for h in &data.receipt_order {
            if let Some(r) = data.receipts.get(h) {
                writes.push((evm_receipt_row_key(h), receipt_json(h, r)));
            }
        }
        writes.push((EVM_RECEIPT_ORDER_KEY.to_string(), data.receipt_order_json()));
        deletes.push(EVM_STATE_KEY.to_string());
    }
    state.apply_module_state_delta(&writes, &deletes).await?;
    data.row_backed = true;
    data.source = None;
    data.account_index.clear();
    data.changed_accounts.clear();
    data.pending_receipt = None;
    Ok(())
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
        block_gas_limit: super::nusa_tx::MAX_EVM_BLOCK_GAS_LIMIT as u64,
        prevrandao,
        block_hashes,
    }
}

type LoadedAccounts = BTreeMap<[u8; 20], Option<(u128, u64)>>;

/// Seed a world with only the loaded accounts' contract
/// state (batch 74). Execution that touches another account
/// aborts with NeedAccount; the bridge loads it and retries,
/// so the result equals a fully preloaded world.
fn seed_world(data: &mut EvmStateData, loaded: &LoadedAccounts) -> Result<EvmWorld, String> {
    let mut world = EvmWorld {
        accounts_complete: false,
        ..Default::default()
    };
    for (addr, account) in loaded {
        world.known_accounts.insert(*addr);
        if let Some(contract) = data.account(addr)? {
            world.accounts.insert(*addr, contract);
        }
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
    Ok(world)
}

async fn load_account(
    state: &WorldState,
    data: &mut EvmStateData,
    loaded: &mut LoadedAccounts,
    addr: [u8; 20],
) -> Result<(), String> {
    data.ensure_account(state, &addr).await?;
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
        Ok(mut data) => {
            for tx in txs.iter().filter(|tx| tx.version == VERSION_SECP256K1) {
                if let Ok(addr) = NusaTxV1::address_to_bytes(&tx.to) {
                    if data.has_code_in(state, &addr).await.unwrap_or(true) {
                        return true;
                    }
                }
            }
            false
        }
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
        let mut data = load_evm_state(state).await?;
        let to_has_code = match NusaTxV1::address_to_bytes(&tx.to) {
            Ok(addr) => data.has_code_in(state, &addr).await?,
            Err(_) => false,
        };
        evm_data = Some(data);
        to_has_code
    } else {
        false
    };
    if !is_evm {
        state
            .apply_nusa_tx(&tx.from, &tx.to, tx.sequence, tx.amount, tx.fee)
            .await?;
        return Ok(TxApplyOutcome {
            success: true,
            error: None,
        });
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
    let gas_limit = tx.eth_gas_limit.unwrap_or(21_000).min(u64::MAX as u128) as u64;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    data.ensure_account(state, &sender).await?;
    loaded.insert(sender, Some((sender_balance, sender_sequence)));
    if !tx.eth_create {
        load_account(state, &mut data, &mut loaded, to).await?;
    }

    let (world, outcome) = loop {
        let mut world = seed_world(&mut data, &loaded)?;
        let kind = if tx.eth_create {
            TopKind::Create
        } else {
            TopKind::Call { to }
        };
        let outcome = execute_top_level_with_access_list(
            &mut world,
            &ctx,
            sender,
            tx.sequence,
            kind,
            tx.amount,
            tx.eth_data.clone(),
            gas_limit,
            &tx.eth_access_list,
        );
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut data, &mut loaded, addr).await?;
            continue;
        }
        break (world, outcome);
    };

    let success = outcome.status == EvmStatus::Success;
    // Commit touched contract accounts only (batch 74):
    // merge the world's known/touched/deleted set back into
    // replicated state, pruning truly-empty entries so the
    // canonical state stays minimal. Untouched accounts are
    // neither parsed nor re-serialised.
    let mut touched: BTreeSet<[u8; 20]> = world.known_accounts.clone();
    touched.extend(world.accounts.keys().copied());
    touched.extend(world.deleted_accounts.iter().copied());
    for addr in touched {
        let value = if world.deleted_accounts.contains(&addr) {
            None
        } else {
            world
                .accounts
                .get(&addr)
                .filter(|a| !a.code.is_empty() || a.nonce > 0 || !a.storage.is_empty())
                .cloned()
        };
        data.set_account(addr, value)?;
    }
    data.record_receipt(
        tx.hash.clone(),
        EvmReceiptRecord {
            height: block_number,
            status: success,
            gas_used: outcome.gas_used,
            contract_address: outcome.contract_address.map(|a| hex_addr(&a)),
            from: hex_addr(&sender),
            to: if tx.eth_create {
                None
            } else {
                Some(hex_addr(&to))
            },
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
    save_evm_state(state, &mut data).await?;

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
    simulate_eth_call_with_access_list(state, from, to, value_wei, data, gas_limit, chain_id, &[])
        .await
}

/// Batch 76: eth_call/estimate simulation with access list.
#[allow(clippy::too_many_arguments)]
pub async fn simulate_eth_call_with_access_list(
    state: &WorldState,
    from: [u8; 20],
    to: [u8; 20],
    value_wei: U256,
    data: Vec<u8>,
    gas_limit: u64,
    chain_id: u32,
    access_list: &[([u8; 20], Vec<[u8; 32]>)],
) -> Result<TopOutcome, String> {
    let mut evm_data = load_evm_state(state).await?;
    let (block_number, block_ts) = match state.try_latest_block().await? {
        Some(tip) => (tip.height as u64, tip.ts),
        None => (0, 0),
    };
    let ctx = block_context(state, from, chain_id, block_number, block_ts).await;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    load_account(state, &mut evm_data, &mut loaded, from).await?;
    load_account(state, &mut evm_data, &mut loaded, to).await?;
    loop {
        let mut world = seed_world(&mut evm_data, &loaded)?;
        let outcome = simulate_call_with_access_list(
            &mut world,
            &ctx,
            from,
            to,
            value_wei,
            data.clone(),
            gas_limit,
            access_list,
        );
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut evm_data, &mut loaded, addr).await?;
            continue;
        }
        return Ok(outcome);
    }
}

pub async fn evm_get_code(state: &WorldState, addr: [u8; 20]) -> Result<Vec<u8>, String> {
    let mut data = load_evm_state(state).await?;
    data.ensure_account(state, &addr).await?;
    Ok(data.account(&addr)?.map(|a| a.code).unwrap_or_default())
}

pub async fn evm_get_storage(
    state: &WorldState,
    addr: [u8; 20],
    slot: U256,
) -> Result<U256, String> {
    let mut data = load_evm_state(state).await?;
    data.ensure_account(state, &addr).await?;
    Ok(data
        .account(&addr)?
        .and_then(|a| a.storage.get(&slot.to_be_bytes()).copied())
        .unwrap_or_default())
}

/// Read only requested retained receipts (one batch for row-backed state).
/// The order record is the authoritative retention set; a missing retained
/// row is corruption, whereas an absent hash may have been pruned.
pub(crate) async fn evm_receipts_for_hashes(
    state: &WorldState,
    hashes: &[String],
) -> Result<BTreeMap<String, EvmReceiptRecord>, String> {
    if hashes.is_empty() {
        return Ok(BTreeMap::new());
    }
    if let Some(value) = state.load_module_state(EVM_RECEIPT_ORDER_KEY).await? {
        let order = value
            .get("order")
            .and_then(Value::as_array)
            .ok_or("evm state: receipt order row missing order")?;
        let mut retained = BTreeSet::new();
        for entry in order {
            let hash = entry.as_str().ok_or("evm state: bad receipt order entry")?;
            retained.insert(hash);
        }
        let wanted: BTreeSet<String> = hashes
            .iter()
            .filter(|h| retained.contains(h.as_str()))
            .cloned()
            .collect();
        let keys: Vec<String> = wanted.iter().map(|h| evm_receipt_row_key(h)).collect();
        let mut out = BTreeMap::new();
        for (key, row) in state.load_module_states_exact(&keys).await? {
            let (hash, record) = parse_receipt_entry(&row)?;
            if key != evm_receipt_row_key(&hash) || !wanted.contains(&hash) {
                return Err("evm state: receipt row hash mismatch".to_string());
            }
            out.insert(hash, record);
        }
        if out.len() != wanted.len() {
            return Err("evm state: receipt row missing for ordered hash".to_string());
        }
        return Ok(out);
    }
    // Legacy/combined receipt format; parse the stored snapshot once.
    let mut data = load_evm_state(state).await?;
    data.ensure_receipts(state).await?;
    let mut out = BTreeMap::new();
    for hash in hashes {
        if let Some(record) = data.receipt(hash)? {
            out.insert(hash.clone(), record);
        }
    }
    Ok(out)
}

pub async fn evm_get_receipt(
    state: &WorldState,
    hash: &str,
) -> Result<Option<EvmReceiptRecord>, String> {
    let hash = hash.to_lowercase();
    Ok(evm_receipts_for_hashes(state, &[hash.clone()])
        .await?
        .remove(&hash))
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
    let mut data = load_evm_state(state).await?;
    data.ensure_receipts(state).await?;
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
    let signing_key = k256::ecdsa::SigningKey::from_slice(&key).unwrap();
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
        eth_access_list: Vec::new(),
        hash: String::new(),
    };
    let signing_hash = tx.eth_signing_hash().unwrap();
    let (sig, recovery_id) = signing_key.sign_prehash_recoverable(&signing_hash);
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
        0x60,
        runtime.len() as u8,
        0x60,
        12,
        0x60,
        0,
        0x39,
        0x60,
        runtime.len() as u8,
        0x60,
        0,
        0xf3,
    ];
    code.extend_from_slice(runtime);
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nusa_tx::{MAINNET_CHAIN_ID, WALLET_FIXED_FEE_NATIVE};
    use std::sync::Arc;

    #[tokio::test]
    async fn batch73_replicated_deploy_call_receipt_and_root() {
        let state = Arc::new(WorldState::new_in_memory());
        let sender_eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let sender = NusaTxV1::eth_address_to_bech32(sender_eth).unwrap();
        state
            .create_account(sender.clone(), 5_000_000_000_000)
            .await;
        let hash_before = state.module_state_hash().await.unwrap();

        // Runtime: SSTORE calldata at slot 0, LOG1 it, return it.
        let runtime = [
            0x60, 0, 0x35, 0x60, 0, 0x55, // store
            0x60, 0, 0x54, 0x60, 0, 0x52, // load + mstore
            0x60, 0xaa, 0x60, 32, 0x60, 0, 0xa1, // LOG1 topic 0xaa
            0x60, 32, 0x60, 0, 0xf3,
        ];
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        let outcome = apply_tx_full(&state, &deploy, 1, 1_700_000_000)
            .await
            .unwrap();
        assert!(outcome.success, "{:?}", outcome.error);
        let receipt = evm_get_receipt(&state, &deploy.hash)
            .await
            .unwrap()
            .unwrap();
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
        let outcome = apply_tx_full(&state, &call, 2, 1_700_000_012)
            .await
            .unwrap();
        assert!(outcome.success, "{:?}", outcome.error);
        assert_eq!(
            evm_get_storage(&state, contract_bytes, U256::ZERO)
                .await
                .unwrap(),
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
            evm_get_storage(&state, contract_bytes, U256::ZERO)
                .await
                .unwrap(),
            U256::from_u64(42),
            "eth_call must not persist"
        );
    }

    #[tokio::test]
    async fn batch78_legacy_blob_migrates_to_per_account_rows() {
        // Stored JSON in batch-73 format, built by hand.
        let slot0 = format!("0x{}", "00".repeat(32));
        let val42 = format!("0x{:064x}", 42);
        let source = json!({
            "version": 1,
            "accounts": [
                {"address": "0x1111111111111111111111111111111111111111", "nonce": 1,
                 "code": "0x6000", "storage": [[slot0, val42]]},
                {"address": "0x2222222222222222222222222222222222222222", "nonce": 2,
                 "code": "0x00", "storage": []},
                {"address": "0x3333333333333333333333333333333333333333", "nonce": 1,
                 "code": "0x6001", "storage": []}
            ],
            "receipts": [
                {"hash": "0xaaa", "height": 1, "status": true, "gas_used": 100,
                 "contract_address": null, "from": "0x1111111111111111111111111111111111111111",
                 "to": null, "logs": []}
            ]
        });
        let mut data = EvmStateData::from_json(source.clone()).unwrap();
        // Touch one account, delete one, add one, record a
        // receipt. The 0x3333 account is never parsed.
        let mut a = data.account(&[0x11; 20]).unwrap().unwrap();
        a.storage.insert([0u8; 32], U256::from_u64(43));
        data.set_account([0x11; 20], Some(a)).unwrap();
        data.set_account([0x22; 20], None).unwrap();
        data.set_account(
            [0x44; 20],
            Some(EvmAccount {
                nonce: 1,
                code: vec![0x60, 0x02],
                storage: BTreeMap::new(),
            }),
        )
        .unwrap();
        data.record_receipt(
            "0xbbb".to_string(),
            EvmReceiptRecord {
                height: 2,
                status: true,
                gas_used: 200,
                contract_address: None,
                from: "0x1111111111111111111111111111111111111111".to_string(),
                to: Some("0x3333333333333333333333333333333333333333".to_string()),
                logs: vec![],
            },
        );
        // Batch 78: saving migrates the legacy blob to
        // per-account rows + receipts row + marker, deleting
        // the blob. Untouched 0x3333 migrates byte-identical,
        // deleted 0x2222 has no row, added 0x4444 has a row.
        let state = WorldState::new_in_memory();
        state
            .save_module_state(EVM_STATE_KEY, &source)
            .await
            .unwrap();
        let mut data = load_evm_state(&state).await.unwrap();
        assert!(!data.row_backed, "legacy blob loads in legacy mode");
        let mut a = data.account(&[0x11; 20]).unwrap().unwrap();
        a.storage.insert([0u8; 32], U256::from_u64(43));
        data.set_account([0x11; 20], Some(a)).unwrap();
        data.set_account([0x22; 20], None).unwrap();
        data.set_account(
            [0x44; 20],
            Some(EvmAccount {
                nonce: 1,
                code: vec![0x60, 0x02],
                storage: BTreeMap::new(),
            }),
        )
        .unwrap();
        data.record_receipt(
            "0xbbb".to_string(),
            EvmReceiptRecord {
                height: 2,
                status: true,
                gas_used: 200,
                contract_address: None,
                from: "0x1111111111111111111111111111111111111111".to_string(),
                to: Some("0x3333333333333333333333333333333333333333".to_string()),
                logs: vec![],
            },
        );
        save_evm_state(&state, &mut data).await.unwrap();
        assert!(data.row_backed);
        assert_eq!(
            state.load_module_state(EVM_STATE_KEY).await.unwrap(),
            None,
            "blob deleted"
        );
        assert!(state
            .load_module_state(EVM_FORMAT_MARKER_KEY)
            .await
            .unwrap()
            .is_some());
        let row11 = state
            .load_module_state(&evm_account_row_key(&[0x11; 20]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row11["storage"][0][1], format!("0x{:064x}", 43));
        assert_eq!(
            state
                .load_module_state(&evm_account_row_key(&[0x22; 20]))
                .await
                .unwrap(),
            None
        );
        let row33 = state
            .load_module_state(&evm_account_row_key(&[0x33; 20]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row33["code"], "0x6001", "untouched account migrated intact");
        assert!(state
            .load_module_state(&evm_account_row_key(&[0x44; 20]))
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            state.load_module_state(EVM_RECEIPTS_KEY).await.unwrap(),
            None
        );
        let order = state
            .load_module_state(EVM_RECEIPT_ORDER_KEY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(order["order"].as_array().unwrap().len(), 2);
        assert!(state
            .load_module_state(&evm_receipt_row_key("0xaaa"))
            .await
            .unwrap()
            .is_some());
        assert!(state
            .load_module_state(&evm_receipt_row_key("0xbbb"))
            .await
            .unwrap()
            .is_some());
        assert_eq!(
            evm_get_code(&state, [0x33; 20]).await.unwrap(),
            vec![0x60, 0x01]
        );
        assert!(evm_get_receipt(&state, "0xbbb").await.unwrap().is_some());
        let root_migrated = state.module_state_hash().await.unwrap();
        let fresh = WorldState::new_in_memory();
        for (k, v) in state.load_all_module_states().await.unwrap() {
            fresh.save_module_state(&k, &v).await.unwrap();
        }
        assert_eq!(fresh.module_state_hash().await.unwrap(), root_migrated);
    }

    #[tokio::test]
    async fn batch74_untouched_accounts_preserved_and_pairing_eth_call() {
        let state = Arc::new(WorldState::new_in_memory());
        // Pre-seed 50 dummy contract accounts.
        let dummy_accounts: Vec<Value> = (0..50u8)
            .map(|i| {
                json!({
                    "address": format!("0x{:040x}", 0x1000 + i as u64),
                    "nonce": 1,
                    "code": "0x6000",
                    "storage": [[format!("0x{:064x}", 0), format!("0x{:064x}", i)]],
                })
            })
            .collect();
        let seeded = json!({"version": 1, "accounts": dummy_accounts, "receipts": []});
        state
            .save_module_state(EVM_STATE_KEY, &seeded)
            .await
            .unwrap();

        let sender =
            NusaTxV1::eth_address_to_bech32("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf").unwrap();
        state.create_account(sender, 1_000_000_000).await;
        let runtime = [0x60, 0, 0x35, 0x60, 0, 0x55, 0x00];
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        assert!(
            apply_tx_full(&state, &deploy, 1, 1_700_000_000)
                .await
                .unwrap()
                .success
        );

        // Batch 78: the deploy migrated the seeded blob to
        // rows; every dummy account row is byte-identical to
        // its seed entry and the blob is gone.
        assert_eq!(state.load_module_state(EVM_STATE_KEY).await.unwrap(), None);
        for dummy in seeded["accounts"].as_array().unwrap() {
            let addr = parse_addr(dummy["address"].as_str().unwrap()).unwrap();
            let row = state
                .load_module_state(&evm_account_row_key(&addr))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&row, dummy, "dummy account row changed");
        }

        // Pairing precompile through eth_call simulation:
        // e(G1,G2) * e(-G1,G2) == 1 (EIP-197 generators).
        let g1 = "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002";
        let neg_g1 = "000000000000000000000000000000000000000000000000000000000000000130644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
        let g2 = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
        let mut input = Vec::new();
        for pair in [(g1, g2), (neg_g1, g2)] {
            input.extend_from_slice(&hex::decode(pair.0).unwrap());
            input.extend_from_slice(&hex::decode(pair.1).unwrap());
        }
        let mut pairing_addr = [0u8; 20];
        pairing_addr[19] = 8;
        let sim = simulate_eth_call(
            &state,
            [0u8; 20],
            pairing_addr,
            U256::ZERO,
            input.clone(),
            500_000,
            MAINNET_CHAIN_ID,
        )
        .await
        .unwrap();
        assert_eq!(sim.status, EvmStatus::Success);
        assert_eq!(sim.return_data[31], 1);
        // Batch 75: gas_used includes intrinsic gas.
        assert_eq!(
            sim.gas_used,
            crate::vm::evm::intrinsic_gas(&input, false) + 45_000 + 2 * 34_000
        );
    }

    #[tokio::test]
    async fn batch73_revert_consumes_fee_and_sequence() {
        let state = Arc::new(WorldState::new_in_memory());
        let sender =
            NusaTxV1::eth_address_to_bech32("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf").unwrap();
        state.create_account(sender.clone(), 1_000_000_000).await;
        let runtime = [0x60, 0, 0x60, 0, 0xfd]; // REVERT
        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, deploy_initcode(&runtime));
        assert!(
            apply_tx_full(&state, &deploy, 1, 100)
                .await
                .unwrap()
                .success
        );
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
    async fn batch78_row_mode_prune_deletes_row_and_fresh_state_is_rows() {
        let state = WorldState::new_in_memory();
        let mut data = load_evm_state(&state).await.unwrap();
        assert!(data.row_backed, "fresh state is row format from birth");
        data.set_account(
            [0x55; 20],
            Some(EvmAccount {
                nonce: 1,
                code: vec![0x60, 0x00],
                storage: BTreeMap::new(),
            }),
        )
        .unwrap();
        data.record_receipt(
            "0xccc".to_string(),
            EvmReceiptRecord {
                height: 1,
                status: true,
                gas_used: 1,
                contract_address: None,
                from: "0x5555555555555555555555555555555555555555".to_string(),
                to: None,
                logs: vec![],
            },
        );
        save_evm_state(&state, &mut data).await.unwrap();
        assert_eq!(state.load_module_state(EVM_STATE_KEY).await.unwrap(), None);
        assert!(state
            .load_module_state(&evm_account_row_key(&[0x55; 20]))
            .await
            .unwrap()
            .is_some());
        let mut data = load_evm_state(&state).await.unwrap();
        data.ensure_account(&state, &[0x55; 20]).await.unwrap();
        data.set_account([0x55; 20], None).unwrap();
        data.record_receipt(
            "0xddd".to_string(),
            EvmReceiptRecord {
                height: 2,
                status: true,
                gas_used: 1,
                contract_address: None,
                from: "0x5555555555555555555555555555555555555555".to_string(),
                to: None,
                logs: vec![],
            },
        );
        save_evm_state(&state, &mut data).await.unwrap();
        assert_eq!(
            state
                .load_module_state(&evm_account_row_key(&[0x55; 20]))
                .await
                .unwrap(),
            None
        );
        assert!(evm_get_receipt(&state, "0xccc").await.unwrap().is_some());
        assert!(evm_get_receipt(&state, "0xddd").await.unwrap().is_some());
        assert_eq!(
            evm_get_code(&state, [0x55; 20]).await.unwrap(),
            Vec::<u8>::new()
        );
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
            assert!(
                apply_tx_full(&state, &deploy, 1, 1_700_000_000)
                    .await
                    .unwrap()
                    .success
            );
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
            assert!(
                apply_tx_full(&state, &call, 2, 1_700_000_012)
                    .await
                    .unwrap()
                    .success
            );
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
        receipts.push(
            match apply_tx_full(state, tx, block_number, block_ts).await {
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
            },
        );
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
    simulate_eth_deploy_with_access_list(state, from, value_wei, initcode, gas_limit, chain_id, &[])
        .await
}

/// Batch 76: deployment estimate with access list.
#[allow(clippy::too_many_arguments)]
pub async fn simulate_eth_deploy_with_access_list(
    state: &WorldState,
    from: [u8; 20],
    value_wei: U256,
    initcode: Vec<u8>,
    gas_limit: u64,
    chain_id: u32,
    access_list: &[([u8; 20], Vec<[u8; 32]>)],
) -> Result<TopOutcome, String> {
    let Some(value_native) = crate::vm::evm::wei_to_native(&value_wei) else {
        return Ok(TopOutcome {
            status: EvmStatus::Reverted,
            return_data: Vec::new(),
            gas_used: 0,
            logs: Vec::new(),
            contract_address: None,
            access_list: Vec::new(),
        });
    };
    let mut evm_data = load_evm_state(state).await?;
    let (block_number, block_ts) = match state.try_latest_block().await? {
        Some(tip) => (tip.height as u64, tip.ts),
        None => (0, 0),
    };
    let ctx = block_context(state, from, chain_id, block_number, block_ts).await;
    let mut loaded: LoadedAccounts = BTreeMap::new();
    load_account(state, &mut evm_data, &mut loaded, from).await?;
    let sender_sequence = loaded
        .get(&from)
        .copied()
        .flatten()
        .map(|(_, sequence)| sequence)
        .unwrap_or(0);
    loop {
        let mut world = seed_world(&mut evm_data, &loaded)?;
        // Top up simulated sender like eth_call (world discarded).
        let balance = world.balance_native_known(&from).unwrap_or(0);
        if balance < value_native {
            world.balances_native.insert(from, value_native);
            world.absent.remove(&from);
        }
        let outcome = execute_top_level_with_access_list(
            &mut world,
            &ctx,
            from,
            sender_sequence,
            TopKind::Create,
            value_native,
            initcode.clone(),
            gas_limit,
            access_list,
        );
        if let EvmStatus::NeedAccount(addr) = outcome.status {
            load_account(state, &mut evm_data, &mut loaded, addr).await?;
            continue;
        }
        return Ok(outcome);
    }
}
