//! Ethereum JSON-RPC adapter helpers for wallet compatibility.
//!
//! This is a translation layer only: balances/sequences/txs/blocks
//! come from the existing WorldState, submissions go through the
//! same mempool admission as native txs, and execution is the
//! existing executor. Native base units (1 ZRAX = 10^12) are scaled
//! by 10^6 into the wei representation EVM wallets display with 18
//! decimals (1 ZRAX = 10^18 wei-equivalent), so the ZRAX amount a
//! wallet shows is the ZRAX amount on chain. Batch 73 wired
//! the EVM (`vm::evm`, WASM kept alongside) into replicated
//! state: eth_call / eth_estimateGas simulate against latest
//! state, deployments and contract calls execute through the
//! same mempool/executor path as transfers, and receipts/logs
//! come from replicated EVM state.

use serde_json::{json, Value};

use crate::core::nusa_tx::{
    NusaTxV1, ETH_TRANSFER_GAS, WALLET_FIXED_FEE_NATIVE, WALLET_GAS_PRICE_WEI,
    WEI_PER_NATIVE_BASE_UNIT,
};
use crate::core::state::{BlockInfo, TxInfo};

pub fn hex_quantity(value: u128) -> String {
    format!("0x{:x}", value)
}

pub fn parse_hex_quantity(value: &Value) -> Result<u128, String> {
    let s = value
        .as_str()
        .ok_or_else(|| "Expected hex quantity string".to_string())?;
    let clean = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("Invalid hex quantity: {s}"))?;
    if clean.is_empty() {
        return Err("Invalid hex quantity: 0x".to_string());
    }
    u128::from_str_radix(clean, 16).map_err(|_| format!("Invalid hex quantity: {s}"))
}

/// Accept an Ethereum 0x address (what wallets send) or a native
/// nusa1 address; return the native bech32 account address.
pub fn parse_account_address(value: &Value) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| "Expected address string".to_string())?;
    if s.starts_with("0x") || s.starts_with("0X") {
        NusaTxV1::eth_address_to_bech32(s)
    } else if NusaTxV1::address_to_bytes(s).is_ok() {
        Ok(s.to_string())
    } else {
        Err(format!("Invalid address: {s}"))
    }
}

pub fn to_eth_address(native: &str) -> String {
    NusaTxV1::bech32_to_eth_address(native).unwrap_or_else(|_| native.to_string())
}

pub fn native_to_wei(native: u128) -> Result<u128, String> {
    native
        .checked_mul(WEI_PER_NATIVE_BASE_UNIT)
        .ok_or_else(|| "Balance overflow in wei scaling".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BlockTag {
    Latest,
    Pending,
    Earliest,
    Number(u128),
}

pub fn parse_block_tag(params: &Value, index: usize) -> BlockTag {
    match params.get(index) {
        Some(Value::String(s)) => match s.as_str() {
            "latest" => BlockTag::Latest,
            "pending" => BlockTag::Pending,
            "earliest" => BlockTag::Earliest,
            other => parse_hex_quantity(&Value::String(other.to_string()))
                .map(BlockTag::Number)
                .unwrap_or(BlockTag::Latest),
        },
        Some(Value::Object(obj)) => obj
            .get("blockNumber")
            .and_then(|v| parse_hex_quantity(v).ok())
            .map(BlockTag::Number)
            .unwrap_or(BlockTag::Latest),
        _ => BlockTag::Latest,
    }
}

fn scale_decimal_str(native: &str) -> String {
    native
        .parse::<u128>()
        .ok()
        .and_then(|v| native_to_wei(v).ok())
        .map(hex_quantity)
        .unwrap_or_else(|| "0x0".to_string())
}

/// Ethereum transaction object for a finalized native tx. Fields we
/// do not store (gas limit, signature parts for v1/v2) are reported
/// as the transfer defaults / zero rather than fabricated detail;
/// value/from/to/nonce/hash/block are exact.
pub fn format_tx(row: &TxInfo, block_hash: Option<&str>, chain_id: u32) -> Value {
    json!({
        "hash": row.hash,
        "nonce": hex_quantity(row.sequence.max(0) as u128),
        "blockHash": block_hash,
        "blockNumber": hex_quantity(row.height),
        "transactionIndex": "0x0",
        "from": to_eth_address(&row.from_addr),
        "to": to_eth_address(&row.to_addr),
        "value": scale_decimal_str(&row.amount),
        "gasPrice": hex_quantity(WALLET_GAS_PRICE_WEI),
        "maxFeePerGas": hex_quantity(WALLET_GAS_PRICE_WEI),
        "maxPriorityFeePerGas": hex_quantity(WALLET_GAS_PRICE_WEI),
        "gas": hex_quantity(ETH_TRANSFER_GAS),
        "input": "0x",
        "chainId": hex_quantity(chain_id as u128),
        "type": "0x2",
        "accessList": [],
        "v": "0x0",
        "r": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "s": "0x0000000000000000000000000000000000000000000000000000000000000000",
    })
}

/// Ethereum transaction object for a pending mempool tx (exact
/// fields, including the real signature for v3).
pub fn format_pending_tx(tx: &NusaTxV1) -> Value {
    let (v, r, s) = match tx.secp256k1_signature {
        Some(sig) => (
            hex_quantity(sig[64] as u128),
            format!("0x{}", hex::encode(&sig[..32])),
            format!("0x{}", hex::encode(&sig[32..64])),
        ),
        None => (
            "0x0".to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            "0x0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        ),
    };
    json!({
        "hash": tx.hash,
        "nonce": hex_quantity(tx.sequence as u128),
        "blockHash": Value::Null,
        "blockNumber": Value::Null,
        "transactionIndex": Value::Null,
        "from": to_eth_address(&tx.from),
        "to": if tx.eth_create { Value::Null } else { json!(to_eth_address(&tx.to)) },
        "value": native_to_wei(tx.amount).map(hex_quantity).unwrap_or_else(|_| "0x0".to_string()),
        "gasPrice": hex_quantity(tx.eth_gas_price.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "maxFeePerGas": hex_quantity(tx.eth_max_fee_per_gas.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "maxPriorityFeePerGas": hex_quantity(tx.eth_max_priority_fee_per_gas.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "gas": hex_quantity(tx.eth_gas_limit.unwrap_or(ETH_TRANSFER_GAS)),
        "input": format!("0x{}", hex::encode(&tx.eth_data)),
        "chainId": hex_quantity(tx.chain_id as u128),
        "type": hex_quantity(tx.eth_tx_type.unwrap_or(2) as u128),
        "accessList": tx.eth_access_list.iter().map(|(addr, keys)| json!({
            "address": format!("0x{}", hex::encode(addr)),
            "storageKeys": keys.iter().map(|k| format!("0x{}", hex::encode(k))).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "v": v,
        "r": r,
        "s": s,
    })
}

pub fn format_receipt(row: &TxInfo, block_hash: Option<&str>) -> Value {
    json!({
        "transactionHash": row.hash,
        "transactionIndex": "0x0",
        "blockHash": block_hash,
        "blockNumber": hex_quantity(row.height),
        "from": to_eth_address(&row.from_addr),
        "to": to_eth_address(&row.to_addr),
        "cumulativeGasUsed": hex_quantity(ETH_TRANSFER_GAS),
        "gasUsed": hex_quantity(ETH_TRANSFER_GAS),
        "effectiveGasPrice": hex_quantity(WALLET_GAS_PRICE_WEI),
        "contractAddress": Value::Null,
        "logs": [],
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "type": "0x2",
        "status": if row.status == "success" { "0x1" } else { "0x0" },
    })
}

pub fn format_block(
    block: &BlockInfo,
    tx_hashes: &[String],
    full_txs: Option<Vec<Value>>,
) -> Value {
    let transactions = match full_txs {
        Some(txs) => Value::Array(txs),
        None => Value::Array(tx_hashes.iter().cloned().map(Value::String).collect()),
    };
    json!({
        "number": hex_quantity(block.height),
        "hash": block.hash,
        "parentHash": block.prev_hash,
        "nonce": "0x0000000000000000",
        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
        "logsBloom": format!("0x{}", "00".repeat(256)),
        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
        "miner": "0x0000000000000000000000000000000000000000",
        "difficulty": "0x0",
        "totalDifficulty": "0x0",
        "extraData": "0x",
        "size": hex_quantity(1024 + 256 * tx_hashes.len() as u128),
        "gasLimit": hex_quantity(30_000_000),
        "gasUsed": hex_quantity(ETH_TRANSFER_GAS * tx_hashes.len() as u128),
        "timestamp": hex_quantity(block.ts.max(0) as u128),
        "baseFeePerGas": hex_quantity(WALLET_GAS_PRICE_WEI),
        "transactions": transactions,
        "uncles": [],
    })
}

pub fn rpc_error(code: i64, message: impl Into<String>) -> Value {
    json!({"code": code, "message": message.into()})
}

/// Parsed eth_call / eth_estimateGas call object.
#[derive(Debug, Clone)]
pub struct EthCallObject {
    pub from: [u8; 20],
    pub to: Option<[u8; 20]>,
    pub value_wei: u128,
    pub data: Vec<u8>,
    pub gas: Option<u64>,
    pub access_list: crate::core::nusa_tx::EthAccessList,
}

pub fn parse_call_object(value: &Value) -> Result<EthCallObject, String> {
    let obj = value.as_object().ok_or("Call object must be an object")?;
    let from = match obj.get("from") {
        Some(v) => {
            let native = parse_account_address(v)?;
            NusaTxV1::address_to_bytes(&native)?
        }
        None => [0u8; 20],
    };
    let to = match obj.get("to") {
        Some(Value::Null) | None => None,
        Some(v) => {
            let native = parse_account_address(v)?;
            Some(NusaTxV1::address_to_bytes(&native)?)
        }
    };
    let value_wei = match obj.get("value") {
        Some(v) => parse_hex_quantity(v)?,
        None => 0,
    };
    let data = match obj.get("data").or_else(|| obj.get("input")) {
        Some(Value::String(hex_str)) => {
            let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
            if clean.is_empty() {
                Vec::new()
            } else {
                hex::decode(clean).map_err(|_| "Invalid data hex".to_string())?
            }
        }
        Some(_) => return Err("data must be a hex string".to_string()),
        None => Vec::new(),
    };
    if data.len() > crate::core::nusa_tx::MAX_ETH_DATA_BYTES {
        return Err("data exceeds maximum size".to_string());
    }
    let gas = match obj.get("gas") {
        Some(v) => Some(parse_hex_quantity(v)?.min(u64::MAX as u128) as u64),
        None => None,
    };
    // Batch 76: EIP-2930 accessList [{address, storageKeys}].
    let access_list = match obj.get("accessList") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => {
            if entries.len() > crate::core::nusa_tx::MAX_ACCESS_LIST_ADDRESSES {
                return Err("accessList too large".to_string());
            }
            let mut out = Vec::with_capacity(entries.len());
            let mut total_keys = 0usize;
            for entry in entries {
                let entry = entry
                    .as_object()
                    .ok_or("accessList entry must be an object")?;
                let addr_value = entry
                    .get("address")
                    .ok_or("accessList entry missing address")?;
                let native = parse_account_address(addr_value)?;
                let addr = NusaTxV1::address_to_bytes(&native)?;
                let mut keys = Vec::new();
                if let Some(key_values) = entry.get("storageKeys") {
                    let key_values = key_values
                        .as_array()
                        .ok_or("accessList storageKeys must be an array")?;
                    total_keys += key_values.len();
                    if total_keys > crate::core::nusa_tx::MAX_ACCESS_LIST_STORAGE_KEYS {
                        return Err("accessList too large".to_string());
                    }
                    for key_value in key_values {
                        let key_hex = key_value
                            .as_str()
                            .ok_or("accessList storage key must be a hex string")?;
                        let clean = key_hex.strip_prefix("0x").unwrap_or(key_hex);
                        let bytes = hex::decode(clean)
                            .map_err(|_| "Invalid accessList storage key hex".to_string())?;
                        if bytes.len() != 32 {
                            return Err("accessList storage key must be 32 bytes".to_string());
                        }
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&bytes);
                        keys.push(key);
                    }
                }
                out.push((addr, keys));
            }
            out
        }
        Some(_) => return Err("accessList must be an array".to_string()),
    };
    Ok(EthCallObject {
        from,
        to,
        value_wei,
        data,
        gas,
        access_list,
    })
}

/// Ethereum log object from a replicated EVM log record.
pub fn format_log(
    log: &crate::core::evm_state::EvmLogRecord,
    block_hash: Option<&str>,
    block_number: u64,
    tx_hash: &str,
    log_index: usize,
) -> Value {
    json!({
        "address": log.address,
        "topics": log.topics,
        "data": log.data,
        "blockHash": block_hash,
        "blockNumber": hex_quantity(block_number as u128),
        "transactionHash": tx_hash,
        "transactionIndex": "0x0",
        "logIndex": hex_quantity(log_index as u128),
        "removed": false,
    })
}

/// Merge replicated EVM receipt detail (gas used, contract
/// address, logs, create `to: null`) into a base receipt.
pub fn merge_evm_receipt(
    mut receipt: Value,
    evm: &crate::core::evm_state::EvmReceiptRecord,
    block_hash: Option<&str>,
    tx_hash: &str,
) -> Value {
    receipt["gasUsed"] = json!(hex_quantity(evm.gas_used as u128));
    receipt["cumulativeGasUsed"] = json!(hex_quantity(evm.gas_used as u128));
    receipt["contractAddress"] = match &evm.contract_address {
        Some(addr) => json!(addr),
        None => Value::Null,
    };
    if evm.to.is_none() {
        receipt["to"] = Value::Null;
    }
    receipt["status"] = json!(if evm.status { "0x1" } else { "0x0" });
    receipt["logs"] = Value::Array(
        evm.logs
            .iter()
            .enumerate()
            .map(|(index, log)| format_log(log, block_hash, evm.height, tx_hash, index))
            .collect(),
    );
    receipt
}

/// Fixed wallet fee in wei representation, for documentation/tests.
pub fn wallet_fee_wei() -> u128 {
    WALLET_FIXED_FEE_NATIVE * WEI_PER_NATIVE_BASE_UNIT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaling_and_quantities() {
        // 1 ZRAX native (10^12) displays as 10^18 wei.
        assert_eq!(
            native_to_wei(1_000_000_000_000).unwrap(),
            1_000_000_000_000_000_000
        );
        assert_eq!(hex_quantity(0), "0x0");
        assert_eq!(hex_quantity(1313376900), "0x4e488a84");
        assert_eq!(hex_quantity(1313376901), "0x4e488a85");
        assert_eq!(wallet_fee_wei(), 1_000_000_000);
        // Gas price estimate covers the fixed fee.
        assert!(WALLET_GAS_PRICE_WEI * ETH_TRANSFER_GAS >= wallet_fee_wei());
    }

    #[test]
    fn address_forms_round_trip() {
        let eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let native = parse_account_address(&json!(eth)).unwrap();
        assert!(native.starts_with("nusa1"));
        assert_eq!(to_eth_address(&native), eth);
        assert_eq!(parse_account_address(&json!(native)).unwrap(), native);
        assert!(parse_account_address(&json!("0x1234")).is_err());
    }
}
