//! Ethereum JSON-RPC adapter helpers for wallet compatibility.
//!
//! This is a translation layer only: balances/sequences/txs/blocks
//! come from the existing WorldState, submissions go through the
//! same mempool admission as native txs, and execution is the
//! existing executor. Native base units (1 NUSA = 10^12) are scaled
//! by 10^6 into the wei representation EVM wallets display with 18
//! decimals (1 NUSA = 10^18 wei-equivalent), so the NUSA amount a
//! wallet shows is the NUSA amount on chain. EVM compatibility
//! is the direction (Founder correction 22 Dec 2026, batch 72):
//! a stage-1 bytecode interpreter core lives in `vm::evm`
//! (tested, not yet wired into consensus/state), the WASM VM
//! keeps running alongside, and until the integration stage
//! lands eth_call / contract interactions return an honest
//! error instead of pretending to execute.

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
        "to": to_eth_address(&tx.to),
        "value": native_to_wei(tx.amount).map(hex_quantity).unwrap_or_else(|_| "0x0".to_string()),
        "gasPrice": hex_quantity(tx.eth_gas_price.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "maxFeePerGas": hex_quantity(tx.eth_max_fee_per_gas.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "maxPriorityFeePerGas": hex_quantity(tx.eth_max_priority_fee_per_gas.unwrap_or(WALLET_GAS_PRICE_WEI)),
        "gas": hex_quantity(tx.eth_gas_limit.unwrap_or(ETH_TRANSFER_GAS)),
        "input": "0x",
        "chainId": hex_quantity(tx.chain_id as u128),
        "type": hex_quantity(tx.eth_tx_type.unwrap_or(2) as u128),
        "accessList": [],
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

pub fn no_evm_error() -> Value {
    rpc_error(
        -32000,
        "EVM stage-1 core exists (vm::evm) but is not yet wired to eth_call / contract execution; native NUSA transfers only for now",
    )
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
        // 1 NUSA native (10^12) displays as 10^18 wei.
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
