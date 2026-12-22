//! Ethereum signed-transaction decoding for wallet compatibility.
//!
//! Accepts what MetaMask / Trust Wallet / Rabby send: legacy
//! EIP-155 or EIP-1559 (type 2) RLP for native transfers,
//! contract calls (`data` non-empty) and contract deployments
//! (`to` empty, `data` = initcode) — batch 73 wired the EVM
//! into replicated state, so all three execute. Still rejected
//! with a clear error: non-empty access lists (gas-schedule
//! semantics not implemented; accepting-and-ignoring would
//! misprice execution), other tx types, and value below native
//! precision.

use super::nusa_tx::{
    NusaTxV1, VERSION_SECP256K1, WALLET_FIXED_FEE_NATIVE, WEI_PER_NATIVE_BASE_UNIT,
};

/// Batch 24: hard caps so a hostile `eth_sendRawTransaction`
/// payload cannot stack-overflow the recursive decoder or force
/// unbounded allocation. A legitimate legacy/EIP-1559 transfer
/// nests at most ~3 lists deep (tx > accessList > entry) and is
/// far below the size cap (empty data/access list only).
pub const MAX_RLP_DEPTH: usize = 16;
pub const MAX_RLP_INPUT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq)]
enum RlpItem {
    Bytes(Vec<u8>),
    List(Vec<RlpItem>),
}

fn decode_rlp_at(raw: &[u8], offset: usize, depth: usize) -> Result<(RlpItem, usize), String> {
    if depth > MAX_RLP_DEPTH {
        return Err(format!(
            "RLP: nesting depth exceeds maximum {}",
            MAX_RLP_DEPTH
        ));
    }
    let first = *raw.get(offset).ok_or("RLP: unexpected end of input")?;
    match first {
        0x00..=0x7f => Ok((RlpItem::Bytes(vec![first]), offset + 1)),
        0x80..=0xb7 => {
            let len = (first - 0x80) as usize;
            let start = offset + 1;
            let end = start.checked_add(len).ok_or("RLP: length overflow")?;
            let data = raw.get(start..end).ok_or("RLP: string overruns input")?;
            if len == 1 && data[0] < 0x80 {
                return Err("RLP: non-canonical single byte string".to_string());
            }
            Ok((RlpItem::Bytes(data.to_vec()), end))
        }
        0xb8..=0xbf => {
            let len_of_len = (first - 0xb7) as usize;
            let start = offset + 1;
            let len_bytes = raw
                .get(start..start + len_of_len)
                .ok_or("RLP: length overruns input")?;
            if len_bytes.first() == Some(&0) {
                return Err("RLP: non-canonical length".to_string());
            }
            let mut len: usize = 0;
            for b in len_bytes {
                len = len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(*b as usize))
                    .ok_or("RLP: length overflow")?;
            }
            if len < 56 {
                return Err("RLP: long form used for short string".to_string());
            }
            let data_start = start + len_of_len;
            let end = data_start.checked_add(len).ok_or("RLP: length overflow")?;
            let data = raw
                .get(data_start..end)
                .ok_or("RLP: string overruns input")?;
            Ok((RlpItem::Bytes(data.to_vec()), end))
        }
        0xc0..=0xf7 => {
            let payload_len = (first - 0xc0) as usize;
            let start = offset + 1;
            let end = start
                .checked_add(payload_len)
                .ok_or("RLP: length overflow")?;
            if end > raw.len() {
                return Err("RLP: list overruns input".to_string());
            }
            let mut items = Vec::new();
            let mut cursor = start;
            while cursor < end {
                let (item, next) = decode_rlp_at(raw, cursor, depth + 1)?;
                if next > end {
                    return Err("RLP: list item overruns list".to_string());
                }
                items.push(item);
                cursor = next;
            }
            if cursor != end {
                return Err("RLP: list payload length mismatch".to_string());
            }
            Ok((RlpItem::List(items), end))
        }
        _ => {
            let len_of_len = (first - 0xf7) as usize;
            let start = offset + 1;
            let len_bytes = raw
                .get(start..start + len_of_len)
                .ok_or("RLP: length overruns input")?;
            if len_bytes.first() == Some(&0) {
                return Err("RLP: non-canonical length".to_string());
            }
            let mut payload_len: usize = 0;
            for b in len_bytes {
                payload_len = payload_len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(*b as usize))
                    .ok_or("RLP: length overflow")?;
            }
            if payload_len < 56 {
                return Err("RLP: long form used for short list".to_string());
            }
            let payload_start = start + len_of_len;
            let end = payload_start
                .checked_add(payload_len)
                .ok_or("RLP: length overflow")?;
            if end > raw.len() {
                return Err("RLP: list overruns input".to_string());
            }
            let mut items = Vec::new();
            let mut cursor = payload_start;
            while cursor < end {
                let (item, next) = decode_rlp_at(raw, cursor, depth + 1)?;
                if next > end {
                    return Err("RLP: list item overruns list".to_string());
                }
                items.push(item);
                cursor = next;
            }
            if cursor != end {
                return Err("RLP: list payload length mismatch".to_string());
            }
            Ok((RlpItem::List(items), end))
        }
    }
}

fn decode_rlp(raw: &[u8]) -> Result<RlpItem, String> {
    if raw.len() > MAX_RLP_INPUT_BYTES {
        return Err(format!(
            "RLP: input size {} exceeds maximum {} bytes",
            raw.len(),
            MAX_RLP_INPUT_BYTES
        ));
    }
    let (item, consumed) = decode_rlp_at(raw, 0, 0)?;
    if consumed != raw.len() {
        return Err("RLP: trailing bytes after transaction".to_string());
    }
    Ok(item)
}

impl RlpItem {
    fn as_bytes(&self, label: &str) -> Result<&[u8], String> {
        match self {
            RlpItem::Bytes(b) => Ok(b),
            RlpItem::List(_) => Err(format!("RLP: {label} must be a byte string")),
        }
    }

    fn as_list(&self, label: &str) -> Result<&[RlpItem], String> {
        match self {
            RlpItem::List(items) => Ok(items),
            RlpItem::Bytes(_) => Err(format!("RLP: {label} must be a list")),
        }
    }

    fn as_u128(&self, label: &str) -> Result<u128, String> {
        let bytes = self.as_bytes(label)?;
        if bytes.len() > 16 {
            return Err(format!("RLP: {label} exceeds u128"));
        }
        if bytes.first() == Some(&0) {
            return Err(format!("RLP: {label} has leading zero"));
        }
        let mut value: u128 = 0;
        for b in bytes {
            value = (value << 8) | *b as u128;
        }
        Ok(value)
    }

    fn as_u64(&self, label: &str) -> Result<u64, String> {
        let value = self.as_u128(label)?;
        u64::try_from(value).map_err(|_| format!("RLP: {label} exceeds u64"))
    }

    fn as_signature_part(&self, label: &str) -> Result<[u8; 32], String> {
        let bytes = self.as_bytes(label)?;
        if bytes.is_empty() || bytes.len() > 32 || bytes.first() == Some(&0) {
            return Err(format!("Invalid signature {label}"));
        }
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(bytes);
        Ok(out)
    }
}

/// `to` field: `None` = contract deployment (empty `to`).
fn transfer_to(item: &RlpItem) -> Result<Option<[u8; 20]>, String> {
    let bytes = item.as_bytes("to")?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() != 20 {
        return Err("Invalid to address length".to_string());
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(bytes);
    Ok(Some(out))
}

fn call_data(item: &RlpItem) -> Result<Vec<u8>, String> {
    let data = item.as_bytes("data")?;
    if data.len() > super::nusa_tx::MAX_ETH_DATA_BYTES {
        return Err(format!(
            "EVM data too large: {} bytes, maximum {}",
            data.len(),
            super::nusa_tx::MAX_ETH_DATA_BYTES
        ));
    }
    Ok(data.to_vec())
}

fn native_amount(value_wei: u128) -> Result<u128, String> {
    if value_wei % WEI_PER_NATIVE_BASE_UNIT != 0 {
        return Err(format!(
            "Value {} wei is below native precision (multiples of {} wei only)",
            value_wei, WEI_PER_NATIVE_BASE_UNIT
        ));
    }
    Ok(value_wei / WEI_PER_NATIVE_BASE_UNIT)
}

/// Decode a signed Ethereum transfer into a v3 NusaTxV1 and verify
/// its signature. `expected_chain_id` is the node's configured chain
/// (mainnet 1313376900 / testnet 1313376901); a tx signed for any
/// other chain is rejected before admission.
pub fn decode_eth_transfer(raw: &[u8], expected_chain_id: u32) -> Result<NusaTxV1, String> {
    if raw.len() > MAX_RLP_INPUT_BYTES {
        return Err(format!(
            "RLP: input size {} exceeds maximum {} bytes",
            raw.len(),
            MAX_RLP_INPUT_BYTES
        ));
    }
    let first = *raw.first().ok_or("Empty raw transaction")?;
    let (tx_type, fields): (u8, Vec<RlpItem>) = if first == 0x02 {
        let item = decode_rlp(&raw[1..])?;
        (2, item.as_list("EIP-1559 transaction")?.to_vec())
    } else if first >= 0xc0 {
        let item = decode_rlp(raw)?;
        (0, item.as_list("legacy transaction")?.to_vec())
    } else {
        return Err(format!(
            "Unsupported Ethereum tx type 0x{:02x} (only legacy and EIP-1559 transfers)",
            first
        ));
    };

    let (chain_id, sequence, gas_limit, gas_price, priority, max_fee, to, value_wei, data, signature) =
        if tx_type == 0 {
            if fields.len() != 9 {
                return Err(format!(
                    "Legacy transaction must have 9 fields, got {}",
                    fields.len()
                ));
            }
            let sequence = fields[0].as_u64("nonce")?;
            let gas_price = fields[1].as_u128("gasPrice")?;
            let gas_limit = fields[2].as_u128("gasLimit")?;
            let to = transfer_to(&fields[3])?;
            let value_wei = fields[4].as_u128("value")?;
            let data = call_data(&fields[5])?;
            let v = fields[6].as_u128("v")?;
            if v == 27 || v == 28 {
                return Err("Pre-EIP-155 signature without chain_id is not accepted".to_string());
            }
            if v < 35 {
                return Err("Invalid legacy signature v".to_string());
            }
            let chain_id = ((v - 35) / 2) as u64;
            let recovery_id = ((v - 35) % 2) as u8;
            let r = fields[7].as_signature_part("r")?;
            let s = fields[8].as_signature_part("s")?;
            let mut signature = [0u8; 65];
            signature[..32].copy_from_slice(&r);
            signature[32..64].copy_from_slice(&s);
            signature[64] = recovery_id;
            (
                chain_id,
                sequence,
                gas_limit,
                Some(gas_price),
                None,
                None,
                to,
                value_wei,
                data,
                signature,
            )
        } else {
            if fields.len() != 12 {
                return Err(format!(
                    "EIP-1559 transaction must have 12 fields, got {}",
                    fields.len()
                ));
            }
            let chain_id = fields[0].as_u64("chainId")?;
            let sequence = fields[1].as_u64("nonce")?;
            let priority = fields[2].as_u128("maxPriorityFeePerGas")?;
            let max_fee = fields[3].as_u128("maxFeePerGas")?;
            let gas_limit = fields[4].as_u128("gasLimit")?;
            let to = transfer_to(&fields[5])?;
            let value_wei = fields[6].as_u128("value")?;
            let data = call_data(&fields[7])?;
            if !fields[8].as_list("accessList")?.is_empty() {
                return Err(
                    "Access lists not yet supported (batch 73 EVM has no warm/cold gas schedule)"
                        .to_string(),
                );
            }
            let y_parity = fields[9].as_u128("yParity")?;
            if y_parity > 1 {
                return Err("Invalid EIP-1559 yParity".to_string());
            }
            let r = fields[10].as_signature_part("r")?;
            let s = fields[11].as_signature_part("s")?;
            let mut signature = [0u8; 65];
            signature[..32].copy_from_slice(&r);
            signature[32..64].copy_from_slice(&s);
            signature[64] = y_parity as u8;
            (
                chain_id,
                sequence,
                gas_limit,
                None,
                Some(priority),
                Some(max_fee),
                to,
                value_wei,
                data,
                signature,
            )
        };

    if chain_id != expected_chain_id as u64 {
        return Err(format!(
            "Invalid chain_id: expected {}, got {}",
            expected_chain_id, chain_id
        ));
    }

    let amount = native_amount(value_wei)?;
    let mut tx = NusaTxV1 {
        version: VERSION_SECP256K1,
        from: String::new(),
        to: NusaTxV1::address_from_account_bytes(&to.unwrap_or([0u8; 20])),
        amount,
        fee: WALLET_FIXED_FEE_NATIVE,
        sequence,
        memo: Vec::new(),
        chain_id: expected_chain_id,
        pubkey: [0u8; 32],
        signature: [0u8; 64],
        pq_pubkey: None,
        pq_signature: None,
        eth_tx_type: Some(tx_type),
        eth_gas_limit: Some(gas_limit),
        eth_gas_price: gas_price,
        eth_max_priority_fee_per_gas: priority,
        eth_max_fee_per_gas: max_fee,
        secp256k1_signature: Some(signature),
        eth_create: to.is_none(),
        eth_data: data,
        hash: String::new(),
    };
    tx.from = tx.expected_from()?;
    tx.hash = tx.calculate_hash();
    tx.verify_signature()?;
    // The reconstructed signed payload must be byte-identical to
    // what the wallet sent; otherwise the hash we report would not
    // be the hash the wallet computed.
    if tx.eth_signed_payload()? != raw {
        return Err("Non-canonical Ethereum transaction encoding".to_string());
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nusa_tx::{MAINNET_CHAIN_ID, WALLET_GAS_PRICE_WEI};

    fn signed_v3(tx_type: u8, chain_id: u32, sequence: u64) -> NusaTxV1 {
        let mut key = [0u8; 32];
        key[31] = 1;
        let signing_key = k256::ecdsa::SigningKey::from_bytes((&key).into()).unwrap();
        let mut tx = NusaTxV1 {
            version: VERSION_SECP256K1,
            from: String::new(),
            to: NusaTxV1::eth_address_to_bech32("0x3535353535353535353535353535353535353535")
                .unwrap(),
            amount: 1_000_000_000_000,
            fee: WALLET_FIXED_FEE_NATIVE,
            sequence,
            memo: Vec::new(),
            chain_id,
            pubkey: [0u8; 32],
            signature: [0u8; 64],
            pq_pubkey: None,
            pq_signature: None,
            eth_tx_type: Some(tx_type),
            eth_gas_limit: Some(21_000),
            eth_gas_price: if tx_type == 0 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            eth_max_priority_fee_per_gas: if tx_type == 2 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            eth_max_fee_per_gas: if tx_type == 2 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            secp256k1_signature: None,
            eth_data: Vec::new(),
            eth_create: false,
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

    #[test]
    fn eip155_spec_vector_decodes() {
        // EIP-155 worked example (chain_id 1), independent of our
        // encoder: nonce 9, 20 gwei, 21000 gas, 1 ether to 0x3535...
        let raw = hex::decode(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83",
        )
        .unwrap();
        let tx = decode_eth_transfer(&raw, 1).unwrap();
        assert_eq!(tx.sequence, 9);
        assert_eq!(tx.amount, 1_000_000_000_000);
        assert_eq!(tx.fee, WALLET_FIXED_FEE_NATIVE);
        assert_eq!(
            NusaTxV1::bech32_to_eth_address(&tx.from).unwrap(),
            "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
        );
        assert_eq!(
            NusaTxV1::bech32_to_eth_address(&tx.to).unwrap(),
            "0x3535353535353535353535353535353535353535"
        );
        // Same raw signed for chain 1 must be rejected on NusaChain.
        assert!(decode_eth_transfer(&raw, MAINNET_CHAIN_ID)
            .unwrap_err()
            .contains("Invalid chain_id"));
    }

    #[test]
    fn legacy_and_1559_round_trip() {
        for tx_type in [0u8, 2u8] {
            let tx = signed_v3(tx_type, MAINNET_CHAIN_ID, 7);
            let raw = tx.eth_signed_payload().unwrap();
            let decoded = decode_eth_transfer(&raw, MAINNET_CHAIN_ID).unwrap();
            assert_eq!(decoded.hash, tx.hash);
            assert_eq!(decoded.from, tx.from);
            assert_eq!(decoded.to, tx.to);
            assert_eq!(decoded.amount, tx.amount);
            assert_eq!(decoded.sequence, 7);
            // Private key 1 has the well-known Ethereum address.
            assert_eq!(
                NusaTxV1::bech32_to_eth_address(&decoded.from).unwrap(),
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            );
            // Native gossip serialization round-trips too.
            let native = tx.encode_signed();
            let back = NusaTxV1::decode_raw(&native).unwrap();
            assert_eq!(back.hash, tx.hash);
            back.verify_signature().unwrap();
        }
    }

    #[test]
    fn wrong_chain_and_tampering_rejected() {
        let tx = signed_v3(2, MAINNET_CHAIN_ID, 0);
        let raw = tx.eth_signed_payload().unwrap();
        assert!(decode_eth_transfer(&raw, MAINNET_CHAIN_ID + 1).is_err());
        // Tamper with the signed amount after signing: signature
        // recovery must no longer match the claimed sender fields.
        let mut tampered = tx.clone();
        tampered.amount += 1;
        assert!(tampered.verify_signature().is_err());
        let mut replay = tx.clone();
        replay.sequence += 1;
        assert!(replay.verify_signature().is_err());
    }

    fn rlp_str(data: &[u8]) -> Vec<u8> {
        if data.len() == 1 && data[0] < 0x80 {
            return data.to_vec();
        }
        let mut out = vec![0x80 + data.len() as u8];
        out.extend_from_slice(data);
        out
    }
    fn rlp_int(v: u128) -> Vec<u8> {
        if v == 0 {
            return rlp_str(&[]);
        }
        let b = v.to_be_bytes();
        let first = b.iter().position(|x| *x != 0).unwrap();
        rlp_str(&b[first..])
    }
    fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
        let payload: Vec<u8> = items.concat();
        let mut out = Vec::new();
        if payload.len() < 56 {
            out.push(0xc0 + payload.len() as u8);
        } else {
            out.push(0xf8);
            out.push(payload.len() as u8);
        }
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn batch73_deploy_and_call_decode() {
        // Properly signed deployment (empty to, initcode data)
        // and contract call (data non-empty) both decode, keep
        // their data bound into the signature, and round-trip
        // through native gossip serialization.
        for (create, data) in [
            (true, vec![0x60, 0x00, 0x60, 0x00, 0xf3]),
            (false, vec![0xa9, 0x05, 0x9c, 0xbb]),
        ] {
            let mut tx = signed_v3(2, MAINNET_CHAIN_ID, 4);
            tx.eth_create = create;
            tx.eth_data = data.clone();
            if create {
                tx.to = NusaTxV1::address_from_account_bytes(&[0u8; 20]);
            }
            tx.eth_gas_limit = Some(500_000);
            // Re-sign over the EVM payload.
            let mut key = [0u8; 32];
            key[31] = 1;
            let signing_key = k256::ecdsa::SigningKey::from_bytes((&key).into()).unwrap();
            let signing_hash = tx.eth_signing_hash().unwrap();
            let (sig, recovery_id) =
                signing_key.sign_prehash_recoverable(&signing_hash).unwrap();
            let mut signature = [0u8; 65];
            signature[..64].copy_from_slice(&sig.to_bytes());
            signature[64] = recovery_id.to_byte();
            tx.secp256k1_signature = Some(signature);
            tx.from = tx.expected_from().unwrap();
            tx.hash = tx.calculate_hash();
            let raw = tx.eth_signed_payload().unwrap();
            let decoded = decode_eth_transfer(&raw, MAINNET_CHAIN_ID).unwrap();
            assert_eq!(decoded.hash, tx.hash);
            assert_eq!(decoded.eth_create, create);
            assert_eq!(decoded.eth_data, data);
            assert!(decoded.is_evm_tx());
            let back = NusaTxV1::decode_raw(&tx.encode_signed()).unwrap();
            assert_eq!(back.hash, tx.hash);
            assert_eq!(back.eth_data, data);
            assert_eq!(back.eth_create, create);
            back.verify_signature().unwrap();
            // Tampering with data after signing breaks recovery.
            let mut tampered = decoded.clone();
            tampered.eth_data.push(0xff);
            assert!(tampered.verify_signature().is_err());
        }
    }

    #[test]
    fn precision_and_unsupported_rejections() {
        let to = [0x35u8; 20];
        let sig_r = rlp_str(&[1u8; 32]);
        let sig_s = rlp_str(&[2u8; 32]);
        // Value below native precision.
        let raw = rlp_list(&[
            rlp_int(0),
            rlp_int(WALLET_GAS_PRICE_WEI),
            rlp_int(21_000),
            rlp_str(&to),
            rlp_int(999_999),
            rlp_str(&[]),
            rlp_int(MAINNET_CHAIN_ID as u128 * 2 + 35),
            sig_r.clone(),
            sig_s.clone(),
        ]);
        assert!(decode_eth_transfer(&raw, MAINNET_CHAIN_ID)
            .unwrap_err()
            .contains("precision"));
        // EIP-1559 with non-empty access list.
        let mut raw = vec![0x02u8];
        raw.extend_from_slice(&rlp_list(&[
            rlp_int(MAINNET_CHAIN_ID as u128),
            rlp_int(0),
            rlp_int(WALLET_GAS_PRICE_WEI),
            rlp_int(WALLET_GAS_PRICE_WEI),
            rlp_int(21_000),
            rlp_str(&to),
            rlp_int(1_000_000),
            rlp_str(&[]),
            rlp_list(&[rlp_list(&[rlp_str(&to), rlp_list(&[])])]),
            rlp_int(0),
            sig_r.clone(),
            sig_s.clone(),
        ]));
        assert!(decode_eth_transfer(&raw, MAINNET_CHAIN_ID)
            .unwrap_err()
            .contains("Access lists"));
        // Other typed tx (EIP-2930 type 1).
        assert!(decode_eth_transfer(&[0x01, 0xc0], MAINNET_CHAIN_ID)
            .unwrap_err()
            .contains("Unsupported Ethereum tx type"));
        // Gas price below fixed-fee floor.
        let raw = rlp_list(&[
            rlp_int(0),
            rlp_int(1),
            rlp_int(21_000),
            rlp_str(&to),
            rlp_int(1_000_000),
            rlp_str(&[]),
            rlp_int(MAINNET_CHAIN_ID as u128 * 2 + 35),
            sig_r,
            sig_s,
        ]);
        assert!(decode_eth_transfer(&raw, MAINNET_CHAIN_ID)
            .unwrap_err()
            .contains("Gas price too low"));
    }
    #[test]
    fn deeply_nested_rlp_rejected_without_stack_overflow() {
        // 100k nested single-item lists: pre-batch-24 this recursed
        // until stack overflow abort. Now the depth cap rejects it.
        fn wrap(payload: Vec<u8>) -> Vec<u8> {
            let mut out = Vec::new();
            if payload.len() < 56 {
                out.push(0xc0 + payload.len() as u8);
            } else if payload.len() < 256 {
                out.push(0xf8);
                out.push(payload.len() as u8);
            } else {
                let len = payload.len().to_be_bytes();
                let first = len.iter().position(|b| *b != 0).unwrap();
                out.push(0xf7 + (len.len() - first) as u8);
                out.extend_from_slice(&len[first..]);
            }
            out.extend_from_slice(&payload);
            out
        }
        let mut raw = vec![0xc0u8]; // empty list
        for _ in 0..100_000 {
            raw = wrap(raw);
            if raw.len() > MAX_RLP_INPUT_BYTES {
                break;
            }
        }
        let err = decode_eth_transfer(&raw, MAINNET_CHAIN_ID).unwrap_err();
        assert!(
            err.contains("depth") || err.contains("size"),
            "expected depth/size rejection, got: {}",
            err
        );
        // Depth cap alone (small input, >16 nesting) also rejects.
        let mut small = vec![0xc0u8];
        for _ in 0..64 {
            small = wrap(small);
        }
        assert!(small.len() < MAX_RLP_INPUT_BYTES);
        let err = decode_rlp(&small).unwrap_err();
        assert!(err.contains("depth"), "{}", err);
        // Oversize input rejected before decoding.
        let big = vec![0xc0u8; MAX_RLP_INPUT_BYTES + 1];
        let err = decode_eth_transfer(&big, MAINNET_CHAIN_ID).unwrap_err();
        assert!(err.contains("size"), "{}", err);
    }
}
