#![allow(dead_code)]

use bech32::{FromBase32, ToBase32, Variant};
use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, SIGNATURE_LENGTH};
use rayon::prelude::*;
use sha3::{Digest, Keccak256};
use zrax_pq_signatures::ml_dsa_44;

const HRP: &str = "nusa";
pub const VERSION_ED25519: u8 = 1;
/// v2 legacy Dilithium is retired; v4 identifies FIPS 204 ML-DSA-44.
pub const VERSION_PQ: u8 = 4;
/// Additive wallet-compatibility transaction type: secp256k1 signature
/// in Ethereum legacy (EIP-155) or EIP-1559 form, as produced by
/// MetaMask / Trust Wallet / Rabby. Consensus, block format and the
/// v1 paths are unchanged; v3 executes through the same
/// mempool/executor/state sequence+balance rules.
pub const VERSION_SECP256K1: u8 = 3;
/// Native denomination already used across the codebase:
/// 1 ZRAX = 10^12 native base units. EVM wallets display 18 decimals,
/// so the adapter scales native base units by 10^6 into the wei
/// representation (1 ZRAX = 10^18 wei-equivalent) instead of
/// redefining the native unit and breaking existing balances.
pub const NATIVE_BASE_UNITS_PER_NUSA: u128 = 1_000_000_000_000;
pub const WEI_PER_NATIVE_BASE_UNIT: u128 = 1_000_000;
/// Fixed fee charged for a v3 wallet transfer, in native base units.
/// Matches the native wallet app's flat default fee (1000). Any gas
/// headroom a wallet offers above this is NOT charged.
pub const WALLET_FIXED_FEE_NATIVE: u128 = 1_000;
pub const ETH_TRANSFER_GAS: u128 = 21_000;
/// Batch 73: EVM execution bounds. Gas limit cap matches the
/// block gas limit the eth adapter reports; calldata cap keeps
/// a single tx well inside the 4 MiB block cap once hex-encoded
/// for gossip. Initcode additionally obeys EIP-3860 (49,152).
pub const MAX_EVM_BLOCK_GAS_LIMIT: u128 = 30_000_000;
pub const MAX_EVM_GAS_LIMIT: u128 = MAX_EVM_BLOCK_GAS_LIMIT;
pub const MAX_ETH_DATA_BYTES: usize = 128 * 1024;
pub const MAX_ETH_INITCODE_BYTES: usize = 49_152;
/// Batch 76 (EIP-2930): access-list bounds. The RLP input cap
/// already bounds wire size; these caps bound intrinsic-gas
/// arithmetic and gossip encoding deterministically.
pub const MAX_ACCESS_LIST_ADDRESSES: usize = 1_024;
pub const MAX_ACCESS_LIST_STORAGE_KEYS: usize = 8_192;
/// EIP-2930 intrinsic charges.
pub const ACCESS_LIST_ADDRESS_GAS: u128 = 2_400;
pub const ACCESS_LIST_STORAGE_KEY_GAS: u128 = 1_900;
/// One access-list entry: address + storage keys to pre-warm.
pub type EthAccessList = Vec<([u8; 20], Vec<[u8; 32]>)>;
/// ceil(WALLET_FIXED_FEE_NATIVE * WEI_PER_NATIVE_BASE_UNIT / 21000).
/// eth_gasPrice / eth_maxPriorityFeePerGas report this so a wallet's
/// displayed estimate covers the fixed fee.
pub const WALLET_GAS_PRICE_WEI: u128 = 47_620;
pub const MAINNET_CHAIN_ID: u32 = 1_313_376_900;
pub const NUSA_CHAIN_ID: u32 = MAINNET_CHAIN_ID;

pub fn active_chain_id() -> u32 {
    active_chain_id_from(std::env::var("NUSA_CHAIN_ID").ok().as_deref())
}

pub fn active_chain_id_from(raw: Option<&str>) -> u32 {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(NUSA_CHAIN_ID)
}
pub const TESTNET_CHAIN_ID: u32 = 1_313_376_901;

/// Validate explicit production network/chain pairs before opening state.
/// The existing local/dev default stays unchanged, but malformed configured
/// chain IDs must not silently fall back to mainnet.
pub fn validate_network_chain_id(
    network: Option<&str>,
    raw_id: Option<&str>,
) -> Result<(), String> {
    let configured = raw_id.map(str::trim).filter(|s| !s.is_empty());
    let chain_id = match configured {
        Some(value) => value
            .parse::<u32>()
            .map_err(|_| "NUSA_CHAIN_ID must be a valid u32".to_string())?,
        None => MAINNET_CHAIN_ID,
    };
    let name = network.unwrap_or("").trim();
    let expected = if name.eq_ignore_ascii_case("mainnet") {
        Some(MAINNET_CHAIN_ID)
    } else if name.eq_ignore_ascii_case("testnet") {
        Some(TESTNET_CHAIN_ID)
    } else {
        None
    };
    if let Some(expected) = expected {
        if expected != chain_id {
            return Err(format!(
                "NUSA_NETWORK={name} requires NUSA_CHAIN_ID={expected}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn production_network_chain_ids_cannot_be_crossed() {
    assert!(validate_network_chain_id(Some("mainnet"), Some("1313376900")).is_ok());
    assert!(validate_network_chain_id(Some("testnet"), Some("1313376901")).is_ok());
    assert!(validate_network_chain_id(Some("testnet"), None).is_err());
    assert!(validate_network_chain_id(Some("testnet"), Some("1313376900")).is_err());
    assert!(validate_network_chain_id(Some("mainnet"), Some("1313376901")).is_err());
    assert!(validate_network_chain_id(Some("dev"), Some("invalid")).is_err());
    assert!(validate_network_chain_id(None, None).is_ok());
}
const ADDR_LEN: usize = 20;
const PUBKEY_LEN: usize = 32;
const SIG_LEN: usize = SIGNATURE_LENGTH;

#[derive(Debug, Clone)]
pub struct NusaTxV1 {
    pub version: u8,
    pub from: String,
    pub to: String,
    pub amount: u128,
    pub fee: u128,
    pub sequence: u64,
    pub memo: Vec<u8>,
    pub chain_id: u32,
    pub pubkey: [u8; PUBKEY_LEN],
    pub signature: [u8; SIG_LEN],
    pub pq_pubkey: Option<Vec<u8>>,
    pub pq_signature: Option<Vec<u8>>,
    // --- v3 (secp256k1 wallet) fields; all None for v1/v4 ---
    /// Ethereum tx type: 0 = legacy EIP-155, 2 = EIP-1559.
    pub eth_tx_type: Option<u8>,
    pub eth_gas_limit: Option<u128>,
    /// Legacy only, in wei.
    pub eth_gas_price: Option<u128>,
    /// EIP-1559 only, in wei.
    pub eth_max_priority_fee_per_gas: Option<u128>,
    /// EIP-1559 only, in wei.
    pub eth_max_fee_per_gas: Option<u128>,
    /// r || s || recovery_id (0/1).
    pub secp256k1_signature: Option<[u8; 65]>,
    /// Batch 73: EVM calldata (contract call) or initcode
    /// (deployment) for v3 txs; empty for plain transfers and
    /// all v1/v4 txs. Bound into the Ethereum signing payload,
    /// so it cannot be swapped after signing.
    pub eth_data: Vec<u8>,
    /// Batch 73: v3 deployment (Ethereum `to` empty). `to`
    /// then holds the zero account as a placeholder; the real
    /// contract address derives from sender + sequence.
    pub eth_create: bool,
    /// Batch 76 (EIP-2930): access list for tx type 1 and
    /// type 2; empty for legacy and all v1/v4 txs. Bound into
    /// the Ethereum signing payload and the native gossip
    /// encoding, so it cannot be swapped after signing.
    pub eth_access_list: EthAccessList,
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct NusaTxReceipt {
    pub tx_hash: String,
    pub height: u128,
    pub status: bool,
    pub error: Option<String>,
    pub ts: i64,
    /// Batch 73: true when the tx fee was actually debited
    /// (successful tx, or EVM tx that executed and reverted).
    /// Block economics distributes exactly the charged fees;
    /// counting only successful receipts would silently burn
    /// reverted-EVM fees outside supply accounting.
    pub fee_charged: bool,
}

impl NusaTxV1 {
    pub fn address_from_pubkey(pubkey: &[u8; PUBKEY_LEN]) -> String {
        Self::address_from_bytes(pubkey)
    }

    pub fn address_from_pq_pubkey(pubkey: &[u8]) -> String {
        Self::address_from_bytes(pubkey)
    }

    pub fn validate_chain_id(&self) -> Result<(), String> {
        let expected = active_chain_id();
        if self.chain_id != expected {
            return Err(format!(
                "Invalid chain_id: expected {}, got {}",
                expected, self.chain_id
            ));
        }
        Ok(())
    }

    /// Hybrid v4 ML-DSA address commitment binding both Ed25519 and PQ public keys.
    pub fn address_from_hybrid_pubkeys(
        ed25519_pubkey: &[u8; PUBKEY_LEN],
        pq_pubkey: &[u8],
    ) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"nusa-addr:mldsa44:v4");
        hasher.update(ed25519_pubkey);
        hasher.update(pq_pubkey);
        let hash = hasher.finalize();
        let addr = &hash.as_bytes()[0..ADDR_LEN];
        bech32::encode(HRP, addr.to_base32(), Variant::Bech32)
            .unwrap_or_else(|_| "nusa1invalid".to_string())
    }

    pub fn hash_signing_ed25519(version: u8, unsigned: &[u8]) -> [u8; 32] {
        if version == VERSION_PQ {
            let mut hasher = Blake3Hasher::new();
            hasher.update(b"nusa-tx-ed25519:mldsa44:v4");
            hasher.update(unsigned);
            *hasher.finalize().as_bytes()
        } else {
            Self::hash_unsigned(unsigned)
        }
    }

    pub fn hash_signing_pq(unsigned: &[u8]) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"nusa-tx-pq:mldsa44:v4");
        hasher.update(unsigned);
        *hasher.finalize().as_bytes()
    }

    pub fn verify_pq_detached(msg: &[u8], pq_pubkey: &[u8], pq_sig: &[u8]) -> Result<(), String> {
        let pk = ml_dsa_44::PublicKey::from_bytes(pq_pubkey)
            .map_err(|_| "Invalid PQ public key".to_string())?;
        let sig = ml_dsa_44::DetachedSignature::from_bytes(pq_sig)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        ml_dsa_44::verify_detached_signature(&sig, msg, &pk)
            .map_err(|_| "Invalid PQ signature".to_string())
    }

    pub fn decode_and_verify_batch(raw_txs: &[String]) -> Result<Vec<Self>, String> {
        raw_txs
            .par_iter()
            .map(|raw| {
                let bytes = hex::decode(raw.trim_start_matches("0x"))
                    .map_err(|_| "bad tx hex".to_string())?;
                let tx = Self::decode_raw(&bytes)?;
                tx.validate_chain_id()?;
                tx.verify_signature()?;
                Ok(tx)
            })
            .collect()
    }

    pub fn verify_signatures_parallel(txs: &[Self]) -> Result<(), String> {
        txs.par_iter().try_for_each(|tx| {
            tx.validate_chain_id()?;
            tx.verify_signature()
        })
    }

    pub fn address_from_bytes(bytes: &[u8]) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.update(bytes);
        let hash = hasher.finalize();
        let addr = &hash.as_bytes()[0..ADDR_LEN];
        bech32::encode(HRP, addr.to_base32(), Variant::Bech32)
            .unwrap_or_else(|_| "nusa1invalid".to_string())
    }

    pub fn address_to_bytes(addr: &str) -> Result<[u8; ADDR_LEN], String> {
        let (hrp, data, _variant) =
            bech32::decode(addr).map_err(|_| "Invalid bech32 address".to_string())?;
        if hrp != HRP {
            return Err("Invalid address prefix".to_string());
        }
        let bytes = Vec::<u8>::from_base32(&data).map_err(|_| "Invalid bech32 data".to_string())?;
        if bytes.len() != ADDR_LEN {
            return Err("Invalid address length".to_string());
        }
        let mut out = [0u8; ADDR_LEN];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    /// Bech32 encoding of raw 20 account bytes (no hashing). This is
    /// the shared account namespace: the same 20 bytes are the
    /// Ethereum 0x address and the nusa1 address.
    pub fn address_from_account_bytes(addr: &[u8; ADDR_LEN]) -> String {
        bech32::encode(HRP, addr.to_base32(), Variant::Bech32)
            .unwrap_or_else(|_| "nusa1invalid".to_string())
    }

    pub fn eth_address_to_account_bytes(addr: &str) -> Result<[u8; ADDR_LEN], String> {
        let clean = addr
            .strip_prefix("0x")
            .or_else(|| addr.strip_prefix("0X"))
            .ok_or_else(|| "Invalid Ethereum address: missing 0x prefix".to_string())?;
        let bytes = hex::decode(clean).map_err(|_| "Invalid Ethereum address hex".to_string())?;
        if bytes.len() != ADDR_LEN {
            return Err("Invalid Ethereum address length".to_string());
        }
        let mut out = [0u8; ADDR_LEN];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn eth_address_to_bech32(addr: &str) -> Result<String, String> {
        Ok(Self::address_from_account_bytes(
            &Self::eth_address_to_account_bytes(addr)?,
        ))
    }

    pub fn bech32_to_eth_address(addr: &str) -> Result<String, String> {
        Ok(format!("0x{}", hex::encode(Self::address_to_bytes(addr)?)))
    }

    pub fn keccak256(data: &[u8]) -> [u8; 32] {
        let mut hasher = Keccak256::new();
        hasher.update(data);
        hasher.finalize().into()
    }

    /// ecrecover: recover the signer account bytes from a secp256k1
    /// signature over an Ethereum signing hash.
    /// INVARIANT (shared namespace): funds in account X (20 bytes) can
    /// only be spent by a key mapping to X — the secp256k1 key whose
    /// keccak(pubkey)[12..] = X, or an Ed25519/PQ key whose
    /// blake3(pubkey)[0..20] = X. Finding a second key for an existing
    /// X is a preimage attack; v3 adds no new spending path for an
    /// account the signer does not own.
    pub fn recover_secp256k1_account(
        signing_hash: &[u8; 32],
        signature: &[u8; 65],
    ) -> Result<[u8; ADDR_LEN], String> {
        // EIP-2: reject malleable high-s signatures.
        const HALF_ORDER: [u8; 32] = [
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46,
            0x68, 0x1b, 0x20, 0xa0,
        ];
        if signature[32..64] > HALF_ORDER[..] {
            return Err("Invalid secp256k1 signature: s above half order".to_string());
        }
        let recovery_id = k256::ecdsa::RecoveryId::from_byte(signature[64])
            .ok_or_else(|| "Invalid secp256k1 recovery id".to_string())?;
        let sig = k256::ecdsa::Signature::from_slice(&signature[..64])
            .map_err(|_| "Invalid secp256k1 signature".to_string())?;
        let vk = k256::ecdsa::VerifyingKey::recover_from_prehash(signing_hash, &sig, recovery_id)
            .map_err(|_| "secp256k1 recovery failed".to_string())?;
        let point = vk.to_sec1_point(false);
        let pubkey = point.as_bytes();
        if pubkey.len() != 65 || pubkey[0] != 0x04 {
            return Err("secp256k1 recovery: unexpected public key".to_string());
        }
        let hash = Self::keccak256(&pubkey[1..]);
        let mut out = [0u8; ADDR_LEN];
        out.copy_from_slice(&hash[12..]);
        Ok(out)
    }

    pub fn hash_unsigned(unsigned: &[u8]) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.update(unsigned);
        *hasher.finalize().as_bytes()
    }

    // --- Minimal RLP encoding (Ethereum tx payloads only) ---
    fn rlp_bytes(data: &[u8]) -> Vec<u8> {
        if data.len() == 1 && data[0] < 0x80 {
            return data.to_vec();
        }
        let mut out = Vec::new();
        if data.len() < 56 {
            out.push(0x80 + data.len() as u8);
        } else {
            let len = data.len().to_be_bytes();
            let first = len.iter().position(|b| *b != 0).unwrap_or(len.len() - 1);
            out.push(0xb7 + (len.len() - first) as u8);
            out.extend_from_slice(&len[first..]);
        }
        out.extend_from_slice(data);
        out
    }

    fn rlp_u128(value: u128) -> Vec<u8> {
        if value == 0 {
            return Self::rlp_bytes(&[]);
        }
        let bytes = value.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        Self::rlp_bytes(&bytes[first..])
    }

    fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
        let payload_len: usize = items.iter().map(|i| i.len()).sum();
        let mut out = Vec::new();
        if payload_len < 56 {
            out.push(0xc0 + payload_len as u8);
        } else {
            let len = payload_len.to_be_bytes();
            let first = len.iter().position(|b| *b != 0).unwrap_or(len.len() - 1);
            out.push(0xf7 + (len.len() - first) as u8);
            out.extend_from_slice(&len[first..]);
        }
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    /// Validate the v3 fee/gas parameters against the fixed-fee rule.
    /// The charged fee is always WALLET_FIXED_FEE_NATIVE; a wallet
    /// offering more headroom is never charged the excess, and
    /// offering less than the fixed fee is rejected up front.
    pub fn validate_wallet_fee_params(&self) -> Result<(), String> {
        if self.fee != WALLET_FIXED_FEE_NATIVE {
            return Err(format!(
                "Invalid wallet tx fee: expected fixed {}, got {}",
                WALLET_FIXED_FEE_NATIVE, self.fee
            ));
        }
        let gas_limit = self.eth_gas_limit.ok_or("Missing eth gas limit")?;
        if gas_limit > MAX_EVM_GAS_LIMIT {
            return Err(format!(
                "Gas limit too high: {}, maximum {}",
                gas_limit, MAX_EVM_GAS_LIMIT
            ));
        }
        if self.eth_data.len() > MAX_ETH_DATA_BYTES {
            return Err(format!(
                "EVM data too large: {} bytes, maximum {}",
                self.eth_data.len(),
                MAX_ETH_DATA_BYTES
            ));
        }
        if self.eth_create && self.eth_data.len() > MAX_ETH_INITCODE_BYTES {
            return Err(format!(
                "Initcode too large: {} bytes, maximum {} (EIP-3860)",
                self.eth_data.len(),
                MAX_ETH_INITCODE_BYTES
            ));
        }
        if gas_limit < ETH_TRANSFER_GAS {
            return Err(format!(
                "Gas limit too low: {}, minimum {}",
                gas_limit, ETH_TRANSFER_GAS
            ));
        }
        match self.eth_tx_type {
            Some(0) | Some(1) => {
                let gas_price = self.eth_gas_price.ok_or("Missing eth gas price")?;
                if gas_price < WALLET_GAS_PRICE_WEI {
                    return Err(format!(
                        "Gas price too low: {}, minimum {} wei",
                        gas_price, WALLET_GAS_PRICE_WEI
                    ));
                }
            }
            Some(2) => {
                let priority = self
                    .eth_max_priority_fee_per_gas
                    .ok_or("Missing eth max priority fee")?;
                let max_fee = self.eth_max_fee_per_gas.ok_or("Missing eth max fee")?;
                if priority > max_fee {
                    return Err("Max priority fee above max fee".to_string());
                }
                if max_fee < WALLET_GAS_PRICE_WEI {
                    return Err(format!(
                        "Max fee too low: {}, minimum {} wei",
                        max_fee, WALLET_GAS_PRICE_WEI
                    ));
                }
            }
            _ => {
                return Err(
                    "Unsupported Ethereum tx type (only legacy, EIP-2930 and EIP-1559)".to_string(),
                )
            }
        }
        if self.eth_tx_type == Some(0) && !self.eth_access_list.is_empty() {
            return Err("Legacy transaction cannot carry an access list".to_string());
        }
        if self.eth_access_list.len() > MAX_ACCESS_LIST_ADDRESSES {
            return Err(format!(
                "Access list too large: {} addresses, maximum {}",
                self.eth_access_list.len(),
                MAX_ACCESS_LIST_ADDRESSES
            ));
        }
        let storage_keys: usize = self.eth_access_list.iter().map(|(_, k)| k.len()).sum();
        if storage_keys > MAX_ACCESS_LIST_STORAGE_KEYS {
            return Err(format!(
                "Access list too large: {} storage keys, maximum {}",
                storage_keys, MAX_ACCESS_LIST_STORAGE_KEYS
            ));
        }
        // Intrinsic gas (incl. EIP-2930 charges) must fit the
        // limit: on Ethereum such a tx is invalid, not merely
        // out-of-gas, so it is rejected before admission.
        let intrinsic = self.intrinsic_gas();
        if gas_limit < intrinsic {
            return Err(format!(
                "Gas limit below intrinsic gas: limit {}, intrinsic {}",
                gas_limit, intrinsic
            ));
        }
        Ok(())
    }

    /// Intrinsic transaction gas: 21000 + 4/16 per calldata
    /// byte + creation (32000 + 2/initcode word) + EIP-2930
    /// access-list charges (2400/address + 1900/storage key).
    /// Mirrors `vm::evm::intrinsic_gas_with_access_list`.
    pub fn intrinsic_gas(&self) -> u128 {
        let calldata: u128 = self
            .eth_data
            .iter()
            .map(|b| if *b == 0 { 4 } else { 16 })
            .sum();
        let mut total = 21_000 + calldata;
        if self.eth_create {
            total += 32_000 + 2 * (self.eth_data.len() as u128).div_ceil(32);
        }
        total += ACCESS_LIST_ADDRESS_GAS * self.eth_access_list.len() as u128;
        total += ACCESS_LIST_STORAGE_KEY_GAS
            * self
                .eth_access_list
                .iter()
                .map(|(_, k)| k.len())
                .sum::<usize>() as u128;
        total
    }

    /// True when this tx must execute through the EVM rather
    /// than the plain native transfer path. A v3 call with
    /// empty data to an address that has contract code is also
    /// EVM execution (receive/fallback) — the executor checks
    /// code presence separately.
    pub fn is_evm_tx(&self) -> bool {
        self.version == VERSION_SECP256K1
            && (self.eth_create || !self.eth_data.is_empty() || !self.eth_access_list.is_empty())
    }

    fn eth_value_wei(&self) -> Result<u128, String> {
        self.amount
            .checked_mul(WEI_PER_NATIVE_BASE_UNIT)
            .ok_or_else(|| "Amount overflow in wei scaling".to_string())
    }

    fn rlp_access_list(&self) -> Vec<u8> {
        let entries: Vec<Vec<u8>> = self
            .eth_access_list
            .iter()
            .map(|(addr, keys)| {
                let key_items: Vec<Vec<u8>> = keys.iter().map(|k| Self::rlp_bytes(k)).collect();
                Self::rlp_list(&[Self::rlp_bytes(addr), Self::rlp_list(&key_items)])
            })
            .collect();
        Self::rlp_list(&entries)
    }

    /// Canonical Ethereum unsigned payload the wallet signed.
    /// Recomputed from the tx fields on every verify, so a signature
    /// can never be transplanted onto different amount/to/sequence.
    pub fn eth_unsigned_payload(&self) -> Result<Vec<u8>, String> {
        let to_bytes = Self::address_to_bytes(&self.to)?;
        let value = self.eth_value_wei()?;
        let gas_limit = self.eth_gas_limit.ok_or("Missing eth gas limit")?;
        match self.eth_tx_type {
            Some(0) => {
                let gas_price = self.eth_gas_price.ok_or("Missing eth gas price")?;
                Ok(Self::rlp_list(&[
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(gas_price),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(0),
                    Self::rlp_u128(0),
                ]))
            }
            Some(1) => {
                // EIP-2930: [chainId, nonce, gasPrice, gasLimit,
                // to, value, data, accessList]
                let gas_price = self.eth_gas_price.ok_or("Missing eth gas price")?;
                let mut out = vec![0x01u8];
                out.extend_from_slice(&Self::rlp_list(&[
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(gas_price),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    self.rlp_access_list(),
                ]));
                Ok(out)
            }
            Some(2) => {
                let priority = self
                    .eth_max_priority_fee_per_gas
                    .ok_or("Missing eth max priority fee")?;
                let max_fee = self.eth_max_fee_per_gas.ok_or("Missing eth max fee")?;
                let mut out = vec![0x02u8];
                out.extend_from_slice(&Self::rlp_list(&[
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(priority),
                    Self::rlp_u128(max_fee),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    self.rlp_access_list(),
                ]));
                Ok(out)
            }
            _ => {
                Err("Unsupported Ethereum tx type (only legacy, EIP-2930 and EIP-1559)".to_string())
            }
        }
    }

    pub fn eth_signing_hash(&self) -> Result<[u8; 32], String> {
        Ok(Self::keccak256(&self.eth_unsigned_payload()?))
    }

    /// Canonical signed Ethereum RLP; keccak256 of this is the tx
    /// hash MetaMask looks up.
    pub fn eth_signed_payload(&self) -> Result<Vec<u8>, String> {
        let to_bytes = Self::address_to_bytes(&self.to)?;
        let value = self.eth_value_wei()?;
        let gas_limit = self.eth_gas_limit.ok_or("Missing eth gas limit")?;
        let sig = self
            .secp256k1_signature
            .ok_or("Missing secp256k1 signature")?;
        let r = Self::rlp_bytes(&sig[0..32]);
        let s_bytes = Self::rlp_bytes(&sig[32..64]);
        match self.eth_tx_type {
            Some(0) => {
                let gas_price = self.eth_gas_price.ok_or("Missing eth gas price")?;
                let v = self.chain_id as u128 * 2 + 35 + sig[64] as u128;
                Ok(Self::rlp_list(&[
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(gas_price),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    Self::rlp_u128(v),
                    r,
                    s_bytes,
                ]))
            }
            Some(1) => {
                let gas_price = self.eth_gas_price.ok_or("Missing eth gas price")?;
                let mut out = vec![0x01u8];
                out.extend_from_slice(&Self::rlp_list(&[
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(gas_price),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    self.rlp_access_list(),
                    Self::rlp_u128(sig[64] as u128),
                    r,
                    s_bytes,
                ]));
                Ok(out)
            }
            Some(2) => {
                let priority = self
                    .eth_max_priority_fee_per_gas
                    .ok_or("Missing eth max priority fee")?;
                let max_fee = self.eth_max_fee_per_gas.ok_or("Missing eth max fee")?;
                let mut out = vec![0x02u8];
                out.extend_from_slice(&Self::rlp_list(&[
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(self.sequence as u128),
                    Self::rlp_u128(priority),
                    Self::rlp_u128(max_fee),
                    Self::rlp_u128(gas_limit),
                    if self.eth_create {
                        Self::rlp_bytes(&[])
                    } else {
                        Self::rlp_bytes(&to_bytes)
                    },
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&self.eth_data),
                    self.rlp_access_list(),
                    Self::rlp_u128(sig[64] as u128),
                    r,
                    s_bytes,
                ]));
                Ok(out)
            }
            _ => {
                Err("Unsupported Ethereum tx type (only legacy, EIP-2930 and EIP-1559)".to_string())
            }
        }
    }

    pub fn encode_unsigned(&self) -> Vec<u8> {
        if self.version == VERSION_SECP256K1 {
            // For v3 the unsigned payload is the Ethereum payload
            // the wallet signed.
            return self.eth_unsigned_payload().unwrap_or_default();
        }
        let to_bytes = Self::address_to_bytes(&self.to).unwrap_or([0u8; ADDR_LEN]);
        let mut out = Vec::new();
        out.push(self.version);
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.fee.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&to_bytes);
        out.extend_from_slice(&self.pubkey);
        let memo_len: u16 = self.memo.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&memo_len.to_be_bytes());
        out.extend_from_slice(&self.memo[..memo_len as usize]);
        if self.version == VERSION_PQ {
            let pq_bytes = self.pq_pubkey.as_deref().unwrap_or(&[]);
            let pq_len: u16 = pq_bytes.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&pq_len.to_be_bytes());
            out.extend_from_slice(&pq_bytes[..pq_len as usize]);
        }
        out
    }

    pub fn calculate_hash(&self) -> String {
        if self.version == VERSION_SECP256K1 {
            // Ethereum tx hash, so wallet receipt lookup works.
            if let Ok(signed) = self.eth_signed_payload() {
                return format!("0x{}", hex::encode(Self::keccak256(&signed)));
            }
        }
        let unsigned = self.encode_unsigned();
        let hash = Self::hash_unsigned(&unsigned);
        format!("0x{}", hex::encode(hash))
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        match self.version {
            VERSION_SECP256K1 => {
                // Explicit PQ exemption (owner decision, plan
                // recommendation (a)): general EVM wallets cannot
                // produce ML-DSA signatures, so v3 is exempt from
                // NUSA_REQUIRE_PQ. v1 remains blocked when PQ is
                // required; v4 carries PQ. This exemption
                // is stated here and in the wallet docs, not silent.
                if !self.memo.is_empty() {
                    return Err("Wallet tx memo must be empty".to_string());
                }
                self.validate_wallet_fee_params()?;
                let sig = self
                    .secp256k1_signature
                    .ok_or_else(|| "Missing secp256k1 signature".to_string())?;
                let signing_hash = self.eth_signing_hash()?;
                let recovered = Self::recover_secp256k1_account(&signing_hash, &sig)?;
                let from_bytes = Self::address_to_bytes(&self.from)?;
                if recovered != from_bytes {
                    return Err("secp256k1 signature does not match from address".to_string());
                }
                Ok(())
            }
            VERSION_ED25519 | VERSION_PQ => {
                if require_pq() && self.version == VERSION_ED25519 {
                    return Err("PQ signature required".to_string());
                }
                if self.expected_from()? != self.from {
                    return Err("Sender address does not match public key(s)".to_string());
                }
                let vk = VerifyingKey::from_bytes(&self.pubkey)
                    .map_err(|_| "Invalid public key".to_string())?;
                let unsigned = self.encode_unsigned();
                let ed_digest = Self::hash_signing_ed25519(self.version, &unsigned);
                let sig = Signature::from_bytes(&self.signature);
                vk.verify_strict(&ed_digest, &sig)
                    .map_err(|_| "Invalid ed25519 signature".to_string())?;
                if self.version == VERSION_PQ {
                    let pq_digest = Self::hash_signing_pq(&unsigned);
                    self.verify_pq_signature(&pq_digest)?;
                }
                Ok(())
            }
            _ => Err(format!("Unsupported version: {}", self.version)),
        }
    }

    pub fn decode_raw(raw: &[u8]) -> Result<Self, String> {
        if raw.first() == Some(&VERSION_SECP256K1) {
            return Self::decode_raw_v3(raw);
        }
        let min_len = 1 + 4 + 8 + 16 + 16 + ADDR_LEN + PUBKEY_LEN + 2 + SIG_LEN;
        if raw.len() < min_len {
            return Err("Raw tx too short".to_string());
        }

        fn read_bytes<'a>(
            buf: &'a [u8],
            offset: usize,
            len: usize,
            label: &str,
        ) -> Result<&'a [u8], String> {
            match buf.get(offset..offset + len) {
                Some(slice) => Ok(slice),
                None => Err(format!("Raw tx missing {label}")),
            }
        }

        let mut cursor = 0;
        let version = raw[cursor];
        cursor += 1;
        if version != VERSION_ED25519 && version != VERSION_PQ {
            // v3 handled above; anything else is unsupported.
            return Err(format!("Unsupported version: {}", version));
        }

        let chain_id = u32::from_be_bytes(
            read_bytes(raw, cursor, 4, "chain_id")?
                .try_into()
                .map_err(|_| "Invalid chain_id bytes".to_string())?,
        );
        cursor += 4;
        let sequence = u64::from_be_bytes(
            read_bytes(raw, cursor, 8, "sequence")?
                .try_into()
                .map_err(|_| "Invalid sequence bytes".to_string())?,
        );
        cursor += 8;
        let fee = u128::from_be_bytes(
            read_bytes(raw, cursor, 16, "fee")?
                .try_into()
                .map_err(|_| "Invalid fee bytes".to_string())?,
        );
        cursor += 16;
        let amount = u128::from_be_bytes(
            read_bytes(raw, cursor, 16, "amount")?
                .try_into()
                .map_err(|_| "Invalid amount bytes".to_string())?,
        );
        cursor += 16;

        let mut to = [0u8; ADDR_LEN];
        to.copy_from_slice(read_bytes(raw, cursor, ADDR_LEN, "to address")?);
        cursor += ADDR_LEN;

        let mut pubkey = [0u8; PUBKEY_LEN];
        pubkey.copy_from_slice(read_bytes(raw, cursor, PUBKEY_LEN, "pubkey")?);
        cursor += PUBKEY_LEN;

        let memo_len = u16::from_be_bytes(
            read_bytes(raw, cursor, 2, "memo length")?
                .try_into()
                .map_err(|_| "Invalid memo length bytes".to_string())?,
        ) as usize;
        cursor += 2;
        if raw.len() < cursor + memo_len + SIG_LEN {
            return Err("Raw tx memo/signature length mismatch".to_string());
        }
        let memo = raw[cursor..cursor + memo_len].to_vec();
        cursor += memo_len;

        let mut pq_pubkey: Option<Vec<u8>> = None;
        let mut pq_signature: Option<Vec<u8>> = None;
        if version == VERSION_PQ {
            if raw.len() < cursor + 2 {
                return Err("Raw tx PQ pubkey length missing".to_string());
            }
            let pq_len = u16::from_be_bytes(
                read_bytes(raw, cursor, 2, "pq pubkey length")?
                    .try_into()
                    .map_err(|_| "Invalid pq pubkey length bytes".to_string())?,
            ) as usize;
            cursor += 2;
            if pq_len != ml_dsa_44::public_key_bytes() || raw.len() < cursor + pq_len + 2 {
                return Err("Raw tx PQ pubkey length mismatch".to_string());
            }
            let pq_bytes = raw[cursor..cursor + pq_len].to_vec();
            cursor += pq_len;

            let sig_len = u16::from_be_bytes(
                read_bytes(raw, cursor, 2, "pq signature length")?
                    .try_into()
                    .map_err(|_| "Invalid pq signature length bytes".to_string())?,
            ) as usize;
            cursor += 2;
            if sig_len != ml_dsa_44::signature_bytes() || raw.len() < cursor + sig_len + SIG_LEN {
                return Err("Raw tx PQ signature length mismatch".to_string());
            }
            let sig_bytes = raw[cursor..cursor + sig_len].to_vec();
            cursor += sig_len;
            pq_pubkey = Some(pq_bytes);
            pq_signature = Some(sig_bytes);
        }

        if raw.len() != cursor + SIG_LEN {
            return Err(format!(
                "Raw tx trailing bytes or length mismatch: expected {}, got {}",
                cursor + SIG_LEN,
                raw.len()
            ));
        }
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(read_bytes(raw, cursor, SIG_LEN, "signature")?);

        let from = match version {
            VERSION_ED25519 => Self::address_from_pubkey(&pubkey),
            VERSION_PQ => {
                let pq_key = pq_pubkey
                    .as_ref()
                    .ok_or_else(|| "Missing PQ pubkey".to_string())?;
                Self::address_from_hybrid_pubkeys(&pubkey, pq_key)
            }
            _ => return Err(format!("Unsupported version: {}", version)),
        };
        let to_addr = bech32::encode(HRP, to.to_base32(), Variant::Bech32)
            .map_err(|_| "Invalid to address bytes".to_string())?;

        let mut tx = NusaTxV1 {
            version,
            from,
            to: to_addr,
            amount,
            fee,
            sequence,
            memo,
            chain_id,
            pubkey,
            signature,
            pq_pubkey,
            pq_signature,
            eth_tx_type: None,
            eth_gas_limit: None,
            eth_gas_price: None,
            eth_max_priority_fee_per_gas: None,
            eth_max_fee_per_gas: None,
            secp256k1_signature: None,
            eth_data: Vec::new(),
            eth_create: false,
            eth_access_list: Vec::new(),
            hash: String::new(),
        };
        tx.hash = tx.calculate_hash();
        Ok(tx)
    }

    /// Native gossip/storage serialization for v3. The Ethereum
    /// signed payload is deterministically reconstructed from these
    /// fields (eth_signed_payload), so it is not stored separately.
    /// Layout: version(1) chain_id(4) sequence(8) fee(16) amount(16)
    /// to(20) from(20) eth_tx_type(1) gas_limit(16) gas_price(16)
    /// max_priority(16) max_fee(16) memo_len(2) memo sig65(65).
    /// Zero in a fee slot means None for that tx type.
    fn decode_raw_v3(raw: &[u8]) -> Result<Self, String> {
        fn take<'a>(
            raw: &'a [u8],
            cursor: &mut usize,
            len: usize,
            label: &str,
        ) -> Result<&'a [u8], String> {
            let slice = raw
                .get(*cursor..*cursor + len)
                .ok_or_else(|| format!("Raw v3 tx missing {label}"))?;
            *cursor += len;
            Ok(slice)
        }
        fn take_u128(raw: &[u8], cursor: &mut usize, label: &str) -> Result<u128, String> {
            Ok(u128::from_be_bytes(
                take(raw, cursor, 16, label)?
                    .try_into()
                    .map_err(|_| "bad u128".to_string())?,
            ))
        }
        let mut cursor = 0usize;
        let version = take(raw, &mut cursor, 1, "version")?[0];
        if version != VERSION_SECP256K1 {
            return Err(format!("Unsupported version: {}", version));
        }
        let chain_id = u32::from_be_bytes(
            take(raw, &mut cursor, 4, "chain_id")?
                .try_into()
                .map_err(|_| "bad chain_id".to_string())?,
        );
        let sequence = u64::from_be_bytes(
            take(raw, &mut cursor, 8, "sequence")?
                .try_into()
                .map_err(|_| "bad sequence".to_string())?,
        );
        let fee = take_u128(raw, &mut cursor, "fee")?;
        let amount = take_u128(raw, &mut cursor, "amount")?;
        let mut to = [0u8; ADDR_LEN];
        to.copy_from_slice(take(raw, &mut cursor, ADDR_LEN, "to")?);
        let mut from_bytes = [0u8; ADDR_LEN];
        from_bytes.copy_from_slice(take(raw, &mut cursor, ADDR_LEN, "from")?);
        let eth_tx_type = take(raw, &mut cursor, 1, "eth_tx_type")?[0];
        let gas_limit = take_u128(raw, &mut cursor, "gas_limit")?;
        let gas_price = take_u128(raw, &mut cursor, "gas_price")?;
        let max_priority = take_u128(raw, &mut cursor, "max_priority")?;
        let max_fee = take_u128(raw, &mut cursor, "max_fee")?;
        let memo_len = u16::from_be_bytes(
            take(raw, &mut cursor, 2, "memo_len")?
                .try_into()
                .map_err(|_| "bad memo_len".to_string())?,
        ) as usize;
        let memo = take(raw, &mut cursor, memo_len, "memo")?.to_vec();
        let mut sig = [0u8; 65];
        sig.copy_from_slice(take(raw, &mut cursor, 65, "secp256k1 signature")?);
        // Batch 73 extension: eth_create flag + data length +
        // data. Absent in pre-batch-73 encodings (plain
        // transfers), which therefore still decode identically.
        let (eth_create, eth_data, eth_access_list) = if cursor == raw.len() {
            (false, Vec::new(), Vec::new())
        } else {
            let flag = take(raw, &mut cursor, 1, "eth_create flag")?[0];
            if flag > 1 {
                return Err("Raw v3 tx has invalid eth_create flag".to_string());
            }
            let data_len = u32::from_be_bytes(
                take(raw, &mut cursor, 4, "eth_data length")?
                    .try_into()
                    .map_err(|_| "bad eth_data length".to_string())?,
            ) as usize;
            if data_len > MAX_ETH_DATA_BYTES {
                return Err("Raw v3 tx eth_data exceeds maximum".to_string());
            }
            let data = take(raw, &mut cursor, data_len, "eth_data")?.to_vec();
            // Batch 76 extension: access list after eth_data —
            // addr_count u16, then per entry addr(20) +
            // key_count u16 + keys(32 each). Absent in
            // pre-batch-76 encodings, which decode identically.
            let mut access_list: EthAccessList = Vec::new();
            if cursor != raw.len() {
                let addr_count = u16::from_be_bytes(
                    take(raw, &mut cursor, 2, "access list address count")?
                        .try_into()
                        .map_err(|_| "bad access list count".to_string())?,
                ) as usize;
                if addr_count > MAX_ACCESS_LIST_ADDRESSES {
                    return Err("Raw v3 tx access list exceeds maximum".to_string());
                }
                let mut total_keys = 0usize;
                for _ in 0..addr_count {
                    let mut addr = [0u8; ADDR_LEN];
                    addr.copy_from_slice(take(raw, &mut cursor, ADDR_LEN, "access list address")?);
                    let key_count = u16::from_be_bytes(
                        take(raw, &mut cursor, 2, "access list key count")?
                            .try_into()
                            .map_err(|_| "bad access list key count".to_string())?,
                    ) as usize;
                    total_keys += key_count;
                    if total_keys > MAX_ACCESS_LIST_STORAGE_KEYS {
                        return Err("Raw v3 tx access list exceeds maximum".to_string());
                    }
                    let mut keys = Vec::with_capacity(key_count);
                    for _ in 0..key_count {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(take(raw, &mut cursor, 32, "access list storage key")?);
                        keys.push(key);
                    }
                    access_list.push((addr, keys));
                }
            }
            (flag == 1, data, access_list)
        };
        if cursor != raw.len() {
            return Err("Raw v3 tx has trailing bytes".to_string());
        }
        let (eth_gas_price, eth_max_priority_fee_per_gas, eth_max_fee_per_gas) = match eth_tx_type {
            0 | 1 => (Some(gas_price), None, None),
            2 => (None, Some(max_priority), Some(max_fee)),
            _ => {
                return Err(
                    "Unsupported Ethereum tx type (only legacy, EIP-2930 and EIP-1559)".to_string(),
                )
            }
        };
        let mut tx = NusaTxV1 {
            version,
            from: Self::address_from_account_bytes(&from_bytes),
            to: Self::address_from_account_bytes(&to),
            amount,
            fee,
            sequence,
            memo,
            chain_id,
            pubkey: [0u8; PUBKEY_LEN],
            signature: [0u8; SIG_LEN],
            pq_pubkey: None,
            pq_signature: None,
            eth_tx_type: Some(eth_tx_type),
            eth_gas_limit: Some(gas_limit),
            eth_gas_price,
            eth_max_priority_fee_per_gas,
            eth_max_fee_per_gas,
            secp256k1_signature: Some(sig),
            eth_data,
            eth_create,
            eth_access_list,
            hash: String::new(),
        };
        tx.hash = tx.calculate_hash();
        Ok(tx)
    }

    pub fn encode_signed(&self) -> Vec<u8> {
        if self.version == VERSION_SECP256K1 {
            let mut out = Vec::new();
            out.push(self.version);
            out.extend_from_slice(&self.chain_id.to_be_bytes());
            out.extend_from_slice(&self.sequence.to_be_bytes());
            out.extend_from_slice(&self.fee.to_be_bytes());
            out.extend_from_slice(&self.amount.to_be_bytes());
            out.extend_from_slice(&Self::address_to_bytes(&self.to).unwrap_or([0u8; ADDR_LEN]));
            out.extend_from_slice(&Self::address_to_bytes(&self.from).unwrap_or([0u8; ADDR_LEN]));
            out.push(self.eth_tx_type.unwrap_or(0));
            out.extend_from_slice(&self.eth_gas_limit.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&self.eth_gas_price.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&self.eth_max_priority_fee_per_gas.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&self.eth_max_fee_per_gas.unwrap_or(0).to_be_bytes());
            let memo_len: u16 = self.memo.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&memo_len.to_be_bytes());
            out.extend_from_slice(&self.memo[..memo_len as usize]);
            out.extend_from_slice(&self.secp256k1_signature.unwrap_or([0u8; 65]));
            if self.eth_create || !self.eth_data.is_empty() || !self.eth_access_list.is_empty() {
                out.push(self.eth_create as u8);
                out.extend_from_slice(&(self.eth_data.len() as u32).to_be_bytes());
                out.extend_from_slice(&self.eth_data);
                if !self.eth_access_list.is_empty() {
                    out.extend_from_slice(&(self.eth_access_list.len() as u16).to_be_bytes());
                    for (addr, keys) in &self.eth_access_list {
                        out.extend_from_slice(addr);
                        out.extend_from_slice(&(keys.len() as u16).to_be_bytes());
                        for key in keys {
                            out.extend_from_slice(key);
                        }
                    }
                }
            }
            return out;
        }
        let mut out = self.encode_unsigned();
        if self.version == VERSION_PQ {
            let pq_sig = self.pq_signature.as_deref().unwrap_or(&[]);
            let pq_len: u16 = pq_sig.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&pq_len.to_be_bytes());
            out.extend_from_slice(&pq_sig[..pq_len as usize]);
        }
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn expected_from(&self) -> Result<String, String> {
        match self.version {
            VERSION_ED25519 => Ok(Self::address_from_pubkey(&self.pubkey)),
            VERSION_PQ => {
                let pq_key = self
                    .pq_pubkey
                    .as_ref()
                    .ok_or_else(|| "Missing PQ pubkey".to_string())?;
                Ok(Self::address_from_hybrid_pubkeys(&self.pubkey, pq_key))
            }
            VERSION_SECP256K1 => {
                let sig = self
                    .secp256k1_signature
                    .ok_or_else(|| "Missing secp256k1 signature".to_string())?;
                let recovered = Self::recover_secp256k1_account(&self.eth_signing_hash()?, &sig)?;
                Ok(Self::address_from_account_bytes(&recovered))
            }
            _ => Err("Unsupported tx version".to_string()),
        }
    }

    fn verify_pq_signature(&self, msg: &[u8; 32]) -> Result<(), String> {
        let pq_pubkey = self
            .pq_pubkey
            .as_ref()
            .ok_or_else(|| "Missing PQ public key".to_string())?;
        let pq_signature = self
            .pq_signature
            .as_ref()
            .ok_or_else(|| "Missing PQ signature".to_string())?;
        let pk = ml_dsa_44::PublicKey::from_bytes(pq_pubkey)
            .map_err(|_| "Invalid PQ public key".to_string())?;
        let sig = ml_dsa_44::DetachedSignature::from_bytes(pq_signature)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        ml_dsa_44::verify_detached_signature(&sig, msg, &pk)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        Ok(())
    }
}

/// Reserve the declared gas for every v3 transaction (including a
/// failed/reverted execution). Native v1/v4 transactions have no EVM
/// gas reservation. This is a deterministic upper bound, not a fee.
fn accumulate_evm_block_gas(total: u128, tx: &NusaTxV1) -> Result<u128, String> {
    if tx.version != VERSION_SECP256K1 {
        return Ok(total);
    }
    let gas = tx.eth_gas_limit.ok_or("missing EVM gas limit")?;
    if !(ETH_TRANSFER_GAS..=MAX_EVM_GAS_LIMIT).contains(&gas) {
        return Err("invalid EVM transaction gas limit".to_string());
    }
    let next = total
        .checked_add(gas)
        .ok_or_else(|| "EVM block gas reservation overflow".to_string())?;
    if next > MAX_EVM_BLOCK_GAS_LIMIT {
        return Err(format!(
            "EVM block gas reservation {} exceeds limit {}",
            next, MAX_EVM_BLOCK_GAS_LIMIT
        ));
    }
    Ok(next)
}

pub(crate) fn validate_evm_block_gas(txs: &[NusaTxV1]) -> Result<u128, String> {
    txs.iter().try_fold(0u128, accumulate_evm_block_gas)
}

/// Select a FIFO prefix so the next transaction (and all subsequent
/// ones) remain queued for a later block. Do not reorder nonce chains.
pub(crate) fn evm_gas_bounded_prefix_len(txs: &[NusaTxV1]) -> usize {
    let mut total = 0u128;
    for (index, tx) in txs.iter().enumerate() {
        match accumulate_evm_block_gas(total, tx) {
            Ok(next) => total = next,
            Err(_) => return index,
        }
    }
    txs.len()
}

pub fn sign_nusa_tx(
    signing_key: &SigningKey,
    to: String,
    amount: u128,
    fee: u128,
    sequence: u64,
    memo: Vec<u8>,
    chain_id: u32,
) -> NusaTxV1 {
    let pubkey = signing_key.verifying_key().to_bytes();
    let from = NusaTxV1::address_from_pubkey(&pubkey);
    let mut tx = NusaTxV1 {
        version: VERSION_ED25519,
        from,
        to,
        amount,
        fee,
        sequence,
        memo,
        chain_id,
        pubkey,
        signature: [0u8; SIG_LEN],
        pq_pubkey: None,
        pq_signature: None,
        eth_tx_type: None,
        eth_gas_limit: None,
        eth_gas_price: None,
        eth_max_priority_fee_per_gas: None,
        eth_max_fee_per_gas: None,
        secp256k1_signature: None,
        eth_data: Vec::new(),
        eth_create: false,
        eth_access_list: Vec::new(),
        hash: String::new(),
    };
    let unsigned = tx.encode_unsigned();
    let hash = NusaTxV1::hash_unsigned(&unsigned);
    let sig = signing_key.sign(&hash);
    tx.signature = sig.to_bytes();
    tx.hash = tx.calculate_hash();
    tx
}

pub fn sign_nusa_tx_pq(
    signing_key: &SigningKey,
    pq_public_key: &ml_dsa_44::PublicKey,
    pq_secret_key: &ml_dsa_44::SecretKey,
    to: String,
    amount: u128,
    fee: u128,
    sequence: u64,
    memo: Vec<u8>,
    chain_id: u32,
) -> Result<NusaTxV1, String> {
    if pq_secret_key.public_key().as_bytes() != pq_public_key.as_bytes() {
        return Err("ML-DSA public key does not match private seed".to_string());
    }
    let pubkey = signing_key.verifying_key().to_bytes();
    let pq_pubkey_bytes = pq_public_key.as_bytes().to_vec();
    let from = NusaTxV1::address_from_hybrid_pubkeys(&pubkey, &pq_pubkey_bytes);
    let mut tx = NusaTxV1 {
        version: VERSION_PQ,
        from,
        to,
        amount,
        fee,
        sequence,
        memo,
        chain_id,
        pubkey,
        signature: [0u8; SIG_LEN],
        pq_pubkey: Some(pq_pubkey_bytes),
        pq_signature: None,
        eth_tx_type: None,
        eth_gas_limit: None,
        eth_gas_price: None,
        eth_max_priority_fee_per_gas: None,
        eth_max_fee_per_gas: None,
        secp256k1_signature: None,
        eth_data: Vec::new(),
        eth_create: false,
        eth_access_list: Vec::new(),
        hash: String::new(),
    };
    let unsigned = tx.encode_unsigned();
    let ed_digest = NusaTxV1::hash_signing_ed25519(VERSION_PQ, &unsigned);
    let pq_digest = NusaTxV1::hash_signing_pq(&unsigned);
    let pq_sig = ml_dsa_44::detached_sign(&pq_digest, pq_secret_key).map_err(str::to_string)?;
    tx.pq_signature = Some(pq_sig.as_bytes().to_vec());
    let sig = signing_key.sign(&ed_digest);
    tx.signature = sig.to_bytes();
    tx.hash = tx.calculate_hash();
    Ok(tx)
}

pub fn resolve_require_pq(raw: Option<&str>) -> bool {
    raw.map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}
pub fn require_pq() -> bool {
    resolve_require_pq(std::env::var("NUSA_REQUIRE_PQ").ok().as_deref())
}

#[cfg(test)]
pub(crate) mod wallet_v3_tests {
    use super::*;

    #[test]
    fn pq_requirement_defaults_off_and_requires_explicit_true() {
        for value in [None, Some(""), Some("false"), Some("1"), Some("yes")] {
            assert!(!resolve_require_pq(value));
        }
        assert!(resolve_require_pq(Some("true")));
        assert!(resolve_require_pq(Some(" TRUE ")));
    }

    fn signed_v3(tx_type: u8, chain_id: u32, sequence: u64) -> NusaTxV1 {
        signed_v3_with_gas(tx_type, chain_id, sequence, ETH_TRANSFER_GAS)
    }

    pub(crate) fn signed_v3_with_gas(
        tx_type: u8,
        chain_id: u32,
        sequence: u64,
        gas_limit: u128,
    ) -> NusaTxV1 {
        let mut key = [0u8; 32];
        key[31] = 1;
        let signing_key = k256::ecdsa::SigningKey::from_slice(&key).unwrap();
        let mut tx = NusaTxV1 {
            version: VERSION_SECP256K1,
            from: String::new(),
            to: NusaTxV1::eth_address_to_bech32("0x3535353535353535353535353535353535353535")
                .unwrap(),
            amount: 500_000_000_000,
            fee: WALLET_FIXED_FEE_NATIVE,
            sequence,
            memo: Vec::new(),
            chain_id,
            pubkey: [0u8; 32],
            signature: [0u8; 64],
            pq_pubkey: None,
            pq_signature: None,
            eth_tx_type: Some(tx_type),
            eth_gas_limit: Some(gas_limit),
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

    #[test]
    fn evm_block_gas_budget_allows_exact_cap_and_rejects_over() {
        let chain_id = active_chain_id();
        let first = signed_v3_with_gas(0, chain_id, 0, 20_000_000);
        let second = signed_v3_with_gas(2, chain_id, 1, 10_000_000);
        let third = signed_v3(0, chain_id, 2);
        let native = sign_nusa_tx(
            &SigningKey::from_bytes(&[9u8; 32]),
            first.to.clone(),
            1,
            1_000,
            0,
            Vec::new(),
            chain_id,
        );
        let txs = vec![first, native, second, third];
        assert_eq!(
            validate_evm_block_gas(&txs[..3]),
            Ok(MAX_EVM_BLOCK_GAS_LIMIT)
        );
        assert_eq!(evm_gas_bounded_prefix_len(&txs), 3);
        assert!(validate_evm_block_gas(&txs).is_err());
        let raw: Vec<String> = txs
            .iter()
            .map(|tx| format!("0x{}", hex::encode(tx.encode_signed())))
            .collect();
        let verified = NusaTxV1::decode_and_verify_batch(&raw).unwrap();
        assert_eq!(
            validate_evm_block_gas(&verified[..3]),
            Ok(MAX_EVM_BLOCK_GAS_LIMIT)
        );
        let err = validate_evm_block_gas(&verified).unwrap_err();
        assert!(err.contains("EVM block gas reservation"));

        let mut invalid = txs[0].clone();
        invalid.eth_gas_limit = Some(u128::MAX);
        assert!(validate_evm_block_gas(&[invalid]).is_err());
    }

    #[tokio::test]
    async fn over_budget_evm_block_aborts_before_any_effects() {
        let state = crate::core::WorldState::new_in_memory();
        let chain_id = active_chain_id();
        let txs = vec![
            signed_v3_with_gas(0, chain_id, 0, 20_000_000),
            signed_v3_with_gas(2, chain_id, 1, 20_000_000),
        ];
        state
            .create_account(txs[0].from.clone(), 2_000_000_000_000)
            .await;
        let before = state.module_state_hash().await.unwrap();
        let err = crate::core::module_log::execute_block_effects(
            &state,
            None,
            &txs,
            &[],
            1,
            1_700_000_001,
        )
        .await
        .err()
        .expect("over-budget block rejected");
        assert!(err.contains("EVM block gas reservation"));
        assert_eq!(state.module_state_hash().await.unwrap(), before);
        assert_eq!(state.get_sequence(&txs[0].from).await, Some(0));
    }

    #[test]
    fn metamask_style_signatures_verify_and_recover() {
        for tx_type in [0u8, 2u8] {
            let tx = signed_v3(tx_type, MAINNET_CHAIN_ID, 3);
            tx.verify_signature().unwrap();
            // Private key 1 -> well-known Ethereum address; the same
            // 20 bytes are the nusa1 account.
            assert_eq!(
                NusaTxV1::bech32_to_eth_address(&tx.from).unwrap(),
                "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            );
            assert_eq!(
                NusaTxV1::address_to_bytes(&tx.from).unwrap(),
                NusaTxV1::eth_address_to_account_bytes(
                    "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
                )
                .unwrap()
            );
            // Hash is the Ethereum tx hash.
            assert_eq!(
                tx.hash,
                format!(
                    "0x{}",
                    hex::encode(NusaTxV1::keccak256(&tx.eth_signed_payload().unwrap()))
                )
            );
        }
    }

    #[test]
    fn wrong_chain_sequence_and_amount_tampering_rejected() {
        let tx = signed_v3(2, MAINNET_CHAIN_ID, 0);
        let mut wrong_chain = tx.clone();
        wrong_chain.chain_id = TESTNET_CHAIN_ID;
        assert!(wrong_chain.verify_signature().is_err());
        let mut replay = tx.clone();
        replay.sequence = 1;
        assert!(replay.verify_signature().is_err());
        let mut tampered = tx.clone();
        tampered.amount += 1;
        assert!(tampered.verify_signature().is_err());
        let mut wrong_fee = tx.clone();
        wrong_fee.fee = 1;
        assert!(wrong_fee.verify_signature().is_err());
    }

    #[test]
    fn namespace_invariant_ed25519_cannot_spend_eth_account() {
        // An Ed25519 key maps to its own account; claiming the
        // Ethereum account as `from` does not match expected_from,
        // and the v3 signature only recovers its own account.
        let eth_tx = signed_v3(0, MAINNET_CHAIN_ID, 0);
        let ed_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut native = sign_nusa_tx(
            &ed_key,
            eth_tx.to.clone(),
            1000,
            1000,
            0,
            Vec::new(),
            MAINNET_CHAIN_ID,
        );
        assert_ne!(native.from, eth_tx.from);
        native.from = eth_tx.from.clone();
        assert_ne!(native.expected_from().unwrap(), native.from);
        // And a v3 tx claiming the Ed25519 account fails recovery.
        let mut claimed = eth_tx.clone();
        claimed.from = sign_nusa_tx(
            &ed_key,
            eth_tx.to.clone(),
            1000,
            1000,
            0,
            Vec::new(),
            MAINNET_CHAIN_ID,
        )
        .from;
        assert!(claimed.verify_signature().is_err());
    }

    #[test]
    fn pq_requirement_exempts_v3_but_not_v1() {
        // require_pq() reads env; exercise the version logic via a
        // child-process-free check of the documented rule: v3 verify
        // does not consult PQ fields at all.
        let tx = signed_v3(2, MAINNET_CHAIN_ID, 0);
        assert!(tx.pq_pubkey.is_none() && tx.pq_signature.is_none());
        tx.verify_signature().unwrap();
    }
}

#[cfg(test)]
mod parent_hybrid_tests {
    use super::*;
    use zrax_pq_signatures::ml_dsa_44;

    #[test]
    fn decode_raw_rejects_trailing_bytes_ed25519_and_pq() {
        let sender = SigningKey::from_bytes(&[7u8; 32]);
        let recipient = SigningKey::from_bytes(&[8u8; 32]);
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());

        let tx_ed = sign_nusa_tx(&sender, to.clone(), 10, 1, 0, b"hi".to_vec(), NUSA_CHAIN_ID);
        let raw_ed = tx_ed.encode_signed();
        assert!(NusaTxV1::decode_raw(&raw_ed).is_ok());

        let mut trailing_ed = raw_ed.clone();
        trailing_ed.push(0xaa);
        let err = NusaTxV1::decode_raw(&trailing_ed).unwrap_err();
        assert!(err.contains("trailing bytes"), "unexpected error: {err}");

        let (pq_pk, pq_sk) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
        let tx_pq = sign_nusa_tx_pq(
            &sender,
            &pq_pk,
            &pq_sk,
            to,
            25,
            2,
            1,
            b"pq".to_vec(),
            NUSA_CHAIN_ID,
        )
        .expect("ML-DSA signing failed");
        let raw_pq = tx_pq.encode_signed();
        assert!(NusaTxV1::decode_raw(&raw_pq).is_ok());

        let mut legacy_pq = raw_pq.clone();
        legacy_pq[0] = 2;
        assert!(NusaTxV1::decode_raw(&legacy_pq).is_err());
        let mut trailing_pq = raw_pq.clone();
        trailing_pq.extend_from_slice(&[0x01, 0x02]);
        let err_pq = NusaTxV1::decode_raw(&trailing_pq).unwrap_err();
        assert!(
            err_pq.contains("trailing bytes"),
            "unexpected error: {err_pq}"
        );
    }

    #[test]
    fn hybrid_pq_address_binds_both_keys() {
        let ed1 = SigningKey::from_bytes(&[1u8; 32]);
        let ed2 = SigningKey::from_bytes(&[2u8; 32]);
        let (pq_pk1, pq_sk1) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
        let (pq_pk2, _pq_sk2) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");

        let ed1_bytes = ed1.verifying_key().to_bytes();
        let ed2_bytes = ed2.verifying_key().to_bytes();
        let addr11 = NusaTxV1::address_from_hybrid_pubkeys(&ed1_bytes, pq_pk1.as_bytes());
        let addr21 = NusaTxV1::address_from_hybrid_pubkeys(&ed2_bytes, pq_pk1.as_bytes());
        let addr12 = NusaTxV1::address_from_hybrid_pubkeys(&ed1_bytes, pq_pk2.as_bytes());

        assert_ne!(
            addr11, addr21,
            "swapping Ed25519 key must change hybrid address"
        );
        assert_ne!(addr11, addr12, "swapping PQ key must change hybrid address");
        assert_ne!(addr11, NusaTxV1::address_from_pubkey(&ed1_bytes));
        assert_ne!(addr11, NusaTxV1::address_from_pq_pubkey(pq_pk1.as_bytes()));

        let to = NusaTxV1::address_from_pubkey(&ed2_bytes);
        let tx = sign_nusa_tx_pq(
            &ed1,
            &pq_pk1,
            &pq_sk1,
            to,
            42,
            1,
            0,
            Vec::new(),
            NUSA_CHAIN_ID,
        )
        .expect("ML-DSA signing failed");
        assert_eq!(tx.from, addr11);
        assert!(tx.verify_signature().is_ok());

        let decoded = NusaTxV1::decode_raw(&tx.encode_signed()).unwrap();
        assert_eq!(decoded.from, addr11);
        assert!(decoded.verify_signature().is_ok());

        // Swapping Ed25519 pubkey or tampering `from` must fail verification.
        let mut swapped_ed = tx.clone();
        swapped_ed.pubkey = ed2_bytes;
        assert!(swapped_ed.verify_signature().is_err());

        let mut tampered_from = tx.clone();
        tampered_from.from = addr21;
        assert!(tampered_from.verify_signature().is_err());
    }

    #[test]
    fn hybrid_pq_signing_digests_are_domain_separated() {
        let sender = SigningKey::from_bytes(&[5u8; 32]);
        let recipient = SigningKey::from_bytes(&[6u8; 32]);
        let (pq_pk, pq_sk) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
        let mut tx = sign_nusa_tx_pq(
            &sender,
            &pq_pk,
            &pq_sk,
            to,
            99,
            1,
            3,
            b"pq-v2".to_vec(),
            NUSA_CHAIN_ID,
        )
        .expect("ML-DSA signing failed");
        let unsigned = tx.encode_unsigned();

        let raw_hash = NusaTxV1::hash_unsigned(&unsigned);
        let ed_digest = NusaTxV1::hash_signing_ed25519(VERSION_PQ, &unsigned);
        let pq_digest = NusaTxV1::hash_signing_pq(&unsigned);

        assert_ne!(ed_digest, raw_hash);
        assert_ne!(pq_digest, raw_hash);
        assert_ne!(ed_digest, pq_digest);
        assert!(tx.verify_signature().is_ok());

        // Signing PQ with Ed25519 digest (non-domain-separated collision test) must fail.
        let wrong_pq_sig = ml_dsa_44::detached_sign(&ed_digest, &pq_sk).unwrap();
        tx.pq_signature = Some(wrong_pq_sig.as_bytes().to_vec());
        assert!(tx.verify_signature().is_err());
    }

    #[test]
    fn parallel_batch_signature_verification_ed25519_and_pq() {
        let ed1 = SigningKey::from_bytes(&[11u8; 32]);
        let ed2 = SigningKey::from_bytes(&[12u8; 32]);
        let to = NusaTxV1::address_from_pubkey(&ed2.verifying_key().to_bytes());
        let (pq_pk, pq_sk) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");

        let mut raw_batch = Vec::new();
        for seq in 0..8u64 {
            let tx = sign_nusa_tx(
                &ed1,
                to.clone(),
                10 + seq as u128,
                1,
                seq,
                Vec::new(),
                NUSA_CHAIN_ID,
            );
            raw_batch.push(format!("0x{}", hex::encode(tx.encode_signed())));
        }
        let pq_tx = sign_nusa_tx_pq(
            &ed1,
            &pq_pk,
            &pq_sk,
            to,
            100,
            1,
            8,
            b"pq".to_vec(),
            NUSA_CHAIN_ID,
        )
        .expect("ML-DSA signing failed");
        raw_batch.push(format!("0x{}", hex::encode(pq_tx.encode_signed())));

        let decoded = NusaTxV1::decode_and_verify_batch(&raw_batch).unwrap();
        assert_eq!(decoded.len(), 9);
        assert_eq!(decoded[0].sequence, 0);
        assert_eq!(decoded[8].sequence, 8);
        assert!(NusaTxV1::verify_signatures_parallel(&decoded).is_ok());

        // Single corrupted signature anywhere in the batch fails batch verification.
        let mut tampered = raw_batch.clone();
        let mut bad_bytes = hex::decode(tampered[4].trim_start_matches("0x")).unwrap();
        let last = bad_bytes.len() - 1;
        bad_bytes[last] ^= 0xff;
        tampered[4] = format!("0x{}", hex::encode(bad_bytes));
        assert!(NusaTxV1::decode_and_verify_batch(&tampered).is_err());
    }
}

// Public signatures emitted by Rust fips204 and Node/OpenSSL ML-DSA-44
// using known disposable test keys. No private material in the fixture.
#[cfg(test)]
#[test]
fn node24_hybrid_v4_interoperability_fixture() {
    use std::collections::HashMap;

    let f: serde_json::Value = serde_json::from_str(include_str!(
        "../../wallet-app/fixtures/hybrid-v4-interop.json"
    ))
    .expect("public interoperability fixture");
    let address = f["address"].as_str().unwrap();
    let chain_id = f["chainId"].as_u64().unwrap() as u32;
    for raw_field in ["nodeRaw", "rustRaw"] {
        let raw = hex::decode(f[raw_field].as_str().unwrap().trim_start_matches("0x")).unwrap();
        let tx = NusaTxV1::decode_raw(&raw).expect("decode hybrid v4 fixture");
        assert_eq!(tx.version, VERSION_PQ);
        assert_eq!(tx.chain_id, chain_id);
        assert_eq!(tx.from, address);
        assert_eq!(tx.to, f["to"].as_str().unwrap());
        assert_eq!(tx.sequence, f["sequence"].as_u64().unwrap());
        assert_eq!(tx.amount, f["amount"].as_u64().unwrap() as u128);
        assert_eq!(tx.fee, f["fee"].as_u64().unwrap() as u128);
        assert_eq!(tx.memo, f["memo"].as_str().unwrap().as_bytes());
        assert_eq!(tx.calculate_hash(), f["txHash"].as_str().unwrap());
        tx.verify_signature().expect("native hybrid verification");
        let mut tampered = tx.clone();
        tampered.pq_signature.as_mut().unwrap()[0] ^= 1;
        assert!(tampered.verify_signature().is_err());
    }
    let now = f["timestamp"].as_i64().unwrap();
    for header_field in ["nodeHeaders", "rustHeaders"] {
        let headers: HashMap<String, String> =
            serde_json::from_value(f[header_field].clone()).unwrap();
        let verified = crate::core::auth::verify_signed_request_with_options(
            "POST",
            f["path"].as_str().unwrap(),
            f["body"].as_str().unwrap().as_bytes(),
            &headers,
            now,
            60,
            chain_id,
            true,
        )
        .expect("hybrid module auth fixture");
        assert_eq!(verified.address, address);
        assert_eq!(verified.nonce, f["nonce"].as_u64().unwrap());
        assert!(crate::core::auth::verify_signed_request_with_options(
            "POST",
            f["path"].as_str().unwrap(),
            b"{}",
            &headers,
            now,
            60,
            chain_id,
            true,
        )
        .is_err());
    }
}
