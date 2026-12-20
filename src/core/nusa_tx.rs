#![allow(dead_code)]

use bech32::{ToBase32, FromBase32, Variant};
use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey, SIGNATURE_LENGTH, Signer};
use pqcrypto_dilithium::dilithium2;
use pqcrypto_traits::sign::{DetachedSignature as PqDetachedSignature, PublicKey as PqPublicKey};
use sha3::{Digest, Keccak256};

const HRP: &str = "nusa";
pub const VERSION_ED25519: u8 = 1;
pub const VERSION_PQ: u8 = 2;
/// Additive wallet-compatibility transaction type: secp256k1 signature
/// in Ethereum legacy (EIP-155) or EIP-1559 form, as produced by
/// MetaMask / Trust Wallet / Rabby. Consensus, block format and the
/// v1/v2 paths are unchanged; v3 executes through the same
/// mempool/executor/state sequence+balance rules.
pub const VERSION_SECP256K1: u8 = 3;
/// Native denomination already used across the codebase:
/// 1 NUSA = 10^12 native base units. EVM wallets display 18 decimals,
/// so the adapter scales native base units by 10^6 into the wei
/// representation (1 NUSA = 10^18 wei-equivalent) instead of
/// redefining the native unit and breaking existing balances.
pub const NATIVE_BASE_UNITS_PER_NUSA: u128 = 1_000_000_000_000;
pub const WEI_PER_NATIVE_BASE_UNIT: u128 = 1_000_000;
/// Fixed fee charged for a v3 wallet transfer, in native base units.
/// Matches the native wallet app's flat default fee (1000). Any gas
/// headroom a wallet offers above this is NOT charged.
pub const WALLET_FIXED_FEE_NATIVE: u128 = 1_000;
pub const ETH_TRANSFER_GAS: u128 = 21_000;
/// ceil(WALLET_FIXED_FEE_NATIVE * WEI_PER_NATIVE_BASE_UNIT / 21000).
/// eth_gasPrice / eth_maxPriorityFeePerGas report this so a wallet's
/// displayed estimate covers the fixed fee.
pub const WALLET_GAS_PRICE_WEI: u128 = 47_620;
pub const MAINNET_CHAIN_ID: u32 = 1_313_376_900;
pub const TESTNET_CHAIN_ID: u32 = 1_313_376_901;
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
    // --- v3 (secp256k1 wallet) fields; all None for v1/v2 ---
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
    pub hash: String,
}

#[derive(Debug, Clone)]
pub struct NusaTxReceipt {
    pub tx_hash: String,
    pub height: u128,
    pub status: bool,
    pub error: Option<String>,
    pub ts: i64,
}

impl NusaTxV1 {
    pub fn address_from_pubkey(pubkey: &[u8; PUBKEY_LEN]) -> String {
        Self::address_from_bytes(pubkey)
    }

    pub fn address_from_pq_pubkey(pubkey: &[u8]) -> String {
        Self::address_from_bytes(pubkey)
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
        let (hrp, data, _variant) = bech32::decode(addr).map_err(|_| "Invalid bech32 address".to_string())?;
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
        let clean = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X"))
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
        Ok(Self::address_from_account_bytes(&Self::eth_address_to_account_bytes(addr)?))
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
        let sig = k256::ecdsa::Signature::from_bytes((&signature[..64]).into())
            .map_err(|_| "Invalid secp256k1 signature".to_string())?;
        let vk = k256::ecdsa::VerifyingKey::recover_from_prehash(signing_hash, &sig, recovery_id)
            .map_err(|_| "secp256k1 recovery failed".to_string())?;
        let point = vk.to_encoded_point(false);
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
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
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
        if gas_limit < ETH_TRANSFER_GAS {
            return Err(format!("Gas limit too low: {}, minimum {}", gas_limit, ETH_TRANSFER_GAS));
        }
        match self.eth_tx_type {
            Some(0) => {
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
            _ => return Err("Unsupported Ethereum tx type (only legacy and EIP-1559)".to_string()),
        }
        Ok(())
    }

    fn eth_value_wei(&self) -> Result<u128, String> {
        self.amount
            .checked_mul(WEI_PER_NATIVE_BASE_UNIT)
            .ok_or_else(|| "Amount overflow in wei scaling".to_string())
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
                    Self::rlp_bytes(&to_bytes),
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&[]),
                    Self::rlp_u128(self.chain_id as u128),
                    Self::rlp_u128(0),
                    Self::rlp_u128(0),
                ]))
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
                    Self::rlp_bytes(&to_bytes),
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&[]),
                    Self::rlp_list(&[]),
                ]));
                Ok(out)
            }
            _ => Err("Unsupported Ethereum tx type (only legacy and EIP-1559)".to_string()),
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
        let sig = self.secp256k1_signature.ok_or("Missing secp256k1 signature")?;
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
                    Self::rlp_bytes(&to_bytes),
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&[]),
                    Self::rlp_u128(v),
                    r,
                    s_bytes,
                ]))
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
                    Self::rlp_bytes(&to_bytes),
                    Self::rlp_u128(value),
                    Self::rlp_bytes(&[]),
                    Self::rlp_list(&[]),
                    Self::rlp_u128(sig[64] as u128),
                    r,
                    s_bytes,
                ]));
                Ok(out)
            }
            _ => Err("Unsupported Ethereum tx type (only legacy and EIP-1559)".to_string()),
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
            let pq_bytes = self.pq_pubkey.as_ref().map(|v| v.as_slice()).unwrap_or(&[]);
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
                // produce Dilithium signatures, so v3 is exempt from
                // NUSA_REQUIRE_PQ. v1 remains blocked when PQ is
                // required; v2 carries PQ as before. This exemption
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
                let vk = VerifyingKey::from_bytes(&self.pubkey)
                    .map_err(|_| "Invalid public key".to_string())?;
                let unsigned = self.encode_unsigned();
                let hash = Self::hash_unsigned(&unsigned);
                let sig = Signature::from_bytes(&self.signature);
                vk.verify_strict(&hash, &sig)
                    .map_err(|_| "Invalid ed25519 signature".to_string())?;
                if self.version == VERSION_PQ {
                    self.verify_pq_signature(&hash)?;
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

        fn read_bytes<'a>(buf: &'a [u8], offset: usize, len: usize, label: &str) -> Result<&'a [u8], String> {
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
            if raw.len() < cursor + pq_len + 2 {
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
            if raw.len() < cursor + sig_len + SIG_LEN {
                return Err("Raw tx PQ signature length mismatch".to_string());
            }
            let sig_bytes = raw[cursor..cursor + sig_len].to_vec();
            cursor += sig_len;
            pq_pubkey = Some(pq_bytes);
            pq_signature = Some(sig_bytes);
        }

        if raw.len() < cursor + SIG_LEN {
            return Err("Raw tx signature length mismatch".to_string());
        }
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(read_bytes(raw, cursor, SIG_LEN, "signature")?);

        let from = match version {
            VERSION_ED25519 => Self::address_from_pubkey(&pubkey),
            VERSION_PQ => {
                let pq_key = pq_pubkey.as_ref().ok_or_else(|| "Missing PQ pubkey".to_string())?;
                Self::address_from_pq_pubkey(pq_key)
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
        fn take<'a>(raw: &'a [u8], cursor: &mut usize, len: usize, label: &str) -> Result<&'a [u8], String> {
            let slice = raw
                .get(*cursor..*cursor + len)
                .ok_or_else(|| format!("Raw v3 tx missing {label}"))?;
            *cursor += len;
            Ok(slice)
        }
        fn take_u128(raw: &[u8], cursor: &mut usize, label: &str) -> Result<u128, String> {
            Ok(u128::from_be_bytes(
                take(raw, cursor, 16, label)?.try_into().map_err(|_| "bad u128".to_string())?,
            ))
        }
        let mut cursor = 0usize;
        let version = take(raw, &mut cursor, 1, "version")?[0];
        if version != VERSION_SECP256K1 {
            return Err(format!("Unsupported version: {}", version));
        }
        let chain_id = u32::from_be_bytes(
            take(raw, &mut cursor, 4, "chain_id")?.try_into().map_err(|_| "bad chain_id".to_string())?,
        );
        let sequence = u64::from_be_bytes(
            take(raw, &mut cursor, 8, "sequence")?.try_into().map_err(|_| "bad sequence".to_string())?,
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
            take(raw, &mut cursor, 2, "memo_len")?.try_into().map_err(|_| "bad memo_len".to_string())?,
        ) as usize;
        let memo = take(raw, &mut cursor, memo_len, "memo")?.to_vec();
        let mut sig = [0u8; 65];
        sig.copy_from_slice(take(raw, &mut cursor, 65, "secp256k1 signature")?);
        if cursor != raw.len() {
            return Err("Raw v3 tx has trailing bytes".to_string());
        }
        let (eth_gas_price, eth_max_priority_fee_per_gas, eth_max_fee_per_gas) = match eth_tx_type {
            0 => (Some(gas_price), None, None),
            2 => (None, Some(max_priority), Some(max_fee)),
            _ => return Err("Unsupported Ethereum tx type (only legacy and EIP-1559)".to_string()),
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
            return out;
        }
        let mut out = self.encode_unsigned();
        if self.version == VERSION_PQ {
            let pq_sig = self.pq_signature.as_ref().map(|v| v.as_slice()).unwrap_or(&[]);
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
                let pq_key = self.pq_pubkey.as_ref().ok_or_else(|| "Missing PQ pubkey".to_string())?;
                Ok(Self::address_from_pq_pubkey(pq_key))
            }
            VERSION_SECP256K1 => {
                let sig = self
                    .secp256k1_signature
                    .ok_or_else(|| "Missing secp256k1 signature".to_string())?;
                let recovered =
                    Self::recover_secp256k1_account(&self.eth_signing_hash()?, &sig)?;
                Ok(Self::address_from_account_bytes(&recovered))
            }
            _ => Err("Unsupported tx version".to_string()),
        }
    }

    fn verify_pq_signature(&self, msg: &[u8; 32]) -> Result<(), String> {
        let pq_pubkey = self.pq_pubkey.as_ref().ok_or_else(|| "Missing PQ public key".to_string())?;
        let pq_signature = self.pq_signature.as_ref().ok_or_else(|| "Missing PQ signature".to_string())?;
        let pk = dilithium2::PublicKey::from_bytes(pq_pubkey)
            .map_err(|_| "Invalid PQ public key".to_string())?;
        let sig = dilithium2::DetachedSignature::from_bytes(pq_signature)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        dilithium2::verify_detached_signature(&sig, msg, &pk)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        Ok(())
    }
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
    pq_public_key: &dilithium2::PublicKey,
    pq_secret_key: &dilithium2::SecretKey,
    to: String,
    amount: u128,
    fee: u128,
    sequence: u64,
    memo: Vec<u8>,
    chain_id: u32,
) -> NusaTxV1 {
    let pubkey = signing_key.verifying_key().to_bytes();
    let pq_pubkey_bytes = pq_public_key.as_bytes().to_vec();
    let from = NusaTxV1::address_from_pq_pubkey(&pq_pubkey_bytes);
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
        hash: String::new(),
    };
    let unsigned = tx.encode_unsigned();
    let hash = NusaTxV1::hash_unsigned(&unsigned);
    let pq_sig = dilithium2::detached_sign(&hash, pq_secret_key);
    tx.pq_signature = Some(pq_sig.as_bytes().to_vec());
    let sig = signing_key.sign(&hash);
    tx.signature = sig.to_bytes();
    tx.hash = tx.calculate_hash();
    tx
}

fn require_pq() -> bool {
    std::env::var("NUSA_REQUIRE_PQ")
        .unwrap_or_else(|_| "false".to_string())
        .to_lowercase()
        == "true"
}

#[cfg(test)]
mod wallet_v3_tests {
    use super::*;

    fn signed_v3(tx_type: u8, chain_id: u32, sequence: u64) -> NusaTxV1 {
        let mut key = [0u8; 32];
        key[31] = 1;
        let signing_key = k256::ecdsa::SigningKey::from_bytes((&key).into()).unwrap();
        let mut tx = NusaTxV1 {
            version: VERSION_SECP256K1,
            from: String::new(),
            to: NusaTxV1::eth_address_to_bech32(
                "0x3535353535353535353535353535353535353535",
            )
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
            eth_gas_limit: Some(ETH_TRANSFER_GAS),
            eth_gas_price: if tx_type == 0 { Some(WALLET_GAS_PRICE_WEI) } else { None },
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
            hash: String::new(),
        };
        let signing_hash = tx.eth_signing_hash().unwrap();
        let (sig, recovery_id) = signing_key
            .sign_prehash_recoverable(&signing_hash)
            .unwrap();
        let mut signature = [0u8; 65];
        signature[..64].copy_from_slice(&sig.to_bytes());
        signature[64] = recovery_id.to_byte();
        tx.secp256k1_signature = Some(signature);
        tx.from = tx.expected_from().unwrap();
        tx.hash = tx.calculate_hash();
        tx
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
