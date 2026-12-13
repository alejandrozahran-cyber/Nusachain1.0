#![allow(dead_code)]

use bech32::{ToBase32, FromBase32, Variant};
use blake3::Hasher as Blake3Hasher;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey, SIGNATURE_LENGTH, Signer};
use pqcrypto_dilithium::dilithium2;
use pqcrypto_traits::sign::{DetachedSignature as PqDetachedSignature, PublicKey as PqPublicKey};
use rayon::prelude::*;

const HRP: &str = "nusa";
const VERSION_ED25519: u8 = 1;
const VERSION_PQ: u8 = 2;
const ADDR_LEN: usize = 20;
const PUBKEY_LEN: usize = 32;
const SIG_LEN: usize = SIGNATURE_LENGTH;
pub const NUSA_CHAIN_ID: u32 = 1_313_376_900;

pub fn active_chain_id() -> u32 {
    active_chain_id_from(std::env::var("NUSA_CHAIN_ID").ok().as_deref())
}

pub fn active_chain_id_from(raw: Option<&str>) -> u32 {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(NUSA_CHAIN_ID)
}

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

    pub fn address_from_pubkey(pubkey: &[u8; PUBKEY_LEN]) -> String {
        Self::address_from_bytes(pubkey)
    }

    pub fn address_from_pq_pubkey(pubkey: &[u8]) -> String {
        Self::address_from_bytes(pubkey)
    }

    /// Hybrid v2 address commitment binding both Ed25519 and PQ public keys:
    /// `bech32("nusa", blake3("nusa-addr:v2" || ed25519_pubkey || pq_pubkey)[0..20])`.
    pub fn address_from_hybrid_pubkeys(
        ed25519_pubkey: &[u8; PUBKEY_LEN],
        pq_pubkey: &[u8],
    ) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"nusa-addr:v2");
        hasher.update(ed25519_pubkey);
        hasher.update(pq_pubkey);
        let hash = hasher.finalize();
        let addr = &hash.as_bytes()[0..ADDR_LEN];
        bech32::encode(HRP, addr.to_base32(), Variant::Bech32)
            .unwrap_or_else(|_| "nusa1invalid".to_string())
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

    pub fn hash_unsigned(unsigned: &[u8]) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.update(unsigned);
        *hasher.finalize().as_bytes()
    }

    /// Domain-separated digest signed by Ed25519.
    ///
    /// v1 keeps `blake3(unsigned)` for wire compatibility with legacy wallets,
    /// while v2 (`VERSION_PQ`) isolates the Ed25519 digest from the PQ digest.
    pub fn hash_signing_ed25519(version: u8, unsigned: &[u8]) -> [u8; 32] {
        if version >= VERSION_PQ {
            let mut hasher = Blake3Hasher::new();
            hasher.update(b"nusa-tx-ed25519:v2");
            hasher.update(unsigned);
            *hasher.finalize().as_bytes()
        } else {
            Self::hash_unsigned(unsigned)
        }
    }

    /// Domain-separated digest signed by Dilithium2/ML-DSA on hybrid v2 payloads.
    pub fn hash_signing_pq(unsigned: &[u8]) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.update(b"nusa-tx-pq:v2");
        hasher.update(unsigned);
        *hasher.finalize().as_bytes()
    }

    /// Verify a detached Dilithium2 signature over an arbitrary message slice.
    pub fn verify_pq_detached(msg: &[u8], pq_pubkey: &[u8], pq_sig: &[u8]) -> Result<(), String> {
        let pk = dilithium2::PublicKey::from_bytes(pq_pubkey)
            .map_err(|_| "Invalid PQ public key".to_string())?;
        let sig = dilithium2::DetachedSignature::from_bytes(pq_sig)
            .map_err(|_| "Invalid PQ signature".to_string())?;
        dilithium2::verify_detached_signature(&sig, msg, &pk)
            .map_err(|_| "Invalid PQ signature".to_string())
    }

    /// Decode and verify a batch of hex-encoded signed transactions (Ed25519 + Dilithium2 PQC
    /// plus `chain_id` validation) in parallel across CPU cores while preserving order.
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

    /// Verify signatures and `chain_id` of decoded transactions in parallel via `rayon`.
    pub fn verify_signatures_parallel(txs: &[Self]) -> Result<(), String> {
        txs.par_iter().try_for_each(|tx| {
            tx.validate_chain_id()?;
            tx.verify_signature()
        })
    }

    pub fn encode_unsigned(&self) -> Vec<u8> {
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
        if self.version >= VERSION_PQ {
            let pq_bytes = self.pq_pubkey.as_ref().map(|v| v.as_slice()).unwrap_or(&[]);
            let pq_len: u16 = pq_bytes.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&pq_len.to_be_bytes());
            out.extend_from_slice(&pq_bytes[..pq_len as usize]);
        }
        out
    }

    pub fn calculate_hash(&self) -> String {
        let unsigned = self.encode_unsigned();
        let hash = Self::hash_unsigned(&unsigned);
        format!("0x{}", hex::encode(hash))
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        if require_pq() && self.version < VERSION_PQ {
            return Err("PQ signature required".to_string());
        }
        let expected_from = self.expected_from()?;
        if expected_from != self.from {
            return Err("Sender address does not match public key(s)".to_string());
        }
        let vk = VerifyingKey::from_bytes(&self.pubkey).map_err(|_| "Invalid public key".to_string())?;
        let unsigned = self.encode_unsigned();
        let ed_digest = Self::hash_signing_ed25519(self.version, &unsigned);
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&ed_digest, &sig).map_err(|_| "Invalid ed25519 signature".to_string())?;
        if self.version >= VERSION_PQ {
            let pq_digest = Self::hash_signing_pq(&unsigned);
            self.verify_pq_signature(&pq_digest)?;
        }
        Ok(())
    }

    pub fn decode_raw(raw: &[u8]) -> Result<Self, String> {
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
        if version >= VERSION_PQ {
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
                let pq_key = pq_pubkey.as_ref().ok_or_else(|| "Missing PQ pubkey".to_string())?;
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
            hash: String::new(),
        };
        tx.hash = tx.calculate_hash();
        Ok(tx)
    }

    pub fn encode_signed(&self) -> Vec<u8> {
        let mut out = self.encode_unsigned();
        if self.version >= VERSION_PQ {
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
                Ok(Self::address_from_hybrid_pubkeys(&self.pubkey, pq_key))
            }
            _ => Err("Unsupported tx version".to_string()),
        }
    }

    fn verify_pq_signature(&self, msg: &[u8; 32]) -> Result<(), String> {
        let pq_pubkey = self.pq_pubkey.as_ref().ok_or_else(|| "Missing PQ public key".to_string())?;
        let pq_signature = self.pq_signature.as_ref().ok_or_else(|| "Missing PQ signature".to_string())?;
        Self::verify_pq_detached(msg, pq_pubkey, pq_signature)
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
        hash: String::new(),
    };
    let unsigned = tx.encode_unsigned();
    let ed_digest = NusaTxV1::hash_signing_ed25519(VERSION_PQ, &unsigned);
    let pq_digest = NusaTxV1::hash_signing_pq(&unsigned);
    let pq_sig = dilithium2::detached_sign(&pq_digest, pq_secret_key);
    tx.pq_signature = Some(pq_sig.as_bytes().to_vec());
    let sig = signing_key.sign(&ed_digest);
    tx.signature = sig.to_bytes();
    tx.hash = tx.calculate_hash();
    tx
}

pub fn require_pq() -> bool {
    std::env::var("NUSA_REQUIRE_PQ")
        .unwrap_or_else(|_| "false".to_string())
        .to_lowercase()
        == "true"
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqcrypto_dilithium::dilithium2;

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

        let (pq_pk, pq_sk) = dilithium2::keypair();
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
        );
        let raw_pq = tx_pq.encode_signed();
        assert!(NusaTxV1::decode_raw(&raw_pq).is_ok());

        let mut trailing_pq = raw_pq.clone();
        trailing_pq.extend_from_slice(&[0x01, 0x02]);
        let err_pq = NusaTxV1::decode_raw(&trailing_pq).unwrap_err();
        assert!(err_pq.contains("trailing bytes"), "unexpected error: {err_pq}");
    }

    #[test]
    fn hybrid_pq_address_binds_both_keys() {
        let ed1 = SigningKey::from_bytes(&[1u8; 32]);
        let ed2 = SigningKey::from_bytes(&[2u8; 32]);
        let (pq_pk1, pq_sk1) = dilithium2::keypair();
        let (pq_pk2, _pq_sk2) = dilithium2::keypair();

        let ed1_bytes = ed1.verifying_key().to_bytes();
        let ed2_bytes = ed2.verifying_key().to_bytes();
        let addr11 = NusaTxV1::address_from_hybrid_pubkeys(&ed1_bytes, pq_pk1.as_bytes());
        let addr21 = NusaTxV1::address_from_hybrid_pubkeys(&ed2_bytes, pq_pk1.as_bytes());
        let addr12 = NusaTxV1::address_from_hybrid_pubkeys(&ed1_bytes, pq_pk2.as_bytes());

        assert_ne!(addr11, addr21, "swapping Ed25519 key must change hybrid address");
        assert_ne!(addr11, addr12, "swapping PQ key must change hybrid address");
        assert_ne!(addr11, NusaTxV1::address_from_pubkey(&ed1_bytes));
        assert_ne!(addr11, NusaTxV1::address_from_pq_pubkey(pq_pk1.as_bytes()));

        let to = NusaTxV1::address_from_pubkey(&ed2_bytes);
        let tx = sign_nusa_tx_pq(&ed1, &pq_pk1, &pq_sk1, to, 42, 1, 0, Vec::new(), NUSA_CHAIN_ID);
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
        let (pq_pk, pq_sk) = dilithium2::keypair();
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
        let mut tx = sign_nusa_tx_pq(&sender, &pq_pk, &pq_sk, to, 99, 1, 3, b"pq-v2".to_vec(), NUSA_CHAIN_ID);
        let unsigned = tx.encode_unsigned();

        let raw_hash = NusaTxV1::hash_unsigned(&unsigned);
        let ed_digest = NusaTxV1::hash_signing_ed25519(VERSION_PQ, &unsigned);
        let pq_digest = NusaTxV1::hash_signing_pq(&unsigned);

        assert_ne!(ed_digest, raw_hash);
        assert_ne!(pq_digest, raw_hash);
        assert_ne!(ed_digest, pq_digest);
        assert!(tx.verify_signature().is_ok());

        // Signing PQ with Ed25519 digest (non-domain-separated collision test) must fail.
        let wrong_pq_sig = dilithium2::detached_sign(&ed_digest, &pq_sk);
        tx.pq_signature = Some(wrong_pq_sig.as_bytes().to_vec());
        assert!(tx.verify_signature().is_err());
    }

    #[test]
    fn parallel_batch_signature_verification_ed25519_and_pq() {
        let ed1 = SigningKey::from_bytes(&[11u8; 32]);
        let ed2 = SigningKey::from_bytes(&[12u8; 32]);
        let to = NusaTxV1::address_from_pubkey(&ed2.verifying_key().to_bytes());
        let (pq_pk, pq_sk) = dilithium2::keypair();

        let mut raw_batch = Vec::new();
        for seq in 0..8u64 {
            let tx = sign_nusa_tx(&ed1, to.clone(), 10 + seq as u128, 1, seq, Vec::new(), NUSA_CHAIN_ID);
            raw_batch.push(format!("0x{}", hex::encode(tx.encode_signed())));
        }
        let pq_tx = sign_nusa_tx_pq(&ed1, &pq_pk, &pq_sk, to, 100, 1, 8, b"pq".to_vec(), NUSA_CHAIN_ID);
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
