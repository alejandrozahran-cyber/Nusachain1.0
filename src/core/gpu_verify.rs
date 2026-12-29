//! Parallel CPU signature verification.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2) under an
//! honest name: the old `GpuSignatureVerifier` ran on CPU rayon while
//! claiming GPU. This is parallel CPU verification, wired into
//! `ExtremeExecutor` and `TransactionExecutor::verify_signatures_parallel`.
//! There is no GPU path; if one is ever added it goes behind feature
//! detection and this name stays accurate for the CPU path.

use super::nusa_tx::NusaTxV1;
use ed25519_dalek::{Signature, VerifyingKey};
use rayon::prelude::*;

#[derive(Default)]
pub struct ParallelSignatureVerifier {
    batch_size: usize,
}

impl ParallelSignatureVerifier {
    pub fn new() -> Self {
        Self { batch_size: 1000 }
    }

    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    /// Verify raw Ed25519 signatures in parallel. Length mismatches
    /// and malformed or small-order keys/signature points verify as
    /// `false`, never panic. The whole-transaction path is unchanged.
    pub fn batch_verify(
        &self,
        messages: &[&[u8]],
        signatures: &[&[u8]],
        public_keys: &[&[u8]],
    ) -> Vec<bool> {
        if messages.len() != signatures.len() || messages.len() != public_keys.len() {
            return vec![false; messages.len()];
        }
        (0..messages.len())
            .into_par_iter()
            .map(|i| self.verify_single(messages[i], signatures[i], public_keys[i]))
            .collect()
    }

    /// True only if every signature verifies; stops at first failure.
    pub fn batch_verify_early_abort(
        &self,
        messages: &[&[u8]],
        signatures: &[&[u8]],
        public_keys: &[&[u8]],
    ) -> bool {
        if messages.len() != signatures.len() || messages.len() != public_keys.len() {
            return false;
        }
        !(0..messages.len())
            .into_par_iter()
            .any(|i| !self.verify_single(messages[i], signatures[i], public_keys[i]))
    }

    /// Verify whole transactions (v1/v2 Ed25519 path via
    /// `NusaTxV1::verify_signature`) in parallel, order preserved.
    pub fn verify_transactions(&self, transactions: &[NusaTxV1]) -> Vec<bool> {
        transactions
            .par_iter()
            .map(|tx| tx.verify_signature().is_ok())
            .collect()
    }

    fn verify_single(&self, message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
        if signature.len() != 64 || public_key.len() != 32 {
            return false;
        }
        let Ok(sig) = Signature::from_slice(signature) else {
            return false;
        };
        let Ok(key_bytes) = <[u8; 32]>::try_from(public_key) else {
            return false;
        };
        let Ok(pk) = VerifyingKey::from_bytes(&key_bytes) else {
            return false;
        };
        pk.verify_strict(message, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::sign_nusa_tx;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn batch_verify_accepts_valid_rejects_tampered_and_malformed() {
        let verifier = ParallelSignatureVerifier::new();
        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let message = b"test message";
        let signature = signing_key.sign(message).to_bytes();
        let pubkey = signing_key.verifying_key().to_bytes();

        let messages: Vec<&[u8]> = vec![message.as_ref(); 10];
        let signatures: Vec<&[u8]> = vec![&signature[..]; 10];
        let public_keys: Vec<&[u8]> = vec![&pubkey[..]; 10];
        assert!(verifier
            .batch_verify(&messages, &signatures, &public_keys)
            .iter()
            .all(|&r| r));
        assert!(verifier.batch_verify_early_abort(&messages, &signatures, &public_keys));

        // Tampered message fails; malformed lengths fail, no panic.
        assert!(!verifier.batch_verify(&[b"other".as_ref()], &[&signature[..]], &[&pubkey[..]])[0]);
        assert!(
            !verifier.batch_verify(&[message.as_ref()], &[&signature[..10]], &[&pubkey[..]])[0]
        );
        assert!(!verifier.batch_verify_early_abort(
            &[message.as_ref()],
            &[&signature[..]],
            &[&pubkey[..10]]
        ));
    }

    #[test]
    fn strict_raw_batch_rejects_small_order_public_key_and_r() {
        // Public mathematical identity-point fixture, no real signer.
        let verifier = ParallelSignatureVerifier::new();
        let mut weak_public = [0u8; 32];
        weak_public[0] = 1;
        let mut weak_sig = [0u8; 64];
        weak_sig[0] = 1;
        let messages: &[&[u8]] = &[b"fixture A", b"fixture B"];
        let signatures: &[&[u8]] = &[&weak_sig, &weak_sig];
        let keys: &[&[u8]] = &[&weak_public, &weak_public];
        assert_eq!(
            verifier.batch_verify(messages, signatures, keys),
            vec![false, false]
        );
        assert!(!verifier.batch_verify_early_abort(messages, signatures, keys));
    }

    #[test]
    fn verify_transactions_matches_sequential() {
        let verifier = ParallelSignatureVerifier::new();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let bob = NusaTxV1::address_from_pubkey(
            &SigningKey::from_bytes(&[10u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let mut txs: Vec<NusaTxV1> = (0..20u64)
            .map(|i| sign_nusa_tx(&key, bob.clone(), 10, 1, i, vec![], 1_313_376_900))
            .collect();
        txs[3].amount = 999; // tamper after signing
        let parallel = verifier.verify_transactions(&txs);
        let sequential: Vec<bool> = txs.iter().map(|tx| tx.verify_signature().is_ok()).collect();
        assert_eq!(parallel, sequential);
        assert!(!parallel[3]);
    }
}
