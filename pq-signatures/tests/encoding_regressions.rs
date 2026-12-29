//! Regression tests for the existing FIPS 204 provider boundary.
//! Synthetic seeds only; no runtime encoding, scheme, or consensus changes.

use fips204::traits::{KeyGen, Signer, Verifier};
use rand_core::OsRng;

macro_rules! malformed_encoding {
    ($test:ident, $scheme:ident, $omega:expr, $k:expr, $challenge_len:expr) => {
        #[test]
        fn $test() {
            use fips204::$scheme as backend;
            use zrax_pq_signatures::$scheme as wrapper;
            let message = b"ZaraX disposable encoding regression";
            let seed = [71u8; 32];
            let key = wrapper::SecretKey::from_bytes(&seed).unwrap();
            let public = key.public_key();
            let signature = wrapper::detached_sign(message, &key).unwrap();
            let valid = signature.as_bytes();
            assert!(wrapper::verify_detached_signature(&signature, message, &public).is_ok());

            let omega: usize = $omega;
            let k: usize = $k;
            let hint_start = valid.len() - omega - k;
            let boundaries = hint_start + omega;
            let mut cases = Vec::new();

            // Out-of-range cumulative hint count.
            let mut sig = valid.to_vec();
            sig[boundaries + k - 1] = (omega + 1) as u8;
            cases.push(("hint count overflow", sig));

            // Nonmonotonic cumulative hint boundaries.
            let mut sig = valid.to_vec();
            sig[boundaries] = omega as u8;
            sig[boundaries + 1] = 0;
            cases.push(("nonmonotonic hints", sig));

            // Force a well-sized but duplicate or non-increasing first group.
            // Zeros after the declared count remain padding.
            for (name, left, right) in [("duplicate hints", 18, 18), ("unsorted hints", 18, 17)] {
                let mut sig = valid.to_vec();
                sig[hint_start..].fill(0);
                sig[hint_start] = left;
                sig[hint_start + 1] = right;
                sig[boundaries..].fill(2);
                cases.push((name, sig));
            }

            // Declare no hints but provide nonzero padding.
            let mut sig = valid.to_vec();
            sig[hint_start..].fill(0);
            sig[hint_start] = 1;
            cases.push(("nonzero hint padding", sig));

            // Packed z coefficient at its maximum code (outside the norm bound).
            let mut sig = valid.to_vec();
            sig[$challenge_len..$challenge_len + 3].fill(255);
            cases.push(("z bound", sig));

            for (name, malformed) in cases {
                let detached = wrapper::DetachedSignature::from_bytes(&malformed).unwrap();
                assert!(
                    wrapper::verify_detached_signature(&detached, message, &public).is_err(),
                    "accepted malformed signature: {name}"
                );
            }

            // Context separation is enforced by the existing pure empty-context
            // wrapper. A valid signature in another context is not interchangeable.
            let (backend_public, backend_key) = backend::KG::keygen_from_seed(&seed);
            let contextual = backend_key
                .try_sign_with_rng(&mut OsRng, message, b"separate-disposable-context")
                .unwrap();
            assert!(backend_public.verify(message, &contextual, b"separate-disposable-context"));
            let contextual = wrapper::DetachedSignature::from_bytes(&contextual).unwrap();
            assert!(wrapper::verify_detached_signature(&contextual, message, &public).is_err());
        }
    };
}

malformed_encoding!(mldsa44_canonical_encoding, ml_dsa_44, 80, 4, 32);
malformed_encoding!(mldsa65_canonical_encoding, ml_dsa_65, 55, 6, 48);
malformed_encoding!(mldsa87_canonical_encoding, ml_dsa_87, 75, 8, 64);
