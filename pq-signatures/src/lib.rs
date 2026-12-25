//! FIPS 204 ML-DSA (pure mode, empty context), backed by fips204.
//! Private keys use the 32-byte FIPS 204 keygen seed, never the legacy
//! expanded Dilithium encoding. This crate does not implement cryptography.
#![forbid(unsafe_code)]

macro_rules! parameter_set {
    ($name:ident, $pk_len:expr, $sig_len:expr) => {
        pub mod $name {
            use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
            use fips204::$name as backend;
            use rand_core::{OsRng, RngCore};
            use zeroize::Zeroizing;

            pub const fn public_key_bytes() -> usize {
                $pk_len
            }
            pub const fn secret_key_bytes() -> usize {
                32
            }
            pub const fn signature_bytes() -> usize {
                $sig_len
            }

            pub struct PublicKey([u8; $pk_len]);
            pub struct SecretKey(Zeroizing<[u8; 32]>);
            pub struct DetachedSignature([u8; $sig_len]);

            impl PublicKey {
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
                    let bytes = bytes
                        .try_into()
                        .map_err(|_| "invalid ML-DSA public key length")?;
                    Ok(Self(bytes))
                }
                pub fn as_bytes(&self) -> &[u8] {
                    &self.0
                }
            }

            impl SecretKey {
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
                    let mut seed = Zeroizing::new([0u8; 32]);
                    if bytes.len() != seed.len() {
                        return Err(
                            "ML-DSA private key must be a 32-byte seed; regenerate legacy keys",
                        );
                    }
                    seed.copy_from_slice(bytes);
                    Ok(Self(seed))
                }
                pub fn as_bytes(&self) -> &[u8] {
                    &*self.0
                }
                pub fn public_key(&self) -> PublicKey {
                    let (pk, _) = backend::KG::keygen_from_seed(&self.0);
                    PublicKey(pk.into_bytes())
                }
            }

            impl DetachedSignature {
                pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
                    let bytes = bytes
                        .try_into()
                        .map_err(|_| "invalid ML-DSA signature length")?;
                    Ok(Self(bytes))
                }
                pub fn as_bytes(&self) -> &[u8] {
                    &self.0
                }
            }

            pub fn keypair() -> Result<(PublicKey, SecretKey), &'static str> {
                let mut seed = Zeroizing::new([0u8; 32]);
                OsRng
                    .try_fill_bytes(&mut *seed)
                    .map_err(|_| "secure OS entropy unavailable")?;
                let sk = SecretKey(seed);
                Ok((sk.public_key(), sk))
            }

            pub fn detached_sign(
                msg: &[u8],
                sk: &SecretKey,
            ) -> Result<DetachedSignature, &'static str> {
                let (_, key) = backend::KG::keygen_from_seed(&sk.0);
                let sig = key.try_sign_with_rng(&mut OsRng, msg, &[])?;
                Ok(DetachedSignature(sig))
            }

            pub fn verify_detached_signature(
                signature: &DetachedSignature,
                msg: &[u8],
                pk: &PublicKey,
            ) -> Result<(), &'static str> {
                let key = backend::PublicKey::try_from_bytes(pk.0)?;
                if key.verify(msg, &signature.0, &[]) {
                    Ok(())
                } else {
                    Err("invalid ML-DSA signature")
                }
            }

            #[cfg(test)]
            mod tests {
                use super::*;

                #[test]
                fn roundtrip_and_reject_tampering() {
                    let sk = SecretKey::from_bytes(&[42; 32]).unwrap();
                    let pk = sk.public_key();
                    let bytes = pk.as_bytes();
                    let pk2 = PublicKey::from_bytes(bytes).unwrap();
                    let sig = detached_sign(b"ZaraX ML-DSA test", &sk).unwrap();
                    let sig2 = DetachedSignature::from_bytes(sig.as_bytes()).unwrap();
                    assert!(verify_detached_signature(&sig2, b"ZaraX ML-DSA test", &pk2).is_ok());
                    assert!(verify_detached_signature(&sig2, b"tampered", &pk2).is_err());
                    let other = SecretKey::from_bytes(&[41; 32]).unwrap().public_key();
                    assert!(
                        verify_detached_signature(&sig2, b"ZaraX ML-DSA test", &other).is_err()
                    );
                    assert!(SecretKey::from_bytes(&[0; 2560]).is_err());
                    assert!(PublicKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
                    assert!(DetachedSignature::from_bytes(
                        &sig.as_bytes()[..sig.as_bytes().len() - 1]
                    )
                    .is_err());
                    let mut changed = sig.as_bytes().to_vec();
                    changed[0] ^= 1;
                    let changed = DetachedSignature::from_bytes(&changed).unwrap();
                    assert!(
                        verify_detached_signature(&changed, b"ZaraX ML-DSA test", &pk2).is_err()
                    );
                }
            }
        }
    };
}

parameter_set!(ml_dsa_44, 1312, 2420);
parameter_set!(ml_dsa_65, 1952, 3309);
parameter_set!(ml_dsa_87, 2592, 4627);
