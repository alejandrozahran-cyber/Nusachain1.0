//! AES-256-GCM authenticated encryption.
//!
//! This replaces the old XOR demo that was (incorrectly) named
//! `AES256`: ciphertexts produced by that demo are NOT readable here
//! and must be treated as plaintext-equivalent. There were no
//! production callers of the XOR version in this repo.
//!
//! Two key modes:
//! - [`AES256::from_key`]: raw 32-byte key.
//! - [`AES256::new`]: password, stretched per message with scrypt
//!   (N=65536, r=8, p=1, 32-byte output — the same parameters as the
//!   kms/wallet-app keyfiles, see `kms/keyfile.go`) under a fresh
//!   random 16-byte salt.
//!
//! Wire format (all multi-byte fields fixed-size):
//!
//! ```text
//! [version: u8 = 1][mode: u8 (0 = raw key, 1 = password)]
//! [salt: 16 bytes (zero in raw-key mode)][nonce: 12 bytes]
//! [ciphertext || 16-byte GCM tag]
//! ```
//!
//! The header (version/mode/salt/nonce) is bound as additional
//! authenticated data, so tampering with any byte of the blob —
//! header, ciphertext, or tag — fails decryption. Nonces and salts
//! are drawn fresh from the OS RNG for every message; encrypting the
//! same plaintext twice yields different blobs.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;

const FORMAT_VERSION: u8 = 1;
const MODE_RAW_KEY: u8 = 0;
const MODE_PASSWORD: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 2 + SALT_LEN + NONCE_LEN;

// scrypt parameters mirrored from kms/keyfile.go (scryptN=65536).
const SCRYPT_LOG_N: u8 = 16;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AesError {
    /// Password mode with an empty password (fail closed, like kms).
    EmptyPassword,
    /// Blob too short, unknown version/mode, or mode does not match
    /// this instance's key material.
    MalformedBlob(String),
    /// GCM authentication failed: wrong key/password or tampered blob.
    AuthenticationFailed,
    /// Key derivation failed (should not happen with fixed params).
    KdfFailed(String),
}

impl fmt::Display for AesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AesError::EmptyPassword => write!(f, "empty password"),
            AesError::MalformedBlob(msg) => write!(f, "malformed ciphertext blob: {msg}"),
            AesError::AuthenticationFailed => {
                write!(
                    f,
                    "AES-256-GCM authentication failed (wrong key/password or tampered data)"
                )
            }
            AesError::KdfFailed(msg) => write!(f, "scrypt key derivation failed: {msg}"),
        }
    }
}

impl std::error::Error for AesError {}

enum KeyMaterial {
    Raw([u8; 32]),
    Password(Vec<u8>),
}

pub struct AES256 {
    material: KeyMaterial,
}

impl AES256 {
    /// Password mode: key = scrypt(password, per-message salt).
    /// An empty password is rejected at encrypt/decrypt time.
    pub fn new(password: &str) -> Self {
        AES256 {
            material: KeyMaterial::Password(password.as_bytes().to_vec()),
        }
    }

    /// Raw-key mode: key used directly as the AES-256 key.
    pub fn from_key(key: [u8; 32]) -> Self {
        AES256 {
            material: KeyMaterial::Raw(key),
        }
    }

    fn derive_key(&self, salt: &[u8; SALT_LEN]) -> Result<[u8; 32], AesError> {
        match &self.material {
            KeyMaterial::Raw(key) => Ok(*key),
            KeyMaterial::Password(password) => {
                if password.is_empty() {
                    return Err(AesError::EmptyPassword);
                }
                let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32)
                    .map_err(|e| AesError::KdfFailed(e.to_string()))?;
                let mut key = [0u8; 32];
                scrypt::scrypt(password, salt, &params, &mut key)
                    .map_err(|e| AesError::KdfFailed(e.to_string()))?;
                Ok(key)
            }
        }
    }

    fn mode(&self) -> u8 {
        match self.material {
            KeyMaterial::Raw(_) => MODE_RAW_KEY,
            KeyMaterial::Password(_) => MODE_PASSWORD,
        }
    }

    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, AesError> {
        self.encrypt_with_aad(data, &[])
    }

    /// Encrypt, additionally binding `aad` into the GCM tag. The same
    /// `aad` must be supplied to [`AES256::decrypt_with_aad`].
    pub fn encrypt_with_aad(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, AesError> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        let mut rng = rand::rng();
        if self.mode() == MODE_PASSWORD {
            rng.fill_bytes(&mut salt);
        }
        rng.fill_bytes(&mut nonce_bytes);

        let key = self.derive_key(&salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

        let mut blob = Vec::with_capacity(HEADER_LEN + data.len() + TAG_LEN);
        blob.push(FORMAT_VERSION);
        blob.push(self.mode());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce_bytes);

        let mut full_aad = blob.clone();
        full_aad.extend_from_slice(aad);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: data,
                    aad: &full_aad,
                },
            )
            .map_err(|_| AesError::AuthenticationFailed)?;
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    pub fn decrypt(&self, blob: &[u8]) -> Result<Vec<u8>, AesError> {
        self.decrypt_with_aad(blob, &[])
    }

    pub fn decrypt_with_aad(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, AesError> {
        if blob.len() < HEADER_LEN + TAG_LEN {
            return Err(AesError::MalformedBlob(format!(
                "blob is {} bytes, minimum is {}",
                blob.len(),
                HEADER_LEN + TAG_LEN
            )));
        }
        if blob[0] != FORMAT_VERSION {
            return Err(AesError::MalformedBlob(format!(
                "unsupported format version {}",
                blob[0]
            )));
        }
        if blob[1] != self.mode() {
            return Err(AesError::MalformedBlob(
                "blob key mode does not match this instance".to_string(),
            ));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&blob[2..2 + SALT_LEN]);
        let nonce_bytes = &blob[2 + SALT_LEN..HEADER_LEN];

        let key = self.derive_key(&salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let mut full_aad = blob[..HEADER_LEN].to_vec();
        full_aad.extend_from_slice(aad);
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: &blob[HEADER_LEN..],
                    aad: &full_aad,
                },
            )
            .map_err(|_| AesError::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let aes = AES256::new("super_secret_password");
        let plaintext = b"Hello, Zarax!";
        let blob = aes.encrypt(plaintext).unwrap();
        assert_ne!(&blob[HEADER_LEN..], plaintext);
        assert_eq!(aes.decrypt(&blob).unwrap(), plaintext);
    }

    #[test]
    fn raw_key_roundtrip_and_empty_plaintext() {
        let aes = AES256::from_key([7u8; 32]);
        let blob = aes.encrypt(b"").unwrap();
        assert_eq!(blob.len(), HEADER_LEN + TAG_LEN);
        assert_eq!(aes.decrypt(&blob).unwrap(), b"");
        let blob = aes.encrypt(b"payload").unwrap();
        assert_eq!(aes.decrypt(&blob).unwrap(), b"payload");
    }

    #[test]
    fn same_plaintext_encrypts_differently_each_time() {
        // Fresh random salt+nonce per message (password mode) and
        // fresh random nonce (raw-key mode): blobs must differ, so
        // nonce reuse under one key does not happen by construction.
        let pw = AES256::new("pw");
        assert_ne!(pw.encrypt(b"same").unwrap(), pw.encrypt(b"same").unwrap());
        let raw = AES256::from_key([1u8; 32]);
        assert_ne!(raw.encrypt(b"same").unwrap(), raw.encrypt(b"same").unwrap());
    }

    #[test]
    fn tampered_ciphertext_and_header_are_rejected() {
        let aes = AES256::from_key([3u8; 32]);
        let blob = aes.encrypt(b"transfer 10 ZRAX").unwrap();
        // Flip a ciphertext byte.
        let mut bad = blob.clone();
        bad[HEADER_LEN] ^= 0x01;
        assert_eq!(aes.decrypt(&bad), Err(AesError::AuthenticationFailed));
        // Flip a tag byte.
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert_eq!(aes.decrypt(&bad), Err(AesError::AuthenticationFailed));
        // Flip a nonce byte in the header (bound as AAD).
        let mut bad = blob.clone();
        bad[2 + SALT_LEN] ^= 0x01;
        assert_eq!(aes.decrypt(&bad), Err(AesError::AuthenticationFailed));
        // Truncation is malformed, never silently accepted.
        assert!(matches!(
            aes.decrypt(&blob[..HEADER_LEN]),
            Err(AesError::MalformedBlob(_))
        ));
    }

    #[test]
    fn wrong_password_and_wrong_key_are_rejected() {
        let blob = AES256::new("right").encrypt(b"secret").unwrap();
        assert_eq!(
            AES256::new("wrong").decrypt(&blob),
            Err(AesError::AuthenticationFailed)
        );
        let blob = AES256::from_key([9u8; 32]).encrypt(b"secret").unwrap();
        assert_eq!(
            AES256::from_key([8u8; 32]).decrypt(&blob),
            Err(AesError::AuthenticationFailed)
        );
        // Mode confusion is rejected before any decryption attempt.
        assert!(matches!(
            AES256::new("right").decrypt(&blob),
            Err(AesError::MalformedBlob(_))
        ));
    }

    #[test]
    fn aad_is_bound() {
        let aes = AES256::from_key([5u8; 32]);
        let blob = aes.encrypt_with_aad(b"seed", b"nusa1abc").unwrap();
        assert_eq!(aes.decrypt_with_aad(&blob, b"nusa1abc").unwrap(), b"seed");
        assert_eq!(
            aes.decrypt_with_aad(&blob, b"nusa1xyz"),
            Err(AesError::AuthenticationFailed)
        );
        assert_eq!(aes.decrypt(&blob), Err(AesError::AuthenticationFailed));
    }

    #[test]
    fn empty_password_fails_closed() {
        assert_eq!(AES256::new("").encrypt(b"x"), Err(AesError::EmptyPassword));
    }
}
