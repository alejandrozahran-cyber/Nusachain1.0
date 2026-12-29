//! C FFI for detached signatures: Ed25519, ML-DSA-44/65/87 and
//! SPHINCS+-SHA2-{128,192,256}{f,s}-simple.
//!
//! Revived from `archive/pq-ffi/` (Wave 1 quarantine) with tests, a C
//! header (`include/nusa_pq.h`), a runnable consumer example
//! (`examples/pq_roundtrip.rs`) and workspace membership. See
//! `pq-ffi/README.md` for the buffer protocol and error codes.
//!
//! Honesty notes:
//! - ML-DSA-44/65/87 implement FIPS 204; private keys are 32-byte seeds.
//! - Legacy Dilithium and -aes identifiers are rejected, not aliases.
//! - SPHINCS+ remains pre-standard via pqcrypto-sphincsplus, not FIPS 205.
//!
//! Buffer protocol (all output buffers): the caller sets `*_len` to the
//! capacity of the buffer before the call; on success the callee writes
//! the actual length back. On `NUSA_PQ_BUFFER_TOO_SMALL` the callee
//! writes the required length(s) back and does not write to the data
//! buffer(s), so the caller can resize and retry.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use pqcrypto_sphincsplus::sphincssha2128fsimple;
use pqcrypto_sphincsplus::sphincssha2128ssimple;
use pqcrypto_sphincsplus::sphincssha2192fsimple;
use pqcrypto_sphincsplus::sphincssha2192ssimple;
use pqcrypto_sphincsplus::sphincssha2256fsimple;
use pqcrypto_sphincsplus::sphincssha2256ssimple;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr;
use zeroize::Zeroizing;
use zrax_pq_signatures::ml_dsa_44;
use zrax_pq_signatures::ml_dsa_65;
use zrax_pq_signatures::ml_dsa_87;

/// Return codes, mirrored in `include/nusa_pq.h`.
pub const NUSA_PQ_OK: i32 = 0;
pub const NUSA_PQ_NULL_PTR: i32 = 1;
pub const NUSA_PQ_UNSUPPORTED_SCHEME: i32 = 2;
pub const NUSA_PQ_BUFFER_TOO_SMALL: i32 = 3;
pub const NUSA_PQ_INVALID_KEY: i32 = 4;
pub const NUSA_PQ_SIGN_FAILED: i32 = 5;
pub const NUSA_PQ_VERIFY_FAILED: i32 = 6;
/// A panic was caught at the FFI boundary instead of unwinding into C.
pub const NUSA_PQ_INTERNAL_ERROR: i32 = 7;

#[repr(i32)]
enum PqError {
    Ok = NUSA_PQ_OK,
    NullPtr = NUSA_PQ_NULL_PTR,
    UnsupportedScheme = NUSA_PQ_UNSUPPORTED_SCHEME,
    BufferTooSmall = NUSA_PQ_BUFFER_TOO_SMALL,
    InvalidKey = NUSA_PQ_INVALID_KEY,
    // Reserved in the ABI; current sign paths cannot fail this way.
    #[allow(dead_code)]
    SignFailed = NUSA_PQ_SIGN_FAILED,
    VerifyFailed = NUSA_PQ_VERIFY_FAILED,
    InternalError = NUSA_PQ_INTERNAL_ERROR,
}

/// Run an FFI body, converting any panic into `InternalError` so it can
/// never unwind across the C boundary (which would abort the host).
fn ffi_guard(body: impl FnOnce() -> i32) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(code) => code,
        Err(_) => PqError::InternalError as i32,
    }
}

/// Input slice for a message: a null pointer is only acceptable with a
/// zero length (empty message); null with non-zero length is misuse.
///
/// # Safety
/// `ptr` must be valid for `len` bytes when non-null.
unsafe fn msg_slice<'a>(ptr: *const u8, len: u32) -> Option<&'a [u8]> {
    if ptr.is_null() {
        if len == 0 {
            Some(&[])
        } else {
            None
        }
    } else {
        Some(std::slice::from_raw_parts(ptr, len as usize))
    }
}

/// Check capacity without creating key/signature bytes. The caller must
/// provide a valid length pointer and a non-overlapping buffer as usual.
unsafe fn output_capacity(out_len: *mut u32, required: usize) -> bool {
    if (*out_len as usize) < required {
        *out_len = required as u32;
        false
    } else {
        true
    }
}

/// A failed pair preflight reports both lengths, preserving both buffers.
unsafe fn pair_capacity(a_len: *mut u32, a: usize, b_len: *mut u32, b: usize) -> bool {
    if (*a_len as usize) < a || (*b_len as usize) < b {
        *a_len = a as u32;
        *b_len = b as u32;
        false
    } else {
        true
    }
}

/// Write `bytes` to a caller buffer under the buffer protocol above.
///
/// # Safety
/// `out` must be valid for the capacity in `*out_len`; `out_len` non-null.
unsafe fn write_out(bytes: &[u8], out: *mut u8, out_len: *mut u32) -> i32 {
    if !output_capacity(out_len, bytes.len()) {
        return PqError::BufferTooSmall as i32;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    *out_len = bytes.len() as u32;
    PqError::Ok as i32
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_keypair(
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32 {
    ffi_guard(|| nusa_ed25519_keypair_inner(pub_key, pub_key_len, priv_key, priv_key_len))
}

fn nusa_ed25519_keypair_inner(
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32 {
    if pub_key.is_null() || pub_key_len.is_null() || priv_key.is_null() || priv_key_len.is_null() {
        return PqError::NullPtr as i32;
    }
    if !unsafe { pair_capacity(pub_key_len, 32, priv_key_len, 32) } {
        return PqError::BufferTooSmall as i32;
    }
    let mut rng = OsRng;
    let mut seed = Zeroizing::new([0u8; 32]);
    if rng.try_fill_bytes(&mut *seed).is_err() {
        return PqError::InternalError as i32;
    }
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let sk_bytes = Zeroizing::new(signing_key.to_bytes());

    // SAFETY: nulls checked above; capacities are caller-declared.
    unsafe {
        write_out_pair(
            &pk_bytes,
            pub_key,
            pub_key_len,
            &*sk_bytes,
            priv_key,
            priv_key_len,
        )
    }
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_public_from_seed(
    seed: *const u8,
    seed_len: u32,
    pub_key: *mut u8,
    pub_key_len: *mut u32,
) -> i32 {
    ffi_guard(|| nusa_ed25519_public_from_seed_inner(seed, seed_len, pub_key, pub_key_len))
}

fn nusa_ed25519_public_from_seed_inner(
    seed: *const u8,
    seed_len: u32,
    pub_key: *mut u8,
    pub_key_len: *mut u32,
) -> i32 {
    if seed.is_null() || pub_key.is_null() || pub_key_len.is_null() {
        return PqError::NullPtr as i32;
    }
    if seed_len != 32 {
        return PqError::InvalidKey as i32;
    }
    if !unsafe { output_capacity(pub_key_len, 32) } {
        return PqError::BufferTooSmall as i32;
    }
    let seed_bytes = unsafe { std::slice::from_raw_parts(seed, seed_len as usize) };
    let seed_arr: &[u8; 32] = match seed_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let signing_key = SigningKey::from_bytes(seed_arr);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    unsafe { write_out(&pk_bytes, pub_key, pub_key_len) }
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_sign(
    msg: *const u8,
    msg_len: u32,
    priv_key: *const u8,
    priv_key_len: u32,
    sig_out: *mut u8,
    sig_len: *mut u32,
) -> i32 {
    ffi_guard(|| nusa_ed25519_sign_inner(msg, msg_len, priv_key, priv_key_len, sig_out, sig_len))
}

fn nusa_ed25519_sign_inner(
    msg: *const u8,
    msg_len: u32,
    priv_key: *const u8,
    priv_key_len: u32,
    sig_out: *mut u8,
    sig_len: *mut u32,
) -> i32 {
    if priv_key.is_null() || sig_out.is_null() || sig_len.is_null() {
        return PqError::NullPtr as i32;
    }
    if priv_key_len != 32 {
        return PqError::InvalidKey as i32;
    }
    let msg = match unsafe { msg_slice(msg, msg_len) } {
        Some(m) => m,
        None => return PqError::NullPtr as i32,
    };
    if !unsafe { output_capacity(sig_len, 64) } {
        return PqError::BufferTooSmall as i32;
    }
    let sk_bytes = unsafe { std::slice::from_raw_parts(priv_key, priv_key_len as usize) };
    let seed_arr: &[u8; 32] = match sk_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let signing_key = SigningKey::from_bytes(seed_arr);
    let signature = signing_key.sign(msg);
    let sig_bytes = signature.to_bytes();
    unsafe { write_out(&sig_bytes, sig_out, sig_len) }
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_verify(
    msg: *const u8,
    msg_len: u32,
    pub_key: *const u8,
    pub_key_len: u32,
    sig: *const u8,
    sig_len: u32,
) -> i32 {
    ffi_guard(|| nusa_ed25519_verify_inner(msg, msg_len, pub_key, pub_key_len, sig, sig_len))
}

fn nusa_ed25519_verify_inner(
    msg: *const u8,
    msg_len: u32,
    pub_key: *const u8,
    pub_key_len: u32,
    sig: *const u8,
    sig_len: u32,
) -> i32 {
    if pub_key.is_null() || sig.is_null() {
        return PqError::NullPtr as i32;
    }
    if pub_key_len != 32 || sig_len != 64 {
        return PqError::InvalidKey as i32;
    }
    let msg = match unsafe { msg_slice(msg, msg_len) } {
        Some(m) => m,
        None => return PqError::NullPtr as i32,
    };
    let pk_bytes = unsafe { std::slice::from_raw_parts(pub_key, pub_key_len as usize) };
    let sig_bytes = unsafe { std::slice::from_raw_parts(sig, sig_len as usize) };
    let pk_arr: [u8; 32] = match pk_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let pk = match VerifyingKey::from_bytes(&pk_arr) {
        Ok(pk) => pk,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let signature = match Signature::from_slice(sig_bytes) {
        Ok(sig) => sig,
        Err(_) => return PqError::InvalidKey as i32,
    };
    if pk.verify_strict(msg, &signature).is_ok() {
        PqError::Ok as i32
    } else {
        PqError::VerifyFailed as i32
    }
}

#[no_mangle]
pub extern "C" fn nusa_pq_keypair(
    scheme: *const c_char,
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32 {
    ffi_guard(|| nusa_pq_keypair_inner(scheme, pub_key, pub_key_len, priv_key, priv_key_len))
}

fn nusa_pq_keypair_inner(
    scheme: *const c_char,
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32 {
    if scheme.is_null()
        || pub_key.is_null()
        || pub_key_len.is_null()
        || priv_key.is_null()
        || priv_key_len.is_null()
    {
        return PqError::NullPtr as i32;
    }
    let scheme = match cstr_to_lower(scheme) {
        Some(s) => s,
        None => return PqError::NullPtr as i32,
    };

    // Resolve the scheme before touching output lengths. An undersized
    // caller buffer cannot produce any output, so do not consume entropy
    // or perform a keypair operation that would immediately be discarded.
    let (pk_required, sk_required) = match scheme.as_str() {
        "ml-dsa-44" => (ml_dsa_44::public_key_bytes(), ml_dsa_44::secret_key_bytes()),
        "ml-dsa-65" => (ml_dsa_65::public_key_bytes(), ml_dsa_65::secret_key_bytes()),
        "ml-dsa-87" => (ml_dsa_87::public_key_bytes(), ml_dsa_87::secret_key_bytes()),
        "sphincs+-sha2-128f-simple" => (
            sphincssha2128fsimple::public_key_bytes(),
            sphincssha2128fsimple::secret_key_bytes(),
        ),
        "sphincs+-sha2-128s-simple" => (
            sphincssha2128ssimple::public_key_bytes(),
            sphincssha2128ssimple::secret_key_bytes(),
        ),
        "sphincs+-sha2-192f-simple" => (
            sphincssha2192fsimple::public_key_bytes(),
            sphincssha2192fsimple::secret_key_bytes(),
        ),
        "sphincs+-sha2-192s-simple" => (
            sphincssha2192ssimple::public_key_bytes(),
            sphincssha2192ssimple::secret_key_bytes(),
        ),
        "sphincs+-sha2-256f-simple" => (
            sphincssha2256fsimple::public_key_bytes(),
            sphincssha2256fsimple::secret_key_bytes(),
        ),
        "sphincs+-sha2-256s-simple" => (
            sphincssha2256ssimple::public_key_bytes(),
            sphincssha2256ssimple::secret_key_bytes(),
        ),
        _ => return PqError::UnsupportedScheme as i32,
    };
    if !unsafe { pair_capacity(pub_key_len, pk_required, priv_key_len, sk_required) } {
        return PqError::BufferTooSmall as i32;
    }

    match scheme.as_str() {
        "ml-dsa-44" => {
            let (pk, sk) = match ml_dsa_44::keypair() {
                Ok(keys) => keys,
                Err(_) => return PqError::InternalError as i32,
            };
            unsafe {
                write_out_pair(
                    pk.as_bytes(),
                    pub_key,
                    pub_key_len,
                    sk.as_bytes(),
                    priv_key,
                    priv_key_len,
                )
            }
        }
        "ml-dsa-65" => {
            let (pk, sk) = match ml_dsa_65::keypair() {
                Ok(keys) => keys,
                Err(_) => return PqError::InternalError as i32,
            };
            unsafe {
                write_out_pair(
                    pk.as_bytes(),
                    pub_key,
                    pub_key_len,
                    sk.as_bytes(),
                    priv_key,
                    priv_key_len,
                )
            }
        }
        "ml-dsa-87" => {
            let (pk, sk) = match ml_dsa_87::keypair() {
                Ok(keys) => keys,
                Err(_) => return PqError::InternalError as i32,
            };
            unsafe {
                write_out_pair(
                    pk.as_bytes(),
                    pub_key,
                    pub_key_len,
                    sk.as_bytes(),
                    priv_key,
                    priv_key_len,
                )
            }
        }
        "sphincs+-sha2-128f-simple" => keypair_impl(
            sphincssha2128fsimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "sphincs+-sha2-128s-simple" => keypair_impl(
            sphincssha2128ssimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "sphincs+-sha2-192f-simple" => keypair_impl(
            sphincssha2192fsimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "sphincs+-sha2-192s-simple" => keypair_impl(
            sphincssha2192ssimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "sphincs+-sha2-256f-simple" => keypair_impl(
            sphincssha2256fsimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "sphincs+-sha2-256s-simple" => keypair_impl(
            sphincssha2256ssimple::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        _ => PqError::UnsupportedScheme as i32,
    }
}

#[no_mangle]
pub extern "C" fn nusa_pq_sign(
    scheme: *const c_char,
    msg: *const u8,
    msg_len: u32,
    priv_key: *const u8,
    priv_key_len: u32,
    sig_out: *mut u8,
    sig_len: *mut u32,
) -> i32 {
    ffi_guard(|| {
        nusa_pq_sign_inner(
            scheme,
            msg,
            msg_len,
            priv_key,
            priv_key_len,
            sig_out,
            sig_len,
        )
    })
}

fn nusa_pq_sign_inner(
    scheme: *const c_char,
    msg: *const u8,
    msg_len: u32,
    priv_key: *const u8,
    priv_key_len: u32,
    sig_out: *mut u8,
    sig_len: *mut u32,
) -> i32 {
    if scheme.is_null() || priv_key.is_null() || sig_out.is_null() || sig_len.is_null() {
        return PqError::NullPtr as i32;
    }

    let scheme = match cstr_to_lower(scheme) {
        Some(s) => s,
        None => return PqError::NullPtr as i32,
    };
    let msg = match unsafe { msg_slice(msg, msg_len) } {
        Some(m) => m,
        None => return PqError::NullPtr as i32,
    };
    let sk = unsafe { std::slice::from_raw_parts(priv_key, priv_key_len as usize) };

    match scheme.as_str() {
        "ml-dsa-44" => {
            let key = match ml_dsa_44::SecretKey::from_bytes(sk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if !unsafe { output_capacity(sig_len, ml_dsa_44::signature_bytes()) } {
                return PqError::BufferTooSmall as i32;
            }
            let signature = match ml_dsa_44::detached_sign(msg, &key) {
                Ok(sig) => sig,
                Err(_) => return PqError::SignFailed as i32,
            };
            unsafe { write_out(signature.as_bytes(), sig_out, sig_len) }
        }
        "ml-dsa-65" => {
            let key = match ml_dsa_65::SecretKey::from_bytes(sk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if !unsafe { output_capacity(sig_len, ml_dsa_65::signature_bytes()) } {
                return PqError::BufferTooSmall as i32;
            }
            let signature = match ml_dsa_65::detached_sign(msg, &key) {
                Ok(sig) => sig,
                Err(_) => return PqError::SignFailed as i32,
            };
            unsafe { write_out(signature.as_bytes(), sig_out, sig_len) }
        }
        "ml-dsa-87" => {
            let key = match ml_dsa_87::SecretKey::from_bytes(sk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if !unsafe { output_capacity(sig_len, ml_dsa_87::signature_bytes()) } {
                return PqError::BufferTooSmall as i32;
            }
            let signature = match ml_dsa_87::detached_sign(msg, &key) {
                Ok(sig) => sig,
                Err(_) => return PqError::SignFailed as i32,
            };
            unsafe { write_out(signature.as_bytes(), sig_out, sig_len) }
        }
        "sphincs+-sha2-128f-simple" => {
            sign_impl::<sphincssha2128fsimple::SecretKey, sphincssha2128fsimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2128fsimple::detached_sign,
                sphincssha2128fsimple::secret_key_bytes(),
                sphincssha2128fsimple::signature_bytes(),
            )
        }
        "sphincs+-sha2-128s-simple" => {
            sign_impl::<sphincssha2128ssimple::SecretKey, sphincssha2128ssimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2128ssimple::detached_sign,
                sphincssha2128ssimple::secret_key_bytes(),
                sphincssha2128ssimple::signature_bytes(),
            )
        }
        "sphincs+-sha2-192f-simple" => {
            sign_impl::<sphincssha2192fsimple::SecretKey, sphincssha2192fsimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2192fsimple::detached_sign,
                sphincssha2192fsimple::secret_key_bytes(),
                sphincssha2192fsimple::signature_bytes(),
            )
        }
        "sphincs+-sha2-192s-simple" => {
            sign_impl::<sphincssha2192ssimple::SecretKey, sphincssha2192ssimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2192ssimple::detached_sign,
                sphincssha2192ssimple::secret_key_bytes(),
                sphincssha2192ssimple::signature_bytes(),
            )
        }
        "sphincs+-sha2-256f-simple" => {
            sign_impl::<sphincssha2256fsimple::SecretKey, sphincssha2256fsimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2256fsimple::detached_sign,
                sphincssha2256fsimple::secret_key_bytes(),
                sphincssha2256fsimple::signature_bytes(),
            )
        }
        "sphincs+-sha2-256s-simple" => {
            sign_impl::<sphincssha2256ssimple::SecretKey, sphincssha2256ssimple::DetachedSignature>(
                sk,
                msg,
                sig_out,
                sig_len,
                sphincssha2256ssimple::detached_sign,
                sphincssha2256ssimple::secret_key_bytes(),
                sphincssha2256ssimple::signature_bytes(),
            )
        }
        _ => PqError::UnsupportedScheme as i32,
    }
}

#[no_mangle]
pub extern "C" fn nusa_pq_verify(
    scheme: *const c_char,
    msg: *const u8,
    msg_len: u32,
    pub_key: *const u8,
    pub_key_len: u32,
    sig: *const u8,
    sig_len: u32,
) -> i32 {
    ffi_guard(|| nusa_pq_verify_inner(scheme, msg, msg_len, pub_key, pub_key_len, sig, sig_len))
}

fn nusa_pq_verify_inner(
    scheme: *const c_char,
    msg: *const u8,
    msg_len: u32,
    pub_key: *const u8,
    pub_key_len: u32,
    sig: *const u8,
    sig_len: u32,
) -> i32 {
    if scheme.is_null() || pub_key.is_null() || sig.is_null() {
        return PqError::NullPtr as i32;
    }
    let scheme = match cstr_to_lower(scheme) {
        Some(s) => s,
        None => return PqError::NullPtr as i32,
    };
    let msg = match unsafe { msg_slice(msg, msg_len) } {
        Some(m) => m,
        None => return PqError::NullPtr as i32,
    };
    let pk = unsafe { std::slice::from_raw_parts(pub_key, pub_key_len as usize) };
    let sig = unsafe { std::slice::from_raw_parts(sig, sig_len as usize) };

    match scheme.as_str() {
        "ml-dsa-44" => {
            let key = match ml_dsa_44::PublicKey::from_bytes(pk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            let signature = match ml_dsa_44::DetachedSignature::from_bytes(sig) {
                Ok(sig) => sig,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if ml_dsa_44::verify_detached_signature(&signature, msg, &key).is_ok() {
                PqError::Ok as i32
            } else {
                PqError::VerifyFailed as i32
            }
        }
        "ml-dsa-65" => {
            let key = match ml_dsa_65::PublicKey::from_bytes(pk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            let signature = match ml_dsa_65::DetachedSignature::from_bytes(sig) {
                Ok(sig) => sig,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if ml_dsa_65::verify_detached_signature(&signature, msg, &key).is_ok() {
                PqError::Ok as i32
            } else {
                PqError::VerifyFailed as i32
            }
        }
        "ml-dsa-87" => {
            let key = match ml_dsa_87::PublicKey::from_bytes(pk) {
                Ok(key) => key,
                Err(_) => return PqError::InvalidKey as i32,
            };
            let signature = match ml_dsa_87::DetachedSignature::from_bytes(sig) {
                Ok(sig) => sig,
                Err(_) => return PqError::InvalidKey as i32,
            };
            if ml_dsa_87::verify_detached_signature(&signature, msg, &key).is_ok() {
                PqError::Ok as i32
            } else {
                PqError::VerifyFailed as i32
            }
        }
        "sphincs+-sha2-128f-simple" => verify_impl::<
            sphincssha2128fsimple::PublicKey,
            sphincssha2128fsimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2128fsimple::verify_detached_signature,
            sphincssha2128fsimple::public_key_bytes(),
            sphincssha2128fsimple::signature_bytes(),
        ),
        "sphincs+-sha2-128s-simple" => verify_impl::<
            sphincssha2128ssimple::PublicKey,
            sphincssha2128ssimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2128ssimple::verify_detached_signature,
            sphincssha2128ssimple::public_key_bytes(),
            sphincssha2128ssimple::signature_bytes(),
        ),
        "sphincs+-sha2-192f-simple" => verify_impl::<
            sphincssha2192fsimple::PublicKey,
            sphincssha2192fsimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2192fsimple::verify_detached_signature,
            sphincssha2192fsimple::public_key_bytes(),
            sphincssha2192fsimple::signature_bytes(),
        ),
        "sphincs+-sha2-192s-simple" => verify_impl::<
            sphincssha2192ssimple::PublicKey,
            sphincssha2192ssimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2192ssimple::verify_detached_signature,
            sphincssha2192ssimple::public_key_bytes(),
            sphincssha2192ssimple::signature_bytes(),
        ),
        "sphincs+-sha2-256f-simple" => verify_impl::<
            sphincssha2256fsimple::PublicKey,
            sphincssha2256fsimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2256fsimple::verify_detached_signature,
            sphincssha2256fsimple::public_key_bytes(),
            sphincssha2256fsimple::signature_bytes(),
        ),
        "sphincs+-sha2-256s-simple" => verify_impl::<
            sphincssha2256ssimple::PublicKey,
            sphincssha2256ssimple::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            sphincssha2256ssimple::verify_detached_signature,
            sphincssha2256ssimple::public_key_bytes(),
            sphincssha2256ssimple::signature_bytes(),
        ),
        _ => PqError::UnsupportedScheme as i32,
    }
}

fn keypair_impl<Pk, Sk>(
    keys: (Pk, Sk),
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32
where
    Pk: PublicKey,
    Sk: SecretKey,
{
    let (pk, sk) = keys;
    // SAFETY: exported fn checked all pointers non-null.
    unsafe {
        write_out_pair(
            pk.as_bytes(),
            pub_key,
            pub_key_len,
            sk.as_bytes(),
            priv_key,
            priv_key_len,
        )
    }
}

fn sign_impl<Sk, Sig>(
    sk_bytes: &[u8],
    msg: &[u8],
    sig_out: *mut u8,
    sig_len: *mut u32,
    sign_fn: fn(&[u8], &Sk) -> Sig,
    expected_sk_len: usize,
    expected_sig_len: usize,
) -> i32
where
    Sk: SecretKey,
    Sig: DetachedSignature,
{
    if sk_bytes.len() != expected_sk_len {
        return PqError::InvalidKey as i32;
    }
    let sk = match Sk::from_bytes(sk_bytes) {
        Ok(sk) => sk,
        Err(_) => return PqError::InvalidKey as i32,
    };
    if !unsafe { output_capacity(sig_len, expected_sig_len) } {
        return PqError::BufferTooSmall as i32;
    }
    let sig = sign_fn(msg, &sk);
    let sig_bytes = sig.as_bytes();
    unsafe { write_out(sig_bytes, sig_out, sig_len) }
}

fn verify_impl<Pk, Sig, E, F>(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
    verify_fn: F,
    expected_pk_len: usize,
    expected_sig_len: usize,
) -> i32
where
    Pk: PublicKey,
    Sig: DetachedSignature,
    F: Fn(&Sig, &[u8], &Pk) -> core::result::Result<(), E>,
    E: core::fmt::Debug,
{
    // Exact lengths: pqcrypto's DetachedSignature::from_bytes accepts
    // truncated signatures, which would otherwise surface as
    // VerifyFailed instead of InvalidKey.
    if pk_bytes.len() != expected_pk_len || sig_bytes.len() != expected_sig_len {
        return PqError::InvalidKey as i32;
    }
    let pk = match Pk::from_bytes(pk_bytes) {
        Ok(pk) => pk,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let sig = match Sig::from_bytes(sig_bytes) {
        Ok(sig) => sig,
        Err(_) => return PqError::InvalidKey as i32,
    };
    if verify_fn(&sig, msg, &pk).is_ok() {
        PqError::Ok as i32
    } else {
        PqError::VerifyFailed as i32
    }
}

/// Two-buffer variant (keypair): checks both capacities before writing
/// either buffer, so a too-small call leaves both buffers untouched and
/// reports both required lengths.
///
/// # Safety
/// Same contract as `write_out` for both buffers.
unsafe fn write_out_pair(
    a: &[u8],
    a_out: *mut u8,
    a_len: *mut u32,
    b: &[u8],
    b_out: *mut u8,
    b_len: *mut u32,
) -> i32 {
    if !pair_capacity(a_len, a.len(), b_len, b.len()) {
        return PqError::BufferTooSmall as i32;
    }
    ptr::copy_nonoverlapping(a.as_ptr(), a_out, a.len());
    ptr::copy_nonoverlapping(b.as_ptr(), b_out, b.len());
    *a_len = a.len() as u32;
    *b_len = b.len() as u32;
    PqError::Ok as i32
}

fn cstr_to_lower(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    const MSG: &[u8] = b"nusa pq ffi roundtrip";

    fn pq_keypair(scheme: &str) -> (Vec<u8>, Vec<u8>) {
        let scheme_c = CString::new(scheme).unwrap();
        let mut pk = vec![0u8; 8192];
        let mut sk = vec![0u8; 8192];
        let mut pk_len = pk.len() as u32;
        let mut sk_len = sk.len() as u32;
        let rc = nusa_pq_keypair(
            scheme_c.as_ptr(),
            pk.as_mut_ptr(),
            &mut pk_len,
            sk.as_mut_ptr(),
            &mut sk_len,
        );
        assert_eq!(rc, NUSA_PQ_OK, "keypair {scheme}");
        pk.truncate(pk_len as usize);
        sk.truncate(sk_len as usize);
        (pk, sk)
    }

    fn pq_sign(scheme: &str, sk: &[u8], msg: &[u8]) -> Vec<u8> {
        let scheme_c = CString::new(scheme).unwrap();
        // Largest supported signature is SPHINCS+-SHA2-256f (49856 B).
        let mut sig = vec![0u8; 65536];
        let mut sig_len = sig.len() as u32;
        let rc = nusa_pq_sign(
            scheme_c.as_ptr(),
            msg.as_ptr(),
            msg.len() as u32,
            sk.as_ptr(),
            sk.len() as u32,
            sig.as_mut_ptr(),
            &mut sig_len,
        );
        assert_eq!(rc, NUSA_PQ_OK, "sign {scheme}");
        sig.truncate(sig_len as usize);
        sig
    }

    fn pq_verify(scheme: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
        let scheme_c = CString::new(scheme).unwrap();
        nusa_pq_verify(
            scheme_c.as_ptr(),
            msg.as_ptr(),
            msg.len() as u32,
            pk.as_ptr(),
            pk.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
        )
    }

    fn ed_keypair() -> (Vec<u8>, Vec<u8>) {
        let mut pk = vec![0u8; 32];
        let mut sk = vec![0u8; 32];
        let mut pk_len = 32u32;
        let mut sk_len = 32u32;
        assert_eq!(
            nusa_ed25519_keypair(pk.as_mut_ptr(), &mut pk_len, sk.as_mut_ptr(), &mut sk_len),
            NUSA_PQ_OK
        );
        assert_eq!((pk_len, sk_len), (32, 32));
        (pk, sk)
    }

    fn ed_sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; 64];
        let mut sig_len = 64u32;
        assert_eq!(
            nusa_ed25519_sign(
                msg.as_ptr(),
                msg.len() as u32,
                sk.as_ptr(),
                sk.len() as u32,
                sig.as_mut_ptr(),
                &mut sig_len
            ),
            NUSA_PQ_OK
        );
        assert_eq!(sig_len, 64);
        sig
    }

    fn ed_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
        nusa_ed25519_verify(
            msg.as_ptr(),
            msg.len() as u32,
            pk.as_ptr(),
            pk.len() as u32,
            sig.as_ptr(),
            sig.len() as u32,
        )
    }

    #[test]
    fn ml_dsa_44_roundtrip() {
        let (pk, sk) = pq_keypair("ml-dsa-44");
        assert_eq!(pk.len(), ml_dsa_44::public_key_bytes());
        assert_eq!(sk.len(), ml_dsa_44::secret_key_bytes());
        let sig = pq_sign("ml-dsa-44", &sk, MSG);
        assert_eq!(sig.len(), ml_dsa_44::signature_bytes());
        assert_eq!(pq_verify("ml-dsa-44", &pk, MSG, &sig), NUSA_PQ_OK);
        assert_eq!(
            pq_verify("ML-DSA-44", &pk, MSG, &sig),
            NUSA_PQ_OK,
            "case-insensitive"
        );
    }

    #[test]
    fn ml_dsa_65_and_5_roundtrip() {
        for scheme in ["ml-dsa-65", "ml-dsa-87"] {
            let (pk, sk) = pq_keypair(scheme);
            let sig = pq_sign(scheme, &sk, MSG);
            assert_eq!(pq_verify(scheme, &pk, MSG, &sig), NUSA_PQ_OK, "{scheme}");
        }
    }

    #[test]
    fn ml_dsa_44_tamper_rejected() {
        let (pk, sk) = pq_keypair("ml-dsa-44");
        let sig = pq_sign("ml-dsa-44", &sk, MSG);
        let mut bad_msg = MSG.to_vec();
        bad_msg[0] ^= 0x01;
        assert_eq!(
            pq_verify("ml-dsa-44", &pk, &bad_msg, &sig),
            NUSA_PQ_VERIFY_FAILED
        );
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert_eq!(
            pq_verify("ml-dsa-44", &pk, MSG, &bad_sig),
            NUSA_PQ_VERIFY_FAILED
        );
        let (other_pk, _) = pq_keypair("ml-dsa-44");
        assert_eq!(
            pq_verify("ml-dsa-44", &other_pk, MSG, &sig),
            NUSA_PQ_VERIFY_FAILED
        );
    }

    #[test]
    fn sphincs_sha2_128f_roundtrip_and_tamper() {
        let scheme = "sphincs+-sha2-128f-simple";
        let (pk, sk) = pq_keypair(scheme);
        assert_eq!(pk.len(), sphincssha2128fsimple::public_key_bytes());
        assert_eq!(sk.len(), sphincssha2128fsimple::secret_key_bytes());
        let sig = pq_sign(scheme, &sk, MSG);
        assert_eq!(sig.len(), sphincssha2128fsimple::signature_bytes());
        assert_eq!(pq_verify(scheme, &pk, MSG, &sig), NUSA_PQ_OK);
        let mut bad_msg = MSG.to_vec();
        bad_msg[0] ^= 0x01;
        assert_eq!(
            pq_verify(scheme, &pk, &bad_msg, &sig),
            NUSA_PQ_VERIFY_FAILED
        );
        let mut bad_sig = sig.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0x01;
        assert_eq!(pq_verify(scheme, &pk, MSG, &bad_sig), NUSA_PQ_VERIFY_FAILED);
    }

    #[test]
    fn strict_ed25519_rejects_small_order_public_key_and_r() {
        // Public mathematical identity-point fixture; no real key or asset.
        let mut weak_public = [0u8; 32];
        weak_public[0] = 1;
        let mut weak_sig = [0u8; 64];
        weak_sig[0] = 1;
        for msg in [b"fixture A".as_slice(), b"fixture B".as_slice()] {
            assert_eq!(
                nusa_ed25519_verify(
                    msg.as_ptr(),
                    msg.len() as u32,
                    weak_public.as_ptr(),
                    32,
                    weak_sig.as_ptr(),
                    64
                ),
                NUSA_PQ_VERIFY_FAILED,
                "small-order key and R must not verify"
            );
        }
    }

    #[test]
    fn ed25519_roundtrip_and_public_from_seed() {
        let (pk, sk) = ed_keypair();
        let sig = ed_sign(&sk, MSG);
        assert_eq!(ed_verify(&pk, MSG, &sig), NUSA_PQ_OK);
        // Private key is the seed: deriving from it reproduces the pk.
        let mut derived = vec![0u8; 32];
        let mut derived_len = 32u32;
        assert_eq!(
            nusa_ed25519_public_from_seed(
                sk.as_ptr(),
                sk.len() as u32,
                derived.as_mut_ptr(),
                &mut derived_len
            ),
            NUSA_PQ_OK
        );
        assert_eq!(derived, pk);
    }

    #[test]
    fn ed25519_tamper_rejected() {
        let (pk, sk) = ed_keypair();
        let sig = ed_sign(&sk, MSG);
        let mut bad_msg = MSG.to_vec();
        bad_msg[0] ^= 0x01;
        assert_eq!(ed_verify(&pk, &bad_msg, &sig), NUSA_PQ_VERIFY_FAILED);
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        assert_eq!(ed_verify(&pk, MSG, &bad_sig), NUSA_PQ_VERIFY_FAILED);
    }

    #[test]
    fn null_pointer_misuse_returns_code_without_crash() {
        let (pk, sk) = pq_keypair("ml-dsa-44");
        let sig = pq_sign("ml-dsa-44", &sk, MSG);
        let scheme = CString::new("ml-dsa-44").unwrap();
        let mut buf = vec![0u8; 8192];
        let mut len = buf.len() as u32;
        assert_eq!(
            nusa_ed25519_keypair(ptr::null_mut(), &mut len, buf.as_mut_ptr(), &mut len),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_keypair(
                buf.as_mut_ptr(),
                ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_keypair(buf.as_mut_ptr(), &mut len, ptr::null_mut(), &mut len),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_keypair(
                buf.as_mut_ptr(),
                &mut len,
                buf.as_mut_ptr(),
                ptr::null_mut()
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_public_from_seed(ptr::null(), 32, buf.as_mut_ptr(), &mut len),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_sign(ptr::null(), 3, sk.as_ptr(), 32, buf.as_mut_ptr(), &mut len),
            NUSA_PQ_NULL_PTR,
            "null msg, non-zero len"
        );
        assert_eq!(
            nusa_ed25519_sign(
                MSG.as_ptr(),
                MSG.len() as u32,
                ptr::null(),
                32,
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_sign(
                MSG.as_ptr(),
                MSG.len() as u32,
                sk.as_ptr(),
                32,
                ptr::null_mut(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_verify(
                MSG.as_ptr(),
                MSG.len() as u32,
                ptr::null(),
                32,
                sig.as_ptr(),
                64
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_ed25519_verify(ptr::null(), 3, pk.as_ptr(), 32, sig.as_ptr(), 64),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_keypair(
                ptr::null(),
                buf.as_mut_ptr(),
                &mut len,
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_keypair(
                scheme.as_ptr(),
                ptr::null_mut(),
                &mut len,
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_sign(
                scheme.as_ptr(),
                ptr::null(),
                3,
                sk.as_ptr(),
                sk.len() as u32,
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_sign(
                ptr::null(),
                MSG.as_ptr(),
                MSG.len() as u32,
                sk.as_ptr(),
                sk.len() as u32,
                buf.as_mut_ptr(),
                &mut len
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_verify(
                scheme.as_ptr(),
                MSG.as_ptr(),
                MSG.len() as u32,
                pk.as_ptr(),
                pk.len() as u32,
                ptr::null(),
                sig.len() as u32
            ),
            NUSA_PQ_NULL_PTR
        );
        assert_eq!(
            nusa_pq_verify(
                ptr::null(),
                MSG.as_ptr(),
                MSG.len() as u32,
                pk.as_ptr(),
                pk.len() as u32,
                sig.as_ptr(),
                sig.len() as u32
            ),
            NUSA_PQ_NULL_PTR
        );
        // Null msg with zero length is a valid empty message.
        let (epk, esk) = ed_keypair();
        let mut esig = vec![0u8; 64];
        let mut esig_len = 64u32;
        assert_eq!(
            nusa_ed25519_sign(
                ptr::null(),
                0,
                esk.as_ptr(),
                32,
                esig.as_mut_ptr(),
                &mut esig_len
            ),
            NUSA_PQ_OK
        );
        assert_eq!(
            nusa_ed25519_verify(ptr::null(), 0, epk.as_ptr(), 32, esig.as_ptr(), 64),
            NUSA_PQ_OK
        );
    }

    #[test]
    fn all_schemes_capacity_query_preserves_buffers_and_error_precedence() {
        for (name, pk_size, sk_size, sig_size) in [
            ("ml-dsa-44", 1312u32, 32u32, 2420u32),
            ("ml-dsa-65", 1952, 32, 3309),
            ("ml-dsa-87", 2592, 32, 4627),
            ("sphincs+-sha2-128f-simple", 32, 64, 17088),
            ("sphincs+-sha2-128s-simple", 32, 64, 7856),
            ("sphincs+-sha2-192f-simple", 48, 96, 35664),
            ("sphincs+-sha2-192s-simple", 48, 96, 16224),
            ("sphincs+-sha2-256f-simple", 64, 128, 49856),
            ("sphincs+-sha2-256s-simple", 64, 128, 29792),
        ] {
            let scheme = CString::new(name).unwrap();
            // Both arrays are caller-owned, disjoint and sized to their
            // declared capacities, even for one-sided shortages.
            let mut pk = vec![0xa5; pk_size as usize];
            let mut sk = vec![0x5a; sk_size as usize];
            for (mut a, mut b) in [(0, 0), (pk_size - 1, sk_size), (pk_size, sk_size - 1)] {
                assert_eq!(
                    nusa_pq_keypair(
                        scheme.as_ptr(),
                        pk.as_mut_ptr(),
                        &mut a,
                        sk.as_mut_ptr(),
                        &mut b
                    ),
                    NUSA_PQ_BUFFER_TOO_SMALL,
                    "{name}"
                );
                assert_eq!((a, b), (pk_size, sk_size));
                assert!(pk.iter().all(|byte| *byte == 0xa5));
                assert!(sk.iter().all(|byte| *byte == 0x5a));
            }
            let mut sig = [0xaa];
            let mut size = 0;
            // Arbitrary disposable key-format bytes used only for capacity
            // and length validation; never used to claim a valid signature.
            assert_eq!(
                nusa_pq_sign(
                    scheme.as_ptr(),
                    MSG.as_ptr(),
                    MSG.len() as u32,
                    sk.as_ptr(),
                    sk_size,
                    sig.as_mut_ptr(),
                    &mut size
                ),
                NUSA_PQ_BUFFER_TOO_SMALL
            );
            assert_eq!((size, sig), (sig_size, [0xaa]));
            size = 0;
            assert_eq!(
                nusa_pq_sign(
                    scheme.as_ptr(),
                    MSG.as_ptr(),
                    MSG.len() as u32,
                    sk.as_ptr(),
                    sk_size - 1,
                    sig.as_mut_ptr(),
                    &mut size
                ),
                NUSA_PQ_INVALID_KEY
            );
            assert_eq!((size, sig), (0, [0xaa]));
            assert_eq!(
                nusa_pq_sign(
                    scheme.as_ptr(),
                    ptr::null(),
                    1,
                    sk.as_ptr(),
                    sk_size,
                    sig.as_mut_ptr(),
                    &mut size
                ),
                NUSA_PQ_NULL_PTR
            );
            assert_eq!((size, sig), (0, [0xaa]));
        }
        let mut a = [0xa5];
        let mut b = [0x5a];
        let (mut al, mut bl) = (0, 0);
        let unknown = CString::new("unknown-scheme").unwrap();
        assert_eq!(
            nusa_pq_keypair(
                unknown.as_ptr(),
                a.as_mut_ptr(),
                &mut al,
                b.as_mut_ptr(),
                &mut bl
            ),
            NUSA_PQ_UNSUPPORTED_SCHEME
        );
        assert_eq!((al, bl, a, b), (0, 0, [0xa5], [0x5a]));

        let seed = [0x33; 32];
        assert_eq!(
            nusa_ed25519_public_from_seed(seed.as_ptr(), 32, a.as_mut_ptr(), &mut al),
            NUSA_PQ_BUFFER_TOO_SMALL
        );
        assert_eq!((al, a), (32, [0xa5]));
        assert_eq!(
            nusa_ed25519_sign(
                MSG.as_ptr(),
                MSG.len() as u32,
                seed.as_ptr(),
                32,
                b.as_mut_ptr(),
                &mut bl
            ),
            NUSA_PQ_BUFFER_TOO_SMALL
        );
        assert_eq!((bl, b), (64, [0x5a]));
    }

    #[test]
    fn undersized_legacy_sign_does_not_call_signer() {
        fn must_not_sign(
            _: &[u8],
            _: &sphincssha2128ssimple::SecretKey,
        ) -> sphincssha2128ssimple::DetachedSignature {
            panic!("undersized output must not call the signer");
        }
        let key = vec![0x57; sphincssha2128ssimple::secret_key_bytes()];
        let mut out = [0xa5];
        let mut len = 0;
        assert_eq!(
            sign_impl(
                &key,
                MSG,
                out.as_mut_ptr(),
                &mut len,
                must_not_sign,
                sphincssha2128ssimple::secret_key_bytes(),
                sphincssha2128ssimple::signature_bytes()
            ),
            NUSA_PQ_BUFFER_TOO_SMALL
        );
        assert_eq!(len as usize, sphincssha2128ssimple::signature_bytes());
        assert_eq!(out, [0xa5]);
    }

    #[test]
    fn buffer_too_small_reports_required_and_writes_nothing() {
        let scheme = CString::new("ml-dsa-44").unwrap();
        let mut pk = vec![0xA5u8; 16];
        let mut sk = vec![0x5Au8; 16];
        let mut pk_len = pk.len() as u32;
        let mut sk_len = sk.len() as u32;
        let rc = nusa_pq_keypair(
            scheme.as_ptr(),
            pk.as_mut_ptr(),
            &mut pk_len,
            sk.as_mut_ptr(),
            &mut sk_len,
        );
        assert_eq!(rc, NUSA_PQ_BUFFER_TOO_SMALL);
        assert_eq!(pk_len as usize, ml_dsa_44::public_key_bytes());
        assert_eq!(sk_len as usize, ml_dsa_44::secret_key_bytes());
        assert!(pk.iter().all(|&b| b == 0xA5), "pk buffer was written");
        assert!(sk.iter().all(|&b| b == 0x5A), "sk buffer was written");
        // Retry with exactly the reported sizes succeeds.
        let mut pk = vec![0u8; pk_len as usize];
        let mut sk = vec![0u8; sk_len as usize];
        assert_eq!(
            nusa_pq_keypair(
                scheme.as_ptr(),
                pk.as_mut_ptr(),
                &mut pk_len,
                sk.as_mut_ptr(),
                &mut sk_len
            ),
            NUSA_PQ_OK
        );
        // Same protocol on sign.
        let mut sig = vec![0xA5u8; 8];
        let mut sig_len = sig.len() as u32;
        let rc = nusa_pq_sign(
            scheme.as_ptr(),
            MSG.as_ptr(),
            MSG.len() as u32,
            sk.as_ptr(),
            sk_len,
            sig.as_mut_ptr(),
            &mut sig_len,
        );
        assert_eq!(rc, NUSA_PQ_BUFFER_TOO_SMALL);
        assert_eq!(sig_len as usize, ml_dsa_44::signature_bytes());
        assert!(sig.iter().all(|&b| b == 0xA5), "sig buffer was written");
        // Ed25519 keypair follows the same protocol.
        let mut epk = vec![0xA5u8; 4];
        let mut esk = vec![0x5Au8; 4];
        let mut epk_len = 4u32;
        let mut esk_len = 4u32;
        assert_eq!(
            nusa_ed25519_keypair(
                epk.as_mut_ptr(),
                &mut epk_len,
                esk.as_mut_ptr(),
                &mut esk_len
            ),
            NUSA_PQ_BUFFER_TOO_SMALL
        );
        assert_eq!((epk_len, esk_len), (32, 32));
        assert!(epk.iter().all(|&b| b == 0xA5));
        assert!(esk.iter().all(|&b| b == 0x5A));
    }

    #[test]
    fn unsupported_scheme_rejected_including_aes_aliases() {
        let mut buf = vec![0u8; 8192];
        // The -aes aliases used to silently mean the non-AES scheme;
        // Retired legacy names are not aliases of FIPS 204.
        for name in [
            "dilithium2-aes",
            "dilithium3-aes",
            "dilithium5-aes",
            "kyber768",
            "dilithium2",
            "dilithium3",
            "dilithium5",
            "",
        ] {
            let scheme = CString::new(name).unwrap();
            let mut len = buf.len() as u32;
            assert_eq!(
                nusa_pq_keypair(
                    scheme.as_ptr(),
                    buf.as_mut_ptr(),
                    &mut len,
                    buf.as_mut_ptr(),
                    &mut len
                ),
                NUSA_PQ_UNSUPPORTED_SCHEME,
                "{name}"
            );
            let mut len = buf.len() as u32;
            assert_eq!(
                nusa_pq_sign(
                    scheme.as_ptr(),
                    MSG.as_ptr(),
                    MSG.len() as u32,
                    buf.as_ptr(),
                    32,
                    buf.as_mut_ptr(),
                    &mut len
                ),
                NUSA_PQ_UNSUPPORTED_SCHEME,
                "sign {name}"
            );
            assert_eq!(
                nusa_pq_verify(
                    scheme.as_ptr(),
                    MSG.as_ptr(),
                    MSG.len() as u32,
                    buf.as_ptr(),
                    32,
                    buf.as_ptr(),
                    64
                ),
                NUSA_PQ_UNSUPPORTED_SCHEME,
                "verify {name}"
            );
        }
    }

    #[test]
    fn invalid_key_lengths_rejected() {
        let (pk, sk) = pq_keypair("ml-dsa-44");
        let sig = pq_sign("ml-dsa-44", &sk, MSG);
        let scheme = CString::new("ml-dsa-44").unwrap();
        let mut out = vec![0u8; 8192];
        let mut out_len = out.len() as u32;
        assert_eq!(
            nusa_pq_sign(
                scheme.as_ptr(),
                MSG.as_ptr(),
                MSG.len() as u32,
                sk.as_ptr(),
                (sk.len() - 1) as u32,
                out.as_mut_ptr(),
                &mut out_len
            ),
            NUSA_PQ_INVALID_KEY
        );
        assert_eq!(
            pq_verify("ml-dsa-44", &pk[..pk.len() - 1], MSG, &sig),
            NUSA_PQ_INVALID_KEY
        );
        assert_eq!(
            pq_verify("ml-dsa-44", &pk, MSG, &sig[..sig.len() - 1]),
            NUSA_PQ_INVALID_KEY
        );
        // Oversized inputs are rejected too, not silently truncated.
        let mut long_sig = sig.clone();
        long_sig.push(0);
        assert_eq!(
            pq_verify("ml-dsa-44", &pk, MSG, &long_sig),
            NUSA_PQ_INVALID_KEY
        );
        let (epk, esk) = ed_keypair();
        let esig = ed_sign(&esk, MSG);
        assert_eq!(ed_verify(&epk[..31], MSG, &esig), NUSA_PQ_INVALID_KEY);
        assert_eq!(ed_verify(&epk, MSG, &esig[..63]), NUSA_PQ_INVALID_KEY);
        let mut buf = vec![0u8; 64];
        let mut buf_len = 64u32;
        assert_eq!(
            nusa_ed25519_sign(
                MSG.as_ptr(),
                MSG.len() as u32,
                esk.as_ptr(),
                31,
                buf.as_mut_ptr(),
                &mut buf_len
            ),
            NUSA_PQ_INVALID_KEY
        );
        assert_eq!(
            nusa_ed25519_public_from_seed(esk.as_ptr(), 31, buf.as_mut_ptr(), &mut buf_len),
            NUSA_PQ_INVALID_KEY
        );
    }
}
