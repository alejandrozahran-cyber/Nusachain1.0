use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pqcrypto_dilithium::dilithium2;
use pqcrypto_dilithium::dilithium3;
use pqcrypto_dilithium::dilithium5;
use pqcrypto_sphincsplus::sphincssha2128fsimple;
use pqcrypto_sphincsplus::sphincssha2128ssimple;
use pqcrypto_sphincsplus::sphincssha2192fsimple;
use pqcrypto_sphincsplus::sphincssha2192ssimple;
use pqcrypto_sphincsplus::sphincssha2256fsimple;
use pqcrypto_sphincsplus::sphincssha2256ssimple;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use rand_core::OsRng;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::ptr;

#[repr(i32)]
enum PqError {
    Ok = 0,
    NullPtr = 1,
    UnsupportedScheme = 2,
    BufferTooSmall = 3,
    InvalidKey = 4,
    SignFailed = 5,
    VerifyFailed = 6,
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_keypair(
    pub_key: *mut u8,
    pub_key_len: *mut u32,
    priv_key: *mut u8,
    priv_key_len: *mut u32,
) -> i32 {
    if pub_key.is_null() || pub_key_len.is_null() || priv_key.is_null() || priv_key_len.is_null()
    {
        return PqError::NullPtr as i32;
    }
    let mut rng = OsRng;
    let signing_key = SigningKey::generate(&mut rng);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let sk_bytes = signing_key.to_bytes();

    let pk_len = unsafe { *pub_key_len as usize };
    let sk_len = unsafe { *priv_key_len as usize };
    if pk_len < pk_bytes.len() || sk_len < sk_bytes.len() {
        return PqError::BufferTooSmall as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(pk_bytes.as_ptr(), pub_key, pk_bytes.len());
        ptr::copy_nonoverlapping(sk_bytes.as_ptr(), priv_key, sk_bytes.len());
        *pub_key_len = pk_bytes.len() as u32;
        *priv_key_len = sk_bytes.len() as u32;
    }
    PqError::Ok as i32
}

#[no_mangle]
pub extern "C" fn nusa_ed25519_public_from_seed(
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
    let seed_bytes = unsafe { std::slice::from_raw_parts(seed, seed_len as usize) };
    let seed_arr: [u8; 32] = match seed_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let out_len = unsafe { *pub_key_len as usize };
    if out_len < pk_bytes.len() {
        return PqError::BufferTooSmall as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(pk_bytes.as_ptr(), pub_key, pk_bytes.len());
        *pub_key_len = pk_bytes.len() as u32;
    }
    PqError::Ok as i32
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
    if msg.is_null() || priv_key.is_null() || sig_out.is_null() || sig_len.is_null() {
        return PqError::NullPtr as i32;
    }
    if priv_key_len != 32 {
        return PqError::InvalidKey as i32;
    }
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len as usize) };
    let sk_bytes = unsafe { std::slice::from_raw_parts(priv_key, priv_key_len as usize) };
    let seed_arr: [u8; 32] = match sk_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let signing_key = SigningKey::from_bytes(&seed_arr);
    let signature = signing_key.sign(msg);
    let sig_bytes = signature.to_bytes();
    let out_len = unsafe { *sig_len as usize };
    if out_len < sig_bytes.len() {
        return PqError::BufferTooSmall as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(sig_bytes.as_ptr(), sig_out, sig_bytes.len());
        *sig_len = sig_bytes.len() as u32;
    }
    PqError::Ok as i32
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
    if msg.is_null() || pub_key.is_null() || sig.is_null() {
        return PqError::NullPtr as i32;
    }
    if pub_key_len != 32 || sig_len != 64 {
        return PqError::InvalidKey as i32;
    }
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len as usize) };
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
    if pk.verify(msg, &signature).is_ok() {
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

    match scheme.as_str() {
        "dilithium2" | "dilithium2-aes" => keypair_impl(
            dilithium2::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "dilithium3" | "dilithium3-aes" => keypair_impl(
            dilithium3::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
        "dilithium5" | "dilithium5-aes" => keypair_impl(
            dilithium5::keypair(),
            pub_key,
            pub_key_len,
            priv_key,
            priv_key_len,
        ),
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
    if scheme.is_null()
        || msg.is_null()
        || priv_key.is_null()
        || sig_out.is_null()
        || sig_len.is_null()
    {
        return PqError::NullPtr as i32;
    }

    let scheme = match cstr_to_lower(scheme) {
        Some(s) => s,
        None => return PqError::NullPtr as i32,
    };
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len as usize) };
    let sk = unsafe { std::slice::from_raw_parts(priv_key, priv_key_len as usize) };

    match scheme.as_str() {
        "dilithium2" | "dilithium2-aes" => sign_impl::<dilithium2::SecretKey, dilithium2::DetachedSignature>(
            sk,
            msg,
            sig_out,
            sig_len,
            dilithium2::detached_sign,
        ),
        "dilithium3" | "dilithium3-aes" => sign_impl::<dilithium3::SecretKey, dilithium3::DetachedSignature>(
            sk,
            msg,
            sig_out,
            sig_len,
            dilithium3::detached_sign,
        ),
        "dilithium5" | "dilithium5-aes" => sign_impl::<dilithium5::SecretKey, dilithium5::DetachedSignature>(
            sk,
            msg,
            sig_out,
            sig_len,
            dilithium5::detached_sign,
        ),
        "sphincs+-sha2-128f-simple" => sign_impl::<
            sphincssha2128fsimple::SecretKey,
            sphincssha2128fsimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2128fsimple::detached_sign,
        ),
        "sphincs+-sha2-128s-simple" => sign_impl::<
            sphincssha2128ssimple::SecretKey,
            sphincssha2128ssimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2128ssimple::detached_sign,
        ),
        "sphincs+-sha2-192f-simple" => sign_impl::<
            sphincssha2192fsimple::SecretKey,
            sphincssha2192fsimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2192fsimple::detached_sign,
        ),
        "sphincs+-sha2-192s-simple" => sign_impl::<
            sphincssha2192ssimple::SecretKey,
            sphincssha2192ssimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2192ssimple::detached_sign,
        ),
        "sphincs+-sha2-256f-simple" => sign_impl::<
            sphincssha2256fsimple::SecretKey,
            sphincssha2256fsimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2256fsimple::detached_sign,
        ),
        "sphincs+-sha2-256s-simple" => sign_impl::<
            sphincssha2256ssimple::SecretKey,
            sphincssha2256ssimple::DetachedSignature,
        >(
            sk,
            msg,
            sig_out,
            sig_len,
            sphincssha2256ssimple::detached_sign,
        ),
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
    if scheme.is_null() || msg.is_null() || pub_key.is_null() || sig.is_null() {
        return PqError::NullPtr as i32;
    }
    let scheme = match cstr_to_lower(scheme) {
        Some(s) => s,
        None => return PqError::NullPtr as i32,
    };
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len as usize) };
    let pk = unsafe { std::slice::from_raw_parts(pub_key, pub_key_len as usize) };
    let sig = unsafe { std::slice::from_raw_parts(sig, sig_len as usize) };

    match scheme.as_str() {
        "dilithium2" | "dilithium2-aes" => verify_impl::<
            dilithium2::PublicKey,
            dilithium2::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            dilithium2::verify_detached_signature,
        ),
        "dilithium3" | "dilithium3-aes" => verify_impl::<
            dilithium3::PublicKey,
            dilithium3::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            dilithium3::verify_detached_signature,
        ),
        "dilithium5" | "dilithium5-aes" => verify_impl::<
            dilithium5::PublicKey,
            dilithium5::DetachedSignature,
            _,
            _,
        >(
            pk,
            msg,
            sig,
            dilithium5::verify_detached_signature,
        ),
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
    let pk_bytes = pk.as_bytes();
    let sk_bytes = sk.as_bytes();
    let pk_len = unsafe { *pub_key_len as usize };
    let sk_len = unsafe { *priv_key_len as usize };

    if pk_len < pk_bytes.len() || sk_len < sk_bytes.len() {
        return PqError::BufferTooSmall as i32;
    }

    unsafe {
        ptr::copy_nonoverlapping(pk_bytes.as_ptr(), pub_key, pk_bytes.len());
        ptr::copy_nonoverlapping(sk_bytes.as_ptr(), priv_key, sk_bytes.len());
        *pub_key_len = pk_bytes.len() as u32;
        *priv_key_len = sk_bytes.len() as u32;
    }
    PqError::Ok as i32
}

fn sign_impl<Sk, Sig>(
    sk_bytes: &[u8],
    msg: &[u8],
    sig_out: *mut u8,
    sig_len: *mut u32,
    sign_fn: fn(&[u8], &Sk) -> Sig,
) -> i32
where
    Sk: SecretKey,
    Sig: DetachedSignature,
{
    let sk = match Sk::from_bytes(sk_bytes) {
        Ok(sk) => sk,
        Err(_) => return PqError::InvalidKey as i32,
    };
    let sig = sign_fn(msg, &sk);
    let sig_bytes = sig.as_bytes();
    let out_len = unsafe { *sig_len as usize };
    if out_len < sig_bytes.len() {
        return PqError::BufferTooSmall as i32;
    }
    unsafe {
        ptr::copy_nonoverlapping(sig_bytes.as_ptr(), sig_out, sig_bytes.len());
        *sig_len = sig_bytes.len() as u32;
    }
    PqError::Ok as i32
}

fn verify_impl<Pk, Sig, E, F>(
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
    verify_fn: F,
) -> i32
where
    Pk: PublicKey,
    Sig: DetachedSignature,
    F: Fn(&Sig, &[u8], &Pk) -> core::result::Result<(), E>,
    E: core::fmt::Debug,
{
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

fn cstr_to_lower(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Some(cstr.to_string_lossy().to_lowercase())
}
