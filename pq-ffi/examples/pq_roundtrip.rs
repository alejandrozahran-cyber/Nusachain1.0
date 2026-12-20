//! Real consumer of the pq-ffi C ABI: keypair -> sign -> verify for
//! Dilithium2, SPHINCS+-SHA2-128f-simple and Ed25519, calling the
//! exported `extern "C"` functions exactly as a C/Flutter consumer
//! would (caller-allocated buffers, `*_len` = capacity in, actual
//! length out).
//!
//! Run: `cargo run -p nusa-pq-ffi --example pq_roundtrip`

use nusa_pq::{
    nusa_ed25519_keypair, nusa_ed25519_sign, nusa_ed25519_verify, nusa_pq_keypair, nusa_pq_sign,
    nusa_pq_verify, NUSA_PQ_OK, NUSA_PQ_VERIFY_FAILED,
};
use std::ffi::CString;

const MSG: &[u8] = b"nusa pq ffi roundtrip";

fn pq_roundtrip(scheme: &str) {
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
    assert_eq!(rc, NUSA_PQ_OK, "{scheme} keypair rc={rc}");
    pk.truncate(pk_len as usize);
    sk.truncate(sk_len as usize);

    let mut sig = vec![0u8; 65536];
    let mut sig_len = sig.len() as u32;
    let rc = nusa_pq_sign(
        scheme_c.as_ptr(),
        MSG.as_ptr(),
        MSG.len() as u32,
        sk.as_ptr(),
        sk.len() as u32,
        sig.as_mut_ptr(),
        &mut sig_len,
    );
    assert_eq!(rc, NUSA_PQ_OK, "{scheme} sign rc={rc}");
    sig.truncate(sig_len as usize);

    let rc = nusa_pq_verify(
        scheme_c.as_ptr(),
        MSG.as_ptr(),
        MSG.len() as u32,
        pk.as_ptr(),
        pk.len() as u32,
        sig.as_ptr(),
        sig.len() as u32,
    );
    assert_eq!(rc, NUSA_PQ_OK, "{scheme} verify rc={rc}");

    // Tampered message must not verify.
    let rc = nusa_pq_verify(
        scheme_c.as_ptr(),
        b"tampered".as_ptr(),
        8,
        pk.as_ptr(),
        pk.len() as u32,
        sig.as_ptr(),
        sig.len() as u32,
    );
    assert_eq!(rc, NUSA_PQ_VERIFY_FAILED, "{scheme} tamper rc={rc}");

    println!(
        "{scheme}: ok (pk={} B, sk={} B, sig={} B, verify=ok, tamper=rejected)",
        pk.len(),
        sk.len(),
        sig.len()
    );
}

fn ed25519_roundtrip() {
    let mut pk = vec![0u8; 32];
    let mut sk = vec![0u8; 32];
    let mut pk_len = 32u32;
    let mut sk_len = 32u32;
    let rc = nusa_ed25519_keypair(pk.as_mut_ptr(), &mut pk_len, sk.as_mut_ptr(), &mut sk_len);
    assert_eq!(rc, NUSA_PQ_OK, "ed25519 keypair rc={rc}");

    let mut sig = vec![0u8; 64];
    let mut sig_len = 64u32;
    let rc = nusa_ed25519_sign(
        MSG.as_ptr(),
        MSG.len() as u32,
        sk.as_ptr(),
        sk.len() as u32,
        sig.as_mut_ptr(),
        &mut sig_len,
    );
    assert_eq!(rc, NUSA_PQ_OK, "ed25519 sign rc={rc}");

    let rc = nusa_ed25519_verify(
        MSG.as_ptr(),
        MSG.len() as u32,
        pk.as_ptr(),
        pk.len() as u32,
        sig.as_ptr(),
        sig.len() as u32,
    );
    assert_eq!(rc, NUSA_PQ_OK, "ed25519 verify rc={rc}");
    println!(
        "ed25519: ok (pk={} B, sk={} B, sig={} B, verify=ok)",
        pk_len, sk_len, sig_len
    );
}

fn main() {
    pq_roundtrip("dilithium2");
    pq_roundtrip("sphincs+-sha2-128f-simple");
    ed25519_roundtrip();
    println!("pq_roundtrip: all ok");
}
