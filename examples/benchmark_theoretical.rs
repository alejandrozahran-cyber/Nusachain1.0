//! CPU micro-benchmark: parallel vs sequential Ed25519 signature
//! verification. Formerly a "theoretical TPS" simulation; now it only
//! reports what it measures. Signature verification throughput is one
//! component of execution, not chain TPS.
//!
//! Run: cargo run --release --example benchmark_theoretical [count]

use ed25519_dalek::SigningKey;
use nusa_chain::core::gpu_verify::ParallelSignatureVerifier;
use nusa_chain::core::{sign_nusa_tx, NusaTxV1};
use std::time::Instant;

fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let key = SigningKey::from_bytes(&[41u8; 32]);
    let recipient = NusaTxV1::address_from_pubkey(
        &SigningKey::from_bytes(&[42u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let txs: Vec<NusaTxV1> = (0..count as u64)
        .map(|seq| sign_nusa_tx(&key, recipient.clone(), 1, 1, seq, vec![], 1_313_376_900))
        .collect();

    let start = Instant::now();
    let seq_ok = txs
        .iter()
        .filter(|tx| tx.verify_signature().is_ok())
        .count();
    let seq_elapsed = start.elapsed();

    let verifier = ParallelSignatureVerifier::new();
    let start = Instant::now();
    let par_ok = verifier
        .verify_transactions(&txs)
        .iter()
        .filter(|&&ok| ok)
        .count();
    let par_elapsed = start.elapsed();

    println!("Ed25519 signature verification micro-benchmark ({count} txs, CPU only)");
    println!(
        "sequential: {seq_ok} ok in {seq_elapsed:.2?} ({:.0}/s)",
        count as f64 / seq_elapsed.as_secs_f64()
    );
    println!(
        "parallel:   {par_ok} ok in {par_elapsed:.2?} ({:.0}/s)",
        count as f64 / par_elapsed.as_secs_f64()
    );
    assert_eq!(seq_ok, par_ok);
}
