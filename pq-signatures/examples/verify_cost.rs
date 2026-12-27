//! Standalone local synthetic public-signature microbenchmark.
//! Not a node profiler or a proposal to change validation. No RPC, files,
//! deployed keys, transactions, consensus state, or live signer.
use fips204::ml_dsa_44 as backend;
use fips204::traits::{SerDes, Verifier};
use std::hint::black_box;
use std::time::Instant;
use zrax_pq_signatures::ml_dsa_44 as wrapper;

const FIXTURES: usize = 8;
const OPS: usize = 256;
const ROUNDS: usize = 5;

fn measure(name: &str, mut operation: impl FnMut(usize)) {
    // Warm only the standalone code path, then measure repeated
    // serial batches. Report per-round means rather than per-op p95.
    for i in 0..FIXTURES * 4 {
        operation(i % FIXTURES);
    }
    let mut means = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let start = Instant::now();
        for i in 0..OPS {
            operation(i % FIXTURES);
        }
        means.push(start.elapsed().as_secs_f64() * 1e6 / OPS as f64);
    }
    means.sort_by(f64::total_cmp);
    println!(
        "{name}: us/op round-mean min={:.2} median={:.2} max={:.2}, rounds={ROUNDS}, ops/round={OPS}",
        means[0],
        means[ROUNDS / 2],
        means[ROUNDS - 1]
    );
}

fn main() {
    // Fixed, disposable test-only seed; never accept a caller's key.
    let sk = wrapper::SecretKey::from_bytes(&[0x42; 32]).expect("fixture seed");
    let pk = sk.public_key();
    let bytes: [u8; 1312] = pk.as_bytes().try_into().expect("fixture public length");
    let decoded = backend::PublicKey::try_from_bytes(bytes).expect("fixture decode");
    let fixtures: Vec<_> = (0..FIXTURES)
        .map(|i| {
            let mut message = [0x5a; 32];
            message[0] = i as u8;
            let sig = wrapper::detached_sign(&message, &sk).expect("fixture signature");
            let sig_bytes: [u8; 2420] =
                sig.as_bytes().try_into().expect("fixture signature length");
            (message, sig, sig_bytes)
        })
        .collect();
    // Ensure both public verification paths agree on every fixture,
    // including a changed message. This never weakens actual verification.
    for (message, sig, sig_bytes) in &fixtures {
        assert!(wrapper::verify_detached_signature(sig, message, &pk).is_ok());
        assert!(decoded.verify(message, sig_bytes, &[]));
        let mut changed = *message;
        changed[31] ^= 1;
        assert!(wrapper::verify_detached_signature(sig, &changed, &pk).is_err());
        assert!(!decoded.verify(&changed, sig_bytes, &[]));
    }
    drop(sk);
    println!("ML-DSA-44, public verification; synthetic fixtures={FIXTURES}");
    measure("wrapper decode+verify", |i| {
        let (msg, sig, _) = &fixtures[i];
        assert!(black_box(wrapper::verify_detached_signature(
            black_box(sig),
            black_box(msg),
            black_box(&pk),
        ))
        .is_ok());
    });
    measure("backend public decode only", |_| {
        let key = backend::PublicKey::try_from_bytes(black_box(bytes)).expect("decode");
        black_box(key);
    });
    measure("backend predecoded verify", |i| {
        let (msg, _, sig) = &fixtures[i];
        assert!(black_box(decoded.verify(
            black_box(msg),
            black_box(sig),
            &[]
        )));
    });
    println!("Standalone timing only; not chain TPS, no integration or cache authorization.");
}
