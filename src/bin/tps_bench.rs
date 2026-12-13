use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use nusa_chain::core::module_log::execute_block_effects;
use nusa_chain::core::nusa_tx::{sign_nusa_tx, sign_nusa_tx_pq, NUSA_CHAIN_ID};
use nusa_chain::core::{NusaTxV1, WorldState};
use nusa_vm::NusaVM;
use pqcrypto_dilithium::dilithium2;

fn build_ed25519_batch(count: usize, seed: u8) -> (String, String, Vec<String>) {
    let sender = SigningKey::from_bytes(&[seed; 32]);
    let recipient = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
    let sender_addr = NusaTxV1::address_from_pubkey(&sender.verifying_key().to_bytes());
    let recipient_addr = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
    let raw_txs = (0..count as u64)
        .map(|seq| {
            let tx = sign_nusa_tx(
                &sender,
                recipient_addr.clone(),
                10,
                1,
                seq,
                Vec::new(),
                NUSA_CHAIN_ID,
            );
            format!("0x{}", hex::encode(tx.encode_signed()))
        })
        .collect();
    (sender_addr, recipient_addr, raw_txs)
}

fn verify_sequential(raw_txs: &[String]) -> Result<Vec<NusaTxV1>, String> {
    let mut out = Vec::with_capacity(raw_txs.len());
    for raw in raw_txs {
        let bytes = hex::decode(raw.trim_start_matches("0x"))
            .map_err(|_| "bad tx hex".to_string())?;
        let tx = NusaTxV1::decode_raw(&bytes)?;
        tx.validate_chain_id()?;
        tx.verify_signature()?;
        out.push(tx);
    }
    Ok(out)
}

#[tokio::main]
async fn main() {
    println!("=== NUSA Chain High-TPS Benchmark ===");
    println!("Config: rayon_threads={}", rayon::current_num_threads());

    for count in [1_000usize, 2_500usize] {
        let (sender_addr, recipient_addr, raw_txs) = build_ed25519_batch(count, 42);

        let t_seq = Instant::now();
        let seq_txs = verify_sequential(&raw_txs).expect("seq verify");
        let seq_elapsed = t_seq.elapsed();

        let t_par = Instant::now();
        let par_txs = NusaTxV1::decode_and_verify_batch(&raw_txs).expect("par verify");
        let par_elapsed = t_par.elapsed();
        assert_eq!(seq_txs.len(), par_txs.len());

        let state = Arc::new(WorldState::new_in_memory());
        state
            .create_account(sender_addr.clone(), 10_000_000_000)
            .await;
        state.create_account(recipient_addr.clone(), 0).await;

        let t_full = Instant::now();
        let verified = NusaTxV1::decode_and_verify_batch(&raw_txs).expect("par verify");
        let outcome = execute_block_effects(
            &state,
            None,
            &verified,
            &[],
            1,
            1_700_000_001,
        )
        .await
        .expect("block execution");
        state
            .insert_transactions(1, &verified, &outcome.tx_receipts)
            .await
            .expect("insert transactions");
        let full_elapsed = t_full.elapsed();
        assert_eq!(outcome.tx_receipts.len(), count);
        assert_eq!(
            state.get_balance(&recipient_addr).await,
            Some((count as u128) * 10)
        );

        let seq_tps = count as f64 / seq_elapsed.as_secs_f64().max(1e-9);
        let par_tps = count as f64 / par_elapsed.as_secs_f64().max(1e-9);
        let full_tps = count as f64 / full_elapsed.as_secs_f64().max(1e-9);
        let speedup = seq_elapsed.as_secs_f64() / par_elapsed.as_secs_f64().max(1e-9);

        println!(
            "[{} Ed25519 txs] verify_seq={:.0} tx/s ({:.2?}) | verify_par={:.0} tx/s ({:.2?}, {:.2}x) | verify+exec+persist={:.0} tx/s ({:.2?})",
            count, seq_tps, seq_elapsed, par_tps, par_elapsed, speedup, full_tps, full_elapsed
        );
    }

    // Hybrid PQ (Ed25519 + Dilithium2) parallel verification benchmark.
    let pq_count = 250usize;
    let ed = SigningKey::from_bytes(&[99u8; 32]);
    let to = NusaTxV1::address_from_pubkey(&ed.verifying_key().to_bytes());
    let (pq_pk, pq_sk) = dilithium2::keypair();
    let pq_raw: Vec<String> = (0..pq_count as u64)
        .map(|seq| {
            let tx = sign_nusa_tx_pq(&ed, &pq_pk, &pq_sk, to.clone(), 5, 1, seq, Vec::new(), NUSA_CHAIN_ID);
            format!("0x{}", hex::encode(tx.encode_signed()))
        })
        .collect();
    let t_pq_seq = Instant::now();
    verify_sequential(&pq_raw).expect("pq seq verify");
    let pq_seq_elapsed = t_pq_seq.elapsed();
    let t_pq_par = Instant::now();
    NusaTxV1::decode_and_verify_batch(&pq_raw).expect("pq par verify");
    let pq_par_elapsed = t_pq_par.elapsed();
    println!(
        "[{} Hybrid PQ txs] verify_seq={:.0} tx/s ({:.2?}) | verify_par={:.0} tx/s ({:.2?}, {:.2}x)",
        pq_count,
        pq_count as f64 / pq_seq_elapsed.as_secs_f64().max(1e-9),
        pq_seq_elapsed,
        pq_count as f64 / pq_par_elapsed.as_secs_f64().max(1e-9),
        pq_par_elapsed,
        pq_seq_elapsed.as_secs_f64() / pq_par_elapsed.as_secs_f64().max(1e-9)
    );

    // Wasmtime L2 VM cold compile vs LRU cache hit throughput.
    const WASM_RETURN_42: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00,
        0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
    ];
    let vm = NusaVM::new();
    let t_cold = Instant::now();
    let cold_res = vm.execute_with_fuel(WASM_RETURN_42, 10_000).unwrap();
    let cold_elapsed = t_cold.elapsed();
    assert_eq!(cold_res.output, "ok:42");

    let warm_iters = 500usize;
    let t_warm = Instant::now();
    for _ in 0..warm_iters {
        let res = vm.execute_with_fuel(WASM_RETURN_42, 10_000).unwrap();
        assert_eq!(res.output, "ok:42");
    }
    let warm_elapsed = t_warm.elapsed();
    let (hits, misses, len) = vm.cache_stats();
    println!(
        "[L2 WasmVM] cold_compile={:.2?} | warm_cached ({} runs)={:.0} exec/s ({:.2?}) | cache(hits={}, misses={}, len={})",
        cold_elapsed,
        warm_iters,
        warm_iters as f64 / warm_elapsed.as_secs_f64().max(1e-9),
        warm_elapsed,
        hits,
        misses,
        len
    );
}
