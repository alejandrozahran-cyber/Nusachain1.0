use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use nusa_chain::core::module_log::execute_block_effects;
use nusa_chain::core::nusa_tx::{sign_nusa_tx, sign_nusa_tx_pq, NUSA_CHAIN_ID};
use nusa_chain::core::{NusaTxV1, WorldState};
use nusa_vm::NusaVM;
use zrax_pq_signatures::ml_dsa_44;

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
        let bytes =
            hex::decode(raw.trim_start_matches("0x")).map_err(|_| "bad tx hex".to_string())?;
        let tx = NusaTxV1::decode_raw(&bytes)?;
        tx.validate_chain_id()?;
        tx.verify_signature()?;
        out.push(tx);
    }
    Ok(out)
}

#[tokio::main]
async fn main() {
    println!("=== ZaraX in-memory pipeline benchmark (not chain TPS) ===");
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
        let outcome = execute_block_effects(&state, None, &verified, &[], 1, 1_700_000_001)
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
            "[{} Ed25519 txs] verify_seq={:.0} tx/s ({:.2?}) | verify_par={:.0} tx/s ({:.2?}, {:.2}x) | verify+exec+tx-insert(memory,no ambient/commit/block)={:.0} tx/s ({:.2?})",
            count, seq_tps, seq_elapsed, par_tps, par_elapsed, speedup, full_tps, full_elapsed
        );
    }

    // Batch 27 storage comparison: SAME finalized-block harness
    // (verify + execute_block_effects + insert_transactions
    // inside one ambient block transaction + commit) on the
    // in-memory backend (no durability — the pre-batch-27
    // in-process baseline) vs the embedded-KV backend (redb;
    // commit = one atomic durable batch). Postgres is not
    // measured here: no PG server in this harness, and claiming
    // a number without running it would be dishonest. Numbers
    // are in-process on this machine only, not a public TPS
    // claim.
    {
        let blocks = 5usize;
        let per_block = 1_000usize;
        for backend in ["memory", "kv"] {
            let (sender_addr, recipient_addr, _) = build_ed25519_batch(1, 7);
            let kv_path =
                std::env::temp_dir().join(format!("nusa-tps-bench-kv-{}.redb", std::process::id()));
            let _ = std::fs::remove_file(&kv_path);
            let state = Arc::new(if backend == "kv" {
                WorldState::new_kv(&kv_path).await.expect("kv open")
            } else {
                WorldState::new_in_memory()
            });
            state
                .create_account(sender_addr.clone(), 10_000_000_000)
                .await;
            state.create_account(recipient_addr.clone(), 0).await;
            state.persist_kv().await.expect("persist genesis");

            // Batch 40 honesty fix: signing is client work,
            // NOT node finalized-TPS work — pre-sign every
            // batch BEFORE the timer (the old harness signed
            // inside the timed loop, understating node TPS
            // and mixing client CPU into the number). The
            // timed loop now also inserts the block row +
            // payload, matching the producer's finalized
            // sequence. Still NOT included: BFT voting,
            // network gossip, block-time pacing — this is an
            // in-process execution+persist ceiling, not a
            // public finalized-TPS claim.
            let sender = SigningKey::from_bytes(&[7u8; 32]);
            let pre_signed: Vec<Vec<String>> = (0..blocks)
                .map(|block| {
                    (0..per_block as u64)
                        .map(|i| {
                            let seq = (block * per_block) as u64 + i;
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
                        .collect()
                })
                .collect();
            let mut prev_hash = state.latest_block().await.expect("genesis tip").hash;
            let mut commit_total = std::time::Duration::ZERO;
            let t_all = Instant::now();
            for (block, raw_txs) in pre_signed.iter().enumerate() {
                let verified = NusaTxV1::decode_and_verify_batch(raw_txs).expect("par verify");
                state.begin_ambient_tx().await.expect("begin ambient");
                let outcome = execute_block_effects(
                    &state,
                    None,
                    &verified,
                    &[],
                    (block + 1) as u64,
                    1_700_000_001 + block as i64,
                )
                .await
                .expect("block execution");
                state
                    .insert_transactions((block + 1) as u128, &verified, &outcome.tx_receipts)
                    .await
                    .expect("insert transactions");
                let block_hash = format!("bench-block-{}", block + 1);
                state
                    .insert_block(
                        (block + 1) as u128,
                        &block_hash,
                        &prev_hash,
                        1_700_000_001 + block as i64,
                        per_block,
                    )
                    .await
                    .expect("insert block");
                state
                    .save_block_payload(
                        (block + 1) as u128,
                        &serde_json::json!({"height": block + 1, "tx_count": per_block}),
                    )
                    .await
                    .expect("save payload");
                prev_hash = block_hash;
                let t_commit = Instant::now();
                state.commit_ambient_tx().await.expect("commit ambient");
                commit_total += t_commit.elapsed();
            }
            let elapsed = t_all.elapsed();
            let total = blocks * per_block;
            assert_eq!(
                state.get_balance(&recipient_addr).await,
                Some((total as u128) * 10)
            );
            println!(
                "[storage={}] in-process verify+exec+insert+commit {} blocks x {} tx (no BFT/network/block-time): {:.0} tx/s ({:.2?} total, avg commit {:.2?}/block)",
                backend,
                blocks,
                per_block,
                total as f64 / elapsed.as_secs_f64().max(1e-9),
                elapsed,
                commit_total / blocks as u32
            );
            drop(state);
            let _ = std::fs::remove_file(&kv_path);
        }
    }

    // Hybrid PQ (Ed25519 + ML-DSA-44) parallel verification benchmark.
    let pq_count = 250usize;
    let ed = SigningKey::from_bytes(&[99u8; 32]);
    let to = NusaTxV1::address_from_pubkey(&ed.verifying_key().to_bytes());
    let (pq_pk, pq_sk) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
    let pq_raw: Vec<String> = (0..pq_count as u64)
        .map(|seq| {
            let tx = sign_nusa_tx_pq(
                &ed,
                &pq_pk,
                &pq_sk,
                to.clone(),
                5,
                1,
                seq,
                Vec::new(),
                NUSA_CHAIN_ID,
            )
            .expect("ML-DSA signing failed");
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
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, 0x0a, 0x06,
        0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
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
