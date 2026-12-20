//! Honest in-memory execution benchmark.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! benchmark reported theoretical constants (50_000 TPS, 16 shards,
//! 800_000 TPS with sharding) that measured nothing. This module only
//! reports what it actually ran: signed native transfers executed
//! against an in-memory [`WorldState`], timed end to end.
//!
//! These numbers are **in-memory execution throughput**, not
//! finalized network TPS. The official finalized-TPS measure remains
//! `scripts/benchmark_tps.py` (multi-validator, convergence checked).
//! Never quote numbers from here as chain TPS.

use super::executor::TransactionExecutor;
use super::executor_batched::BatchedExecutor;
use super::nusa_tx::{sign_nusa_tx, NusaTxV1};
use super::state::WorldState;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub name: String,
    /// What was actually measured, e.g. "in-memory execution".
    pub label: String,
    pub total_transactions: usize,
    pub successful_transactions: usize,
    pub failed_transactions: usize,
    pub elapsed_ms: f64,
    pub transactions_per_second: f64,
}

fn bench_txs(count: usize) -> (String, Vec<NusaTxV1>) {
    let key = SigningKey::from_bytes(&[31u8; 32]);
    let sender = NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes());
    let recipient =
        NusaTxV1::address_from_pubkey(&SigningKey::from_bytes(&[32u8; 32]).verifying_key().to_bytes());
    let txs = (0..count as u64)
        .map(|seq| sign_nusa_tx(&key, recipient.clone(), 1, 1, seq, vec![], 1_313_376_900))
        .collect();
    (sender, txs)
}

async fn seeded(count: usize) -> (Arc<WorldState>, Vec<NusaTxV1>) {
    let (sender, txs) = bench_txs(count);
    let state = Arc::new(WorldState::new_in_memory());
    state
        .create_account(sender, (count as u128) * 2 + 1_000)
        .await;
    (state, txs)
}

fn result(name: &str, total: usize, ok: usize, start: Instant) -> BenchmarkResult {
    let elapsed = start.elapsed();
    BenchmarkResult {
        name: name.to_string(),
        label: "in-memory execution (not finalized network TPS)".to_string(),
        total_transactions: total,
        successful_transactions: ok,
        failed_transactions: total - ok,
        elapsed_ms: elapsed.as_secs_f64() * 1_000.0,
        transactions_per_second: total as f64 / elapsed.as_secs_f64(),
    }
}

/// Run sequential vs batched in-memory execution on identical signed
/// tx sets and return measured results.
pub async fn run_in_memory_benchmark(tx_count: usize) -> Vec<BenchmarkResult> {
    let (state, txs) = seeded(tx_count).await;
    let start = Instant::now();
    let receipts = TransactionExecutor::new(state).execute_batch(txs, 1).await;
    let sequential = result(
        "sequential executor",
        tx_count,
        receipts.iter().filter(|r| r.status).count(),
        start,
    );

    let (state, txs) = seeded(tx_count).await;
    let start = Instant::now();
    let receipts = BatchedExecutor::new(state).execute_batched(txs, 1).await;
    let batched = result(
        "batched executor",
        tx_count,
        receipts.iter().filter(|r| r.status).count(),
        start,
    );

    vec![sequential, batched]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn benchmark_measures_real_execution() {
        let results = run_in_memory_benchmark(200).await;
        assert_eq!(results.len(), 2);
        for r in &results {
            assert_eq!(r.total_transactions, 200);
            assert_eq!(r.successful_transactions, 200);
            assert_eq!(r.failed_transactions, 0);
            assert!(r.transactions_per_second > 0.0);
            assert!(r.label.contains("not finalized"));
        }
    }
}
