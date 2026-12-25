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

use super::executor::{ExecutorMode, TransactionExecutor};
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

/// Run every executor mode (batch 7) on identical signed tx sets
/// from many independent senders and return measured results.
/// Independent senders are the case optimistic/parallel execution
/// can actually help; same-sender chains are conflict-bound and
/// measured by the equivalence tests, not here.
pub async fn run_in_memory_benchmark(tx_count: usize) -> Vec<BenchmarkResult> {
    const SENDERS: usize = 50;
    let per_sender = (tx_count / SENDERS).max(1);
    let total = per_sender * SENDERS;
    let recipient = NusaTxV1::address_from_pubkey(
        &SigningKey::from_bytes(&[32u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let mut senders = Vec::new();
    let mut txs = Vec::with_capacity(total);
    for i in 0..SENDERS {
        let key = SigningKey::from_bytes(&[(i as u8).wrapping_add(1); 32]);
        senders.push(NusaTxV1::address_from_pubkey(
            &key.verifying_key().to_bytes(),
        ));
        for seq in 0..per_sender as u64 {
            txs.push(sign_nusa_tx(
                &key,
                recipient.clone(),
                1,
                1,
                seq,
                vec![],
                1_313_376_900,
            ));
        }
    }

    let mut results = Vec::new();
    for mode in [
        ExecutorMode::Sequential,
        ExecutorMode::BlockStm,
        ExecutorMode::BlockStmOptimized,
        ExecutorMode::Parallel,
        ExecutorMode::Batched,
        ExecutorMode::Fast,
        ExecutorMode::Mega,
        ExecutorMode::Extreme,
    ] {
        let state = Arc::new(WorldState::new_in_memory());
        for sender in &senders {
            state
                .create_account(sender.clone(), (per_sender as u128) * 2 + 1_000)
                .await;
        }
        let start = Instant::now();
        let receipts = TransactionExecutor::with_mode(state, mode)
            .execute_batch_at(txs.clone(), 1, 0)
            .await;
        results.push(result(
            &format!("{} executor", mode.as_str()),
            total,
            receipts.iter().filter(|r| r.status).count(),
            start,
        ));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn benchmark_measures_real_execution() {
        let results = run_in_memory_benchmark(200).await;
        assert_eq!(results.len(), 8);
        for r in &results {
            assert_eq!(r.total_transactions, 200);
            assert_eq!(r.successful_transactions, 200);
            assert_eq!(r.failed_transactions, 0);
            assert!(r.transactions_per_second > 0.0);
            assert!(r.label.contains("not finalized"));
        }
    }
}
