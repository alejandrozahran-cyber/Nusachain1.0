//! Honest in-memory execution benchmark: sequential vs batched
//! executor on identical signed tx sets.
//!
//! These are in-memory execution numbers, NOT finalized network TPS.
//! Official finalized TPS: scripts/benchmark_tps.py.
//!
//! Run: cargo run --release --example benchmark_comparison [tx_count]

use nusa_chain::core::benchmark::run_in_memory_benchmark;

#[tokio::main]
async fn main() {
    let count: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    println!("In-memory execution benchmark ({count} signed native transfers)");
    println!("Label: in-memory execution, not finalized network TPS\n");
    for r in run_in_memory_benchmark(count).await {
        println!(
            "{:<22} {:>6} ok / {} failed  {:>9.2} ms  {:>12.0} tx/s",
            r.name,
            r.successful_transactions,
            r.failed_transactions,
            r.elapsed_ms,
            r.transactions_per_second
        );
    }
}
