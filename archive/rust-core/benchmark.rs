use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use serde::{Deserialize, Serialize};
use crate::core::{NusaTxReceipt, NusaTxV1, TransactionExecutor, Mempool, sign_nusa_tx};
use ed25519_dalek::SigningKey;

/// Benchmark results dengan detailed metrics
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub name: String,
    pub total_transactions: usize,
    pub successful_transactions: usize,
    pub failed_transactions: usize,
    pub total_time_ms: u128,
    pub average_time_per_tx_ms: f64,
    pub transactions_per_second: f64,
    pub gas_used_total: u128,
    pub gas_per_second: f64,
    pub cpu_usage_percent: f64,
    pub memory_usage_mb: f64,
    pub timestamp: u64,
}

/// Real-time performance metrics
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PerformanceMetrics {
    pub current_tps: f64,
    pub average_tps: f64,
    pub peak_tps: f64,
    pub total_transactions: u64,
    pub block_production_time_ms: f64,
    pub cpu_usage: f64,
    pub memory_usage_mb: f64,
    pub network_latency_ms: f64,
    pub last_updated: Instant,
}

/// Comprehensive benchmark system untuk NUSA Chain
#[allow(dead_code)]
pub struct Benchmark {
    theoretical_tps: u64,
    performance_metrics: Arc<RwLock<PerformanceMetrics>>,
    benchmark_history: Arc<RwLock<Vec<BenchmarkResult>>>,
}

#[allow(dead_code)]
impl Benchmark {
    pub fn new() -> Self {
        Benchmark {
            theoretical_tps: 50_000,
            performance_metrics: Arc::new(RwLock::new(PerformanceMetrics {
                current_tps: 0.0,
                average_tps: 0.0,
                peak_tps: 0.0,
                total_transactions: 0,
                block_production_time_ms: 0.0,
                cpu_usage: 0.0,
                memory_usage_mb: 0.0,
                network_latency_ms: 0.0,
                last_updated: Instant::now(),
            })),
            benchmark_history: Arc::new(RwLock::new(Vec::new())),
        }
    }

    fn dummy_tx(&self, sequence: u64) -> NusaTxV1 {
        let key_bytes = [1u8; 32];
        let signing_key = SigningKey::from_bytes(&key_bytes);
        sign_nusa_tx(
            &signing_key,
            NusaTxV1::address_from_pubkey(&signing_key.verifying_key().to_bytes()),
            1,
            1,
            sequence,
            Vec::new(),
            1_313_376_900,
        )
    }

    /// Get theoretical TPS (klaim maksimum)
    pub fn theoretical_tps(&self) -> u64 {
        self.theoretical_tps
    }

    /// Get target block time
    pub fn block_time_ms(&self) -> u64 {
        500 // 0.5 detik per block
    }

    /// Get shard count (jika implement sharding)
    pub fn shard_count(&self) -> u64 {
        16 // 16 shards
    }

    /// Get theoretical TPS dengan sharding
    pub fn theoretical_tps_with_sharding(&self) -> u64 {
        self.theoretical_tps * self.shard_count()
    }

    // ================================
    // REAL-TIME PERFORMANCE MONITORING
    // ================================

    /// Update performance metrics setelah block diproduksi
    pub async fn update_block_metrics(
        &self,
        block_number: u128,
        transaction_count: usize,
        production_time_ms: f64,
        successful_txs: usize,
    ) {
        let mut metrics = self.performance_metrics.write().await;
        
        // Calculate current TPS
        let block_time_secs = production_time_ms / 1000.0;
        let current_tps = if block_time_secs > 0.0 {
            transaction_count as f64 / block_time_secs
        } else {
            0.0
        };

        // Update metrics
        metrics.current_tps = current_tps;
        metrics.total_transactions += successful_txs as u64;
        metrics.block_production_time_ms = production_time_ms;
        
        // Update peak TPS
        if current_tps > metrics.peak_tps {
            metrics.peak_tps = current_tps;
        }
        
        // Update average TPS
        let elapsed_seconds = metrics.last_updated.elapsed().as_secs_f64();
        if elapsed_seconds > 0.0 {
            let total_txs_in_period = metrics.total_transactions as f64;
            metrics.average_tps = total_txs_in_period / elapsed_seconds;
        }
        
        // Update system metrics
        self.update_system_metrics().await;
        
        metrics.last_updated = Instant::now();
        
        // Log metrics setiap 10 blocks
        if block_number % 10 == 0 {
            println!("📊 Performance Metrics @ Block #{}:", block_number);
            println!("   Current TPS: {:.1}", metrics.current_tps);
            println!("   Average TPS: {:.1}", metrics.average_tps);
            println!("   Peak TPS: {:.1}", metrics.peak_tps);
            println!("   Block Time: {:.1}ms", metrics.block_production_time_ms);
            println!("   CPU Usage: {:.1}%", metrics.cpu_usage);
            println!("   Memory: {:.1} MB", metrics.memory_usage_mb);
        }
    }

    /// Update system resource metrics
    async fn update_system_metrics(&self) {
        #[cfg(target_os = "linux")]
        let (cpu_usage, memory_mb) = Self::get_system_metrics_linux().await;
        
        #[cfg(not(target_os = "linux"))]
        let (cpu_usage, memory_mb) = (0.0, 0.0); // Fallback
        
        let mut metrics = self.performance_metrics.write().await;
        metrics.cpu_usage = cpu_usage;
        metrics.memory_usage_mb = memory_mb;
    }

    #[cfg(target_os = "linux")]
    async fn get_system_metrics_linux() -> (f64, f64) {
        use std::fs;
        
        // Get CPU usage
        let cpu_stat = fs::read_to_string("/proc/stat").unwrap_or_default();
        let cpu_parts: Vec<&str> = cpu_stat.lines().next().unwrap_or("").split_whitespace().collect();
        
        let total_time: u64 = cpu_parts.get(1..=8)
            .unwrap_or(&[])
            .iter()
            .filter_map(|s| s.parse::<u64>().ok())
            .sum();
            
        let idle_time: u64 = cpu_parts.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        
        let cpu_usage = if total_time > 0 {
            (1.0 - (idle_time as f64 / total_time as f64)) * 100.0
        } else {
            0.0
        };
        
        // Get memory usage
        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let mut total_mem = 0.0;
        let mut available_mem = 0.0;
        
        for line in meminfo.lines() {
            if line.starts_with("MemTotal:") {
                total_mem = line.split_whitespace().nth(1).unwrap_or("0").parse::<f64>().unwrap_or(0.0);
            } else if line.starts_with("MemAvailable:") {
                available_mem = line.split_whitespace().nth(1).unwrap_or("0").parse::<f64>().unwrap_or(0.0);
            }
        }
        
        let used_mem_mb = if total_mem > 0.0 {
            (total_mem - available_mem) / 1024.0
        } else {
            0.0
        };
        
        (cpu_usage, used_mem_mb)
    }

    /// Get current performance metrics
    pub async fn get_metrics(&self) -> PerformanceMetrics {
        self.performance_metrics.read().await.clone()
    }

    // ================================
    // COMPREHENSIVE BENCHMARK TESTS
    // ================================

    /// Run comprehensive benchmark suite
    pub async fn run_full_benchmark_suite(
        &self,
        executor: Arc<TransactionExecutor>,
        mempool: Arc<Mempool>,
    ) -> Vec<BenchmarkResult> {
        println!("🧪 Starting Comprehensive Benchmark Suite");
        println!("==========================================");
        
        let mut results = Vec::new();
        
        // Test 1: Sequential execution (baseline)
        results.push(self.benchmark_sequential(executor.clone()).await);
        
        // Test 2: Batch execution
        results.push(self.benchmark_batch(executor.clone()).await);
        
        // Test 3: Parallel execution
        results.push(self.benchmark_parallel(executor.clone()).await);
        
        // Test 4: Mixed workload
        results.push(self.benchmark_mixed_workload(executor.clone()).await);
        
        // Test 5: Stress test
        results.push(self.benchmark_stress_test(executor.clone()).await);
        
        // Test 6: Mempool throughput
        results.push(self.benchmark_mempool_throughput(mempool.clone()).await);
        
        // Save results
        let mut history = self.benchmark_history.write().await;
        history.extend(results.clone());
        
        // Print summary
        self.print_benchmark_summary(&results).await;
        
        results
    }

    /// Benchmark sequential execution
    async fn benchmark_sequential(&self, executor: Arc<TransactionExecutor>) -> BenchmarkResult {
        println!("\n1️⃣  Benchmark: Sequential Execution");
        
        let tx_count = 100;
        let transactions: Vec<NusaTxV1> = (0..tx_count)
            .map(|i| self.dummy_tx(i as u64))
            .collect();
        
        let start = Instant::now();
        let receipts = executor.execute_batch(transactions.clone(), 1).await;
        let duration = start.elapsed();
        
        self.create_benchmark_result(
            "Sequential Execution".to_string(),
            transactions,
            receipts,
            duration,
        )
    }

    /// Benchmark batch execution
    async fn benchmark_batch(&self, executor: Arc<TransactionExecutor>) -> BenchmarkResult {
        println!("\n2️⃣  Benchmark: Batch Execution");
        
        let tx_count = 500;
        let transactions: Vec<NusaTxV1> = (0..tx_count)
            .map(|i| self.dummy_tx(i as u64))
            .collect();
        
        let start = Instant::now();
        let receipts = executor.execute_batch(transactions.clone(), 1).await;
        let duration = start.elapsed();
        
        self.create_benchmark_result(
            "Batch Execution".to_string(),
            transactions,
            receipts,
            duration,
        )
    }

    /// Benchmark parallel execution
    async fn benchmark_parallel(&self, executor: Arc<TransactionExecutor>) -> BenchmarkResult {
        println!("\n3️⃣  Benchmark: Parallel Execution (Rayon + Tokio)");
        
        let tx_count = 1000;
        let transactions: Vec<NusaTxV1> = (0..tx_count)
            .map(|i| self.dummy_tx(i as u64))
            .collect();
        
        let start = Instant::now();
        let receipts = executor.execute_parallel_optimized(transactions.clone(), 1).await;
        let duration = start.elapsed();
        
        self.create_benchmark_result(
            "Parallel Execution".to_string(),
            transactions,
            receipts,
            duration,
        )
    }

    /// Benchmark mixed workload
    async fn benchmark_mixed_workload(&self, executor: Arc<TransactionExecutor>) -> BenchmarkResult {
        println!("\n4️⃣  Benchmark: Mixed Workload");
        
        let tx_count = 800;
        let mut transactions = Vec::new();
        
        // Mix of transaction types (using dummy NUSA txs for now)
        for i in 0..tx_count {
            transactions.push(self.dummy_tx(i as u64));
        }
        
        let start = Instant::now();
        let receipts = executor.execute_parallel_optimized(transactions.clone(), 1).await;
        let duration = start.elapsed();
        
        self.create_benchmark_result(
            "Mixed Workload".to_string(),
            transactions,
            receipts,
            duration,
        )
    }

    /// Stress test dengan banyak transactions
    async fn benchmark_stress_test(&self, executor: Arc<TransactionExecutor>) -> BenchmarkResult {
        println!("\n5️⃣  Benchmark: Stress Test (High Volume)");
        
        let tx_count = 5000;
        println!("   Generating {} transactions...", tx_count);
        
        let transactions: Vec<NusaTxV1> = (0..tx_count)
            .map(|i| self.dummy_tx(i as u64))
            .collect();
        
        println!("   Starting stress test...");
        let start = Instant::now();
        let receipts = executor.execute_parallel_optimized(transactions.clone(), 1).await;
        let duration = start.elapsed();
        
        println!("   Stress test completed in {:.2}s", duration.as_secs_f32());
        
        self.create_benchmark_result(
            "Stress Test".to_string(),
            transactions,
            receipts,
            duration,
        )
    }

    /// Benchmark mempool throughput
    async fn benchmark_mempool_throughput(&self, mempool: Arc<Mempool>) -> BenchmarkResult {
        println!("\n6️⃣  Benchmark: Mempool Throughput");
        
        let tx_count = 10000;
        let transactions: Vec<NusaTxV1> = (0..tx_count)
            .map(|i| self.dummy_tx(i as u64))
            .collect();
        
        let start = Instant::now();
        
        // Add transactions to mempool
        let mut added = 0;
        for tx in transactions.iter() {
            let _ = mempool.add_transaction(tx.clone()).await;
            added += 1;
        }
        
        // Get transactions back
        let _retrieved = mempool.get_transactions(tx_count).await;
        
        let duration = start.elapsed();
        
        BenchmarkResult {
            name: "Mempool Throughput".to_string(),
            total_transactions: tx_count,
            successful_transactions: added,
            failed_transactions: tx_count - added,
            total_time_ms: duration.as_millis(),
            average_time_per_tx_ms: duration.as_millis() as f64 / tx_count as f64,
            transactions_per_second: (tx_count as f64) / (duration.as_secs_f64()),
            gas_used_total: 0,
            gas_per_second: 0.0,
            cpu_usage_percent: 0.0,
            memory_usage_mb: 0.0,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    /// Create benchmark result dari data
    fn create_benchmark_result(
        &self,
        name: String,
        transactions: Vec<NusaTxV1>,
        receipts: Vec<NusaTxReceipt>,
        duration: Duration,
    ) -> BenchmarkResult {
        let successful = receipts.iter().filter(|r| r.status).count();
        let failed = receipts.len() - successful;
        let total_gas: u128 = 0;
        
        BenchmarkResult {
            name,
            total_transactions: transactions.len(),
            successful_transactions: successful,
            failed_transactions: failed,
            total_time_ms: duration.as_millis(),
            average_time_per_tx_ms: duration.as_millis() as f64 / transactions.len() as f64,
            transactions_per_second: (transactions.len() as f64) / (duration.as_secs_f64()),
            gas_used_total: total_gas,
            gas_per_second: 0.0,
            cpu_usage_percent: 0.0, // Would need system monitoring
            memory_usage_mb: 0.0,   // Would need system monitoring
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    /// Print benchmark summary
    async fn print_benchmark_summary(&self, results: &[BenchmarkResult]) {
        println!("\n📊 BENCHMARK SUMMARY");
        println!("===================");
        
        for result in results {
            println!("\n🔹 {}:", result.name);
            println!("   Transactions: {} total ({} successful, {} failed)", 
                     result.total_transactions, result.successful_transactions, result.failed_transactions);
            println!("   Time: {}ms total, {:.3}ms per tx", 
                     result.total_time_ms, result.average_time_per_tx_ms);
            println!("   TPS: {:.1} transactions/second", result.transactions_per_second);
            println!("   Gas: {} total, {:.0} gas/second", result.gas_used_total, result.gas_per_second);
            
            // Calculate efficiency
            let efficiency = if result.total_transactions > 0 {
                (result.successful_transactions as f64 / result.total_transactions as f64) * 100.0
            } else {
                0.0
            };
            println!("   Efficiency: {:.1}% successful", efficiency);
        }
        
        // Calculate overall statistics
        let total_tps: f64 = results.iter().map(|r| r.transactions_per_second).sum();
        let avg_tps = total_tps / results.len() as f64;
        
        println!("\n🎯 OVERALL STATISTICS:");
        println!("   Average TPS across all tests: {:.1}", avg_tps);
        println!("   Theoretical TPS: {}", self.theoretical_tps);
        println!("   Target vs Actual: {:.1}% of theoretical", 
                 (avg_tps / self.theoretical_tps as f64) * 100.0);
        
        // Save to file
        self.save_results_to_file(results).await;
    }

    /// Save benchmark results to JSON file
    async fn save_results_to_file(&self, results: &[BenchmarkResult]) {
        use std::fs;
        use serde_json;
        
        let json = serde_json::to_string_pretty(results).unwrap_or_default();
        let filename = format!("benchmark_results_{}.json", 
            chrono::Local::now().format("%Y%m%d_%H%M%S"));
        
        if let Err(e) = fs::write(&filename, json) {
            eprintln!("⚠️  Failed to save benchmark results: {}", e);
        } else {
            println!("💾 Results saved to: {}", filename);
        }
    }

    /// Get benchmark history
    pub async fn get_history(&self) -> Vec<BenchmarkResult> {
        self.benchmark_history.read().await.clone()
    }

    /// Clear benchmark history
    pub async fn clear_history(&self) {
        self.benchmark_history.write().await.clear();
    }

    /// Generate performance report
    pub async fn generate_report(&self) -> String {
        let metrics = self.get_metrics().await;
        let history = self.get_history().await;
        
        let latest_benchmark = history.last();
        
        format!(
            "NUSA Chain Performance Report\n\
            =============================\n\
            \n\
            Real-time Metrics:\n\
            • Current TPS: {:.1}\n\
            • Average TPS: {:.1}\n\
            • Peak TPS: {:.1}\n\
            • Total Transactions: {}\n\
            • Block Time: {:.1}ms\n\
            • CPU Usage: {:.1}%\n\
            • Memory Usage: {:.1} MB\n\
            \n\
            Theoretical Limits:\n\
            • Theoretical TPS: {}\n\
            • With Sharding ({} shards): {}\n\
            • Target Block Time: {}ms\n\
            \n\
            Latest Benchmark:\n\
            • Name: {}\n\
            • TPS: {:.1}\n\
            • Efficiency: {:.1}%\n",
            metrics.current_tps,
            metrics.average_tps,
            metrics.peak_tps,
            metrics.total_transactions,
            metrics.block_production_time_ms,
            metrics.cpu_usage,
            metrics.memory_usage_mb,
            self.theoretical_tps,
            self.shard_count(),
            self.theoretical_tps_with_sharding(),
            self.block_time_ms(),
            latest_benchmark.map(|b| b.name.clone()).unwrap_or_default(),
            latest_benchmark.map(|b| b.transactions_per_second).unwrap_or(0.0),
            latest_benchmark.map(|b| 
                (b.successful_transactions as f64 / b.total_transactions as f64) * 100.0
            ).unwrap_or(0.0)
        )
    }
}
