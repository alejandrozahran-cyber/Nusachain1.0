// Parallel Execution Benchmarks and Tests
// Unit tests untuk BlockSTM dan parallel execution

#[cfg(test)]
mod tests {
    use crate::core::{NusaTxV1, WorldState, TransactionExecutor};
    use std::sync::Arc;
    use std::time::Instant;

    // Helper function to create test transactions
    fn create_test_transactions(count: usize) -> Vec<NusaTxV1> {
        let mut txs = Vec::new();
        for i in 0..count {
            let from = format!("from_{}", i);
            let to = format!("to_{}", i);
            // Each sender is a distinct account whose sequence starts at
            // 0, so every tx must carry sequence 0. (Previously sequence
            // was `i`, so 99 of 100 txs silently failed sequence checks
            // and the tests only asserted the receipt count.)
            let tx = NusaTxV1 {
                version: 1,
                hash: format!("tx_{}", i),
                from,
                to,
                sequence: 0,
                amount: 1000,
                fee: 10,
                memo: vec![],
                chain_id: 1_313_376_900,
                pubkey: [0u8; 32],
                signature: [0u8; 64],
                pq_pubkey: None,
                pq_signature: None,
                eth_tx_type: None,
                eth_gas_limit: None,
                eth_gas_price: None,
                eth_max_priority_fee_per_gas: None,
                eth_max_fee_per_gas: None,
                secp256k1_signature: None,
                eth_data: Vec::new(),
                eth_create: false,
                eth_access_list: Vec::new(),
            };
            txs.push(tx);
        }
        txs
    }

    // Helper function to setup test state
    async fn setup_test_state(account_count: usize) -> Arc<WorldState> {
        let state = Arc::new(WorldState::new_in_memory());
        
        // Initialize accounts with balance
        for i in 0..account_count {
            let addr = format!("from_{}", i);
            state.set_balance(&addr, 100000).await;
            state.set_sequence(&addr, 0).await;
        }
        
        state
    }

    #[tokio::test]
    async fn test_sequential_execution() {
        let state = setup_test_state(100).await;
        let executor = TransactionExecutor::new(Arc::clone(&state));
        let transactions = create_test_transactions(100);
        
        let start = Instant::now();
        let receipts = executor.execute_batch(transactions, 1).await;
        let duration = start.elapsed();
        
        println!("Sequential execution: {} txs in {:?}", receipts.len(), duration);
        assert_eq!(receipts.len(), 100);
        
        let successful = receipts.iter().filter(|r| r.status).count();
        println!("  Successful: {}/{}", successful, receipts.len());
        assert_eq!(successful, 100, "all txs from distinct funded senders must succeed");
    }

    #[tokio::test]
    async fn test_parallel_execution() {
        let state = setup_test_state(100).await;
        let executor = TransactionExecutor::new(Arc::clone(&state));
        let transactions = create_test_transactions(100);
        
        let start = Instant::now();
        let receipts = executor.execute_parallel_optimized(transactions, 1).await;
        let duration = start.elapsed();
        
        println!("Parallel execution: {} txs in {:?}", receipts.len(), duration);
        assert_eq!(receipts.len(), 100);
        
        let successful = receipts.iter().filter(|r| r.status).count();
        println!("  Successful: {}/{}", successful, receipts.len());
        assert_eq!(successful, 100, "all txs from distinct funded senders must succeed");
    }

    #[tokio::test]
    async fn test_blockstm_execution() {
        let state = setup_test_state(100).await;
        let executor = TransactionExecutor::new(Arc::clone(&state));
        let transactions = create_test_transactions(100);
        
        let start = Instant::now();
        let receipts = executor.execute_block_stm(transactions, 1).await;
        let duration = start.elapsed();
        
        println!("BlockSTM execution: {} txs in {:?}", receipts.len(), duration);
        assert_eq!(receipts.len(), 100);
        
        let successful = receipts.iter().filter(|r| r.status).count();
        println!("  Successful: {}/{}", successful, receipts.len());
        assert_eq!(successful, 100, "all txs from distinct funded senders must succeed");
    }

    #[tokio::test]
    async fn benchmark_sequential_vs_parallel() {
        let tx_counts = vec![10, 50, 100, 200, 500];
        
        println!("\n📊 Benchmark: Sequential vs Parallel vs BlockSTM");
        println!("═══════════════════════════════════════════════════");
        println!("{:<10} {:<15} {:<15} {:<15} {:<15}", "TX Count", "Sequential", "Parallel", "BlockSTM", "Speedup");
        println!("───────────────────────────────────────────────────");
        
        for count in tx_counts {
            let state = setup_test_state(count).await;
            let executor = TransactionExecutor::new(Arc::clone(&state));
            
            // Sequential
            let transactions = create_test_transactions(count);
            let start = Instant::now();
            let _ = executor.execute_batch(transactions, 1).await;
            let seq_duration = start.elapsed();
            
            // Parallel (fresh state: reusing the sequential state would
            // make every tx fail its sequence check)
            let state = setup_test_state(count).await;
            let executor = TransactionExecutor::new(Arc::clone(&state));
            let transactions = create_test_transactions(count);
            let start = Instant::now();
            let _ = executor.execute_parallel_optimized(transactions, 1).await;
            let par_duration = start.elapsed();
            
            // BlockSTM
            let state = setup_test_state(count).await;
            let executor = TransactionExecutor::new(Arc::clone(&state));
            let transactions = create_test_transactions(count);
            let start = Instant::now();
            let _ = executor.execute_block_stm(transactions, 1).await;
            let stm_duration = start.elapsed();
            
            let speedup = seq_duration.as_secs_f64() / stm_duration.as_secs_f64();
            
            println!("{:<10} {:<15.3?} {:<15.3?} {:<15.3?} {:<15.2}x", 
                count, seq_duration, par_duration, stm_duration, speedup);
        }
        
        println!("═══════════════════════════════════════════════════\n");
    }

    #[tokio::test]
    async fn test_conflict_detection() {
        let state = setup_test_state(10).await;
        let executor = TransactionExecutor::new(Arc::clone(&state));
        
        // Create transactions with conflicts (same from/to addresses)
        let mut transactions = Vec::new();
        for i in 0..5 {
            transactions.push(NusaTxV1 {
                version: 1,
                hash: format!("tx_{}", i),
                from: "from_0".to_string(),  // Same sender
                to: format!("to_{}", i),
                sequence: i as u64,
                amount: 1000,
                fee: 10,
                memo: vec![],
                chain_id: 1_313_376_900,
                pubkey: [0u8; 32],
                signature: [0u8; 64],
                pq_pubkey: None,
                pq_signature: None,
                eth_tx_type: None,
                eth_gas_limit: None,
                eth_gas_price: None,
                eth_max_priority_fee_per_gas: None,
                eth_max_fee_per_gas: None,
                secp256k1_signature: None,
                eth_data: Vec::new(),
                eth_create: false,
                eth_access_list: Vec::new(),
            });
        }
        
        let receipts = executor.execute_block_stm(transactions, 1).await;
        
        println!("Conflict detection test:");
        println!("  Total receipts: {}", receipts.len());
        let successful = receipts.iter().filter(|r| r.status).count();
        let failed = receipts.iter().filter(|r| !r.status).count();
        println!("  Successful: {}", successful);
        println!("  Failed (conflicts): {}", failed);
        
        // Same sender, sequences 0..4 in order: Block-STM must resolve
        // the write conflicts by re-executing against updated state, so
        // every tx succeeds and the sender sequence advances to 5.
        // (The old assertion expected failures, which would have meant
        // valid sequential txs from one account can never share a block.)
        assert_eq!(successful, 5);
        assert_eq!(failed, 0);
        assert_eq!(state.get_sequence("from_0").await, Some(5));
        assert_eq!(state.get_balance("from_0").await, Some(100000 - 5 * 1010));
    }

    #[tokio::test]
    async fn test_throughput_scaling() {
        println!("\n📈 Throughput Scaling Test");
        println!("═══════════════════════════════════════");
        println!("{:<10} {:<15} {:<15}", "TX Count", "Duration", "TPS");
        println!("───────────────────────────────────────");
        
        let tx_counts = vec![100, 500, 1000, 2000];
        
        for count in tx_counts {
            let state = setup_test_state(count).await;
            let executor = TransactionExecutor::new(Arc::clone(&state));
            let transactions = create_test_transactions(count);
            
            let start = Instant::now();
            let receipts = executor.execute_block_stm(transactions, 1).await;
            let duration = start.elapsed();
            
            let tps = count as f64 / duration.as_secs_f64();
            
            println!("{:<10} {:<15.3?} {:<15.0}", count, duration, tps);
            
            assert_eq!(receipts.len(), count);
            assert_eq!(receipts.iter().filter(|r| r.status).count(), count);
        }

        println!("═══════════════════════════════════════\n");
    }

    #[test]
    fn test_blockstm_version_tracking() {
        use crate::core::block_stm::VersionedStateCache;
        
        let mut cache = VersionedStateCache::new();
        
        // Test version tracking
        let write = crate::core::block_stm::AccountWrite {
            balance: 1000,
            sequence: 1,
        };
        
        cache.apply_write("addr1", write.clone());
        assert_eq!(cache.version_for("addr1"), 1);
        
        cache.apply_write("addr1", write.clone());
        assert_eq!(cache.version_for("addr1"), 2);
        
        cache.apply_write("addr1", write);
        assert_eq!(cache.version_for("addr1"), 3);
        
        println!("Version tracking test passed!");
    }
}
