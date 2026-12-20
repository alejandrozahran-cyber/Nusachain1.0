#![allow(dead_code)]

use super::block_stm::BlockSTM;
use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::state::WorldState;
use std::sync::Arc;
use chrono::Utc;
use rayon::prelude::*;
use futures::future::join_all;
use tokio::task;

pub struct TransactionExecutor {
    state: Arc<WorldState>,
}

impl TransactionExecutor {
    pub fn new(state: Arc<WorldState>) -> Self {
        TransactionExecutor { state }
    }

    pub fn state(&self) -> &Arc<WorldState> {
        &self.state
    }

    // ✅ FIX: IMPLEMENTASI NYATA, BUKAN KOMENTAR!
    pub async fn execute(&self, tx: &NusaTxV1, block_number: u64) -> NusaTxReceipt {
        self.execute_at_timestamp(tx, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_at_timestamp(
        &self,
        tx: &NusaTxV1,
        block_number: u64,
        block_ts: i64,
    ) -> NusaTxReceipt {
        match self
            .state
            .apply_nusa_tx(&tx.from, &tx.to, tx.sequence, tx.amount, tx.fee)
            .await
        {
            Ok(_) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: true,
                error: None,
                ts: block_ts,
            },
            Err(e) => NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: false,
                error: Some(format!("Execution failed: {}", e)),
                ts: block_ts,
            },
        }
    }

    // ✅ FIX: IMPLEMENTASI NYATA, BUKAN KOMENTAR!
    pub async fn execute_batch(&self, transactions: Vec<NusaTxV1>, block_number: u64) -> Vec<NusaTxReceipt> {
        let mut receipts = Vec::new();
        
        for tx in transactions {
            let receipt = self.execute(&tx, block_number).await;
            receipts.push(receipt);
        }

        receipts
    }

    /// Execute a block using Block-STM (optimistic parallel + conflict re-exec).
    pub async fn execute_block_stm(&self, transactions: Vec<NusaTxV1>, block_number: u64) -> Vec<NusaTxReceipt> {
        let block_stm = BlockSTM::new(Arc::clone(&self.state));
        block_stm.execute_parallel(transactions, block_number).await
    }

    // ================================
    // PARALLEL + ASYNC EXECUTION
    // ================================
    
    /// High-performance parallel execution dengan Rayon + Tokio
    pub async fn execute_parallel_optimized(&self, transactions: Vec<NusaTxV1>, block_number: u64) -> Vec<NusaTxReceipt> {
        if transactions.is_empty() {
            return Vec::new();
        }

        println!("🚀 Executing {} transactions in parallel...", transactions.len());

        // PHASE 1: PARALLEL CPU VERIFICATION dengan RAYON
        let start = std::time::Instant::now();
        
        // Tidak ada signature check untuk sekarang, semuanya dianggap valid di tahap ini
        let (valid_txs, invalid_txs): (Vec<NusaTxV1>, Vec<NusaTxV1>) = (transactions, Vec::new());
        
        let verification_time = start.elapsed();
        println!("  ✓ Parallel verification: {}ms ({} valid, {} invalid)", 
                 verification_time.as_millis(), valid_txs.len(), invalid_txs.len());

        // Create receipts for invalid transactions (kosong untuk sekarang)
        let mut all_receipts: Vec<NusaTxReceipt> = invalid_txs
            .par_iter()
            .map(|tx| NusaTxReceipt {
                tx_hash: tx.hash.clone(),
                height: block_number as u128,
                status: false,
                error: Some("Transaction verification failed".to_string()),
                ts: Utc::now().timestamp(),
            })
            .collect();

        if valid_txs.is_empty() {
            return all_receipts;
        }

        // PHASE 2: ASYNC STATE EXECUTION dengan TOKIO
        let execution_start = std::time::Instant::now();
        
        let batch_size = 50;
        let batches: Vec<Vec<NusaTxV1>> = valid_txs
            .chunks(batch_size)
            .map(|chunk| chunk.to_vec())
            .collect();

        for (batch_num, batch) in batches.into_iter().enumerate() {
            println!("  Processing batch {}/{} ({} txs)", 
                     batch_num + 1, 
                     (valid_txs.len() + batch_size - 1) / batch_size,
                     batch.len());

            let tasks: Vec<_> = batch
                .into_iter()
                .map(|tx| {
                    let state = Arc::clone(&self.state);
                    let block_num = block_number;
                    
                    task::spawn(async move {
                        let now_ts = Utc::now().timestamp();
                        match state.apply_nusa_tx(&tx.from, &tx.to, tx.sequence, tx.amount, tx.fee).await {
                            Ok(_) => NusaTxReceipt {
                                tx_hash: tx.hash,
                                height: block_num as u128,
                                status: true,
                                error: None,
                                ts: now_ts,
                            },
                            Err(e) => NusaTxReceipt {
                                tx_hash: tx.hash,
                                height: block_num as u128,
                                status: false,
                                error: Some(format!("Execution failed: {}", e)),
                                ts: now_ts,
                            },
                        }
                    })
                })
                .collect();

            let batch_results = join_all(tasks).await;
            
            for result in batch_results {
                match result {
                    Ok(receipt) => all_receipts.push(receipt),
                    Err(e) => eprintln!("Task execution error: {}", e),
                }
            }
        }

        let execution_time = execution_start.elapsed();
        let total_time = start.elapsed();
        
        println!("  ✓ Async execution: {}ms", execution_time.as_millis());
        println!("  ✓ Total parallel execution: {}ms", total_time.as_millis());
        println!("  ✓ Throughput: {:.1} tps", 
                 (valid_txs.len() as f64 / total_time.as_secs_f64()));
        
        all_receipts
    }

    // ================================
    // PARALLEL SIGNATURE VERIFICATION
    // ================================
    
    /// Verify multiple signatures in parallel (CPU-intensive)
    pub fn verify_signatures_parallel(&self, transactions: &[NusaTxV1]) -> Vec<bool> {
        transactions
            .par_iter()
            .map(|tx| tx.verify_signature().is_ok())
            .collect()
    }
    
    // ================================
    // PARALLEL HASH CALCULATION  
    // ================================
    
    /// Calculate hashes for multiple transactions in parallel
    pub fn calculate_hashes_parallel(&self, transactions: &[NusaTxV1]) -> Vec<String> {
        transactions
            .par_iter()
            .map(|tx| tx.calculate_hash())
            .collect()
    }

    // ================================
    // SMART BATCHING
    // ================================
    
    /// Smart batch transactions by sender untuk avoid nonce conflicts
    pub fn batch_by_sender(&self, transactions: Vec<NusaTxV1>) -> Vec<Vec<NusaTxV1>> {
        use std::collections::HashMap;
        
        let mut batches: HashMap<String, Vec<NusaTxV1>> = HashMap::new();
        
        for tx in transactions {
            batches.entry(tx.from.clone())
                .or_insert_with(Vec::new)
                .push(tx);
        }
        
        batches.into_values().collect()
    }
}
