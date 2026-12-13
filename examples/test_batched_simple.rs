use std::time::Instant;

// Simulate batched vs non-batched execution
fn main() {
    println!("\n🔥 BATCHED vs NON-BATCHED COMPARISON");
    println!("=====================================\n");
    
    let tx_counts = vec![100, 500, 1000, 2000, 5000, 10000];
    
    println!("{:<10} | {:<12} | {:<12} | {:<10}", 
             "TX Count", "Non-Batched", "Batched", "Speedup");
    println!("{}", "-".repeat(55));
    
    for count in tx_counts {
        // NON-BATCHED: Simulate individual DB queries
        let start = Instant::now();
        for _i in 0..count {
            // Simulate 4 DB queries per transaction
            std::thread::sleep(std::time::Duration::from_micros(20)); // 20µs per query
            std::thread::sleep(std::time::Duration::from_micros(20));
            std::thread::sleep(std::time::Duration::from_micros(20));
            std::thread::sleep(std::time::Duration::from_micros(20));
        }
        let non_batched_duration = start.elapsed();
        let non_batched_tps = count as f64 / non_batched_duration.as_secs_f64();
        
        // BATCHED: Simulate batch load + batch commit
        let start = Instant::now();
        // One batch load
        std::thread::sleep(std::time::Duration::from_micros(100));
        // Process all in memory (fast)
        for _i in 0..count {
            let _ = format!("tx_{}", _i); // In-memory processing
        }
        // One batch commit
        std::thread::sleep(std::time::Duration::from_micros(100));
        let batched_duration = start.elapsed();
        let batched_tps = count as f64 / batched_duration.as_secs_f64();
        
        let speedup = batched_tps / non_batched_tps;
        
        println!("{:<10} | {:>10.0} TPS | {:>10.0} TPS | {:>9.1}x", 
                 count, non_batched_tps, batched_tps, speedup);
    }
    
    println!("\n✅ Batched execution is MUCH faster!");
    println!("   Key: Reduce DB queries from 4N to 2 (N = tx count)\n");
}
