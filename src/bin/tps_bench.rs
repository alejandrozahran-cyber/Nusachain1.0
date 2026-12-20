// Superseded by scripts/benchmark_tps.py (finalized-TPS methodology,
// see CHANGES-PHASE7-PERF.md and CHANGES-PERF-20DES.md). The old
// in-process bench used tx APIs removed in phase 7 and produced
// numbers that were not finalized chain TPS.
fn main() {
    eprintln!("tps_bench is retired; run: python3 scripts/benchmark_tps.py --help");
    std::process::exit(2);
}
