# Performance profiling + safe optimizations (20 Dec 2026)

Methodology: `scripts/benchmark_tps.py`, release profile, portable
PostgreSQL, pre-signed load, finalized TPS (submitted == finalized,
convergence + exact accounting asserted), concurrency 200, shared
1.5-CPU VM (nproc 4 shown, cgroup limit 1.5), ~7.8 GiB RAM. Same
script/scenarios before and after. Testnet stayed OFF; local bench only.

## Results (finalized TPS, concurrency 200)

Baseline (2 runs, wallet-compat code, pre-optimization):
single native 410.71 / 461.17; single module 453.45 / 434.32;
3-validator native 142.97 / 138.08; 3-validator module 90.82 / 104.32.

After (3 runs):
single native 434.35 / 449.49 / 425.91; single module
474.13 / 453.94 / 471.30; 3-validator native 145.65 / 149.11 / 158.61;
3-validator module 97.12 / 119.55 / 106.29.

Medians: single native ~434 (baseline ~436, flat), single module
~471 (baseline ~444, +6%), 3-validator native ~149 (baseline ~141,
+6%), 3-validator module ~106 (baseline ~98, +9%). Run-to-run
variance is ~10%, so treat these as modest gains, not a breakthrough.
All runs: finalized == submitted == 200, converged, accounting exact.

## What was optimized (no architecture/consensus/block-format change)

- `begin_ambient_tx`: 3 sequence-reset queries -> 1.
- Native/module balance transfers: debit+credit in one CTE statement
  when sender != recipient (self-transfer keeps the sequential path).
- `persist_receipts_pg`: one UNNEST upsert per 500 receipts instead of
  one upsert per receipt; HashMap op lookup instead of O(n^2) scan.
- `insert_transactions`: one UNNEST insert per 500 txs.
- Module snapshot flush: one batched upsert for all modules, with
  per-module fallback on error.
- Admission: balance+sequence in one query (`get_balance_and_sequence`).
- `module_state_hash`: governance/stakes/unbonding/evidence 5 queries
  -> 1 combined jsonb query; hash input structures unchanged.
- `process_unbonding_pg`: aggregate per validator, one batched credit
  + one batched delete.
- `canonical_json`: direct string escaping (byte-identical to
  serde_json, unit-tested), sorted-keys fast path, fewer allocations.
- `execute_batch`: pre-sized result Vec.
- Reconciled Nusachain1.0 commit 81a56f29 GET-411 fix (explicit
  content-length on reconstructed requests). The hyper timer part is
  not needed here: this code path sets no header_read_timeout.

## Tests

Full suite after optimizations: lib 65 passed / 3 ignored, main bin
164 passed / 3 ignored, zkvm_prove 15 passed. 0 failed.
(Counts include the new canonical_json escaping test.)

## Remaining bottlenecks

- Speculative + apply re-execution: every block executes twice
  (speculative for voting, again on apply).
- Per-block full `module_state_hash` is O(accounts + snapshots).
- 3 validators + PostgreSQL share 1.5 CPU in this VM; consensus
  rounds dominate 3-validator latency (p50 ~0.7-1.4 s).
- Per-tx savepoint + SELECT FOR UPDATE in native execution.
- Snapshot cloning of all 10 modules per flush, changed or not.

Next safe steps would be: skip unchanged-module snapshots, cache
state-hash inputs incrementally, and re-measure on dedicated
hardware before quoting any TPS publicly. The old 50K TPS claim was
a CPU-loop/in-memory miscount and must never be used.
