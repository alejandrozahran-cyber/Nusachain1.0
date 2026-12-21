# Batch 12B (21 Dec 2026): Postgres helper integration + honest-gap sweep

- PG integration: new ignored test `pg_batch11_supply_and_snapshot_mac_restart`
  (src/core/state.rs) exercises batch-11 helpers against real Postgres:
  `mint_with_cap`/`apply_genesis_allocation` counters persist in
  `module_state` across restart (fresh pool/cache), genesis re-apply is
  a no-op, `total_account_balances` PG SUM tracks the mint, tampered
  persisted tokenomics fail closed, snapshot export is MAC-signed,
  tampered import rejected before mutation, valid signed import keeps
  counters. Delta-based/unique addresses: passes on the shared CI
  scratch DB. Contract registry is file-backed, not PG — restart
  persistence already covered by normal tests in `core::contract`.
- CI wiring: `scripts/boot_test_postgres.py --pg-integration-tests`
  runs all ignored PG tests except the latency benchmark
  (ambient-tx, snapshot-restore, governance escrow, batch-11),
  sequentially, one cargo invocation each; `boot-test-postgres` job
  now uses it (was governance only). `--governance-test` kept.
- Miner UBI bug fix: miner 2% tax went to stranded placeholder
  `0xUBI_POOL_...` (never claimable, supply summary under-reported);
  now credits canonical `system:ubi-pool`. Rate/amount unchanged.
  Old placeholder balances (dev chains) not migrated.
- Raw primitives: `add_balance`/`set_balance`/`set_sequence` are now
  `pub(crate)` (all callers crate-internal). `create_account` stays
  `pub` for `src/bin/tps_bench` + `examples/` (separate crates),
  documented as unaccounted.
- WASM RPC base64: was a stub error despite "Base64 or hex" API docs;
  strict RFC 4648 decoder implemented + tests. Hex still tried first.
- Removed stale `MiningPool` TODO comment (pool is implemented).
Limits: PG tests still need a real Postgres run (CI) — locally they
compile and skip as ignored; shielded-pool epoch rotation remains
unimplemented (explicit error, design decision); historical
uncounted dev credits still not backfillable.
