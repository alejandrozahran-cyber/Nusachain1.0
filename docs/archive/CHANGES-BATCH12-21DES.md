# Batch 12 (21 Dec 2026): gates 1+2 harness, PG integration, gap sweep

- Gate 1+2 (`src/consensus/gate_tests.rs`, 9 tests, real code paths, no mocking):
  10 replicas, distinct keys, independent in-memory WorldState/P2pNode/lock/tracker;
  proposer signs proposal committing prev/post module_state_hash, voters speculatively
  execute and prevote only on exact post-hash match, finalization via
  apply_block_payload(require_quorum=true). Identical tip/state hash/balances at every
  height 1-6 (real transfers + stake module ops, shuffled vote delivery + duplicates).
  Offline exhaustive over all 2^10 subsets: finalizes iff >=7 online (quorum ceil(20/3)=7);
  3 offline finalizes, 4 halts safely, catch-up in-order only. Equivocation exhaustive
  C(10,3)=120 Byzantine sets: f<=3 can never finalize conflicting blocks (worst 7 vs 6);
  f=4 boundary asserted openly (7 vs 7 both finalize — proven bound is f<=3 for n=10).
  Evidence detection + locking + weighted boundaries (weight 100, threshold 67) +
  adversarial votes (forged/non-validator/replay/foreign chain_id/duplicates) rejected.
  Limits: in-process only — no real machines/P2P/partitions/Postgres/crash recovery;
  multi-machine proof still needs public testnet (decision-gated). Epoch-0 equal-weight
  execution; weighted proven at tally level. Governance-op determinism needs Postgres.
- `Block::state_root` no longer a constant "0x0" placeholder on new blocks: mirrors
  module_state_hash_post (already bound into block hash); legacy empty-post keeps "0x0".
- Postgres: new ignored env-gated test `pg_batch11_supply_and_snapshot_mac_restart`
  (supply counters persist across restart, genesis re-apply no double-count, tampered
  tokenomics fail closed, snapshot MAC sign/tamper-reject/valid-import). CI
  boot-test-postgres job now runs all ignored PG tests except latency benchmark via
  `scripts/boot_test_postgres.py --pg-integration-tests`. Contract registry is
  file-backed (restart already covered), not PG. PG proof lands with CI run.
- Miner UBI bug fixed: 2% tax went to stranded placeholder `0xUBI_POOL_...`, now credits
  canonical `system:ubi-pool`; rate unchanged, old dev placeholder balances not migrated.
- Raw `add_balance`/`set_balance`/`set_sequence` now pub(crate); `create_account` stays
  pub (bench/examples crates), documented unaccounted.
- WASM RPC base64 stub implemented: strict RFC 4648 decoder + vectors/reject tests
  (API advertised base64 but always errored; hex still tried first).
- Stale MiningPool TODO comment removed (pool implemented; was the only TODO in src).
Left deliberately: shielded-pool epoch rotation (design decision), historical uncounted
dev credits (not backfillable), contract deploy not consensus-replicated, gates 1-2
multi-machine proof, all decision-gated items (cap 5M vs 19M, PoW, UBI verification,
bridge withdraw, GameFi, EVM vs WASM, public testnet).
