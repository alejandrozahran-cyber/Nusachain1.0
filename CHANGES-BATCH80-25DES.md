# Batch 80 — module-state divergence fix, capacity 400/600 finalized (25 Dec 2026)

Founder permission (25 Dec 2026 12:14 WIB): "Aku paham isi repo
bisa menjalankan kode saat diproses, lanjutkan batch 80 sampai 83
di clone itu: build, test, edit, ukur TPS, secret-scan, push tiap
batch." Head before: `e5787ea` (batch 79). Tokenomics locked and
unchanged: cap 19,000,000 = dev 2M + Founder 1M + community
airdrop 2M + public emission 14M, reward 5, halving 1,400,000
blocks, 12s block time, BFT-only. Architecture unchanged.
VPS/testnet/watchdog/tunnel, zahran-2-chain, QRIS/payments,
dynamic anti-spam fee: untouched. KZG/BLS remain fail-closed.

## Root cause (diagnosed, reproduced before the fix)

Batch 79 measured pool 400/600 admitted but 0 finalized with
module-state divergence rejections. Reproduced on `e5787ea`
(release, 3 BFT validators, separate Postgres DBs, native
transfers): height 4 churned through rounds with every validator
rejecting proposals for `module state divergence (proposer prev
… != ours …)`, where each node's "prev" was its own speculative
post-state hash from a competing proposal.

The Postgres Merkle dirty-tracking pair was not transactional
as a pair. A root computed inside the ambient block transaction
(speculative execution) advanced the in-memory cached tree
(`pg_tree`) to the speculative tree AND consumed the dirty rows
inside the transaction. Rollback restored the database — balance
and dirty rows alike, so the speculative dirty rows vanished
with the transaction — but process memory does not roll back.
With the dirty set empty (the prev-hash root had consumed it,
exactly the consensus shape), the next root returned the
speculative post-state hash as the current committed hash.
At 200 tx/block the block usually finalized before a round
timeout interposed a fresh proposal between speculation and
apply (apply re-executes the same state, healing the cache);
at 400/600 the 3s harness round timeout interposed competing
proposals, each validator's cache was poisoned with a different
proposer's post root, and no proposal's prev matched any
voter's "ours" — livelock, 0 finalized. The memory/KV backend
was not affected (its tree lives in the ambient snapshot).

Two transient forms of the same class were also observed after
the cache fix and fixed in this batch: a prev-hash read taken
while another proposal's speculation/apply was in flight joins
the process-global ambient transaction and returns its
partial/post root, so proposer prev computation and voter prev
checks now run under the execution guard (voter: check, release
for parallel signature verification, re-acquire + stale-round
shed + prev re-check before speculation; stale-round proposals
are shed before expensive validation so queued stale work
cannot livelock the current round at 600 tx/block).

## Fix (minimal, semantics-restoring)

- `src/core/state.rs`: a Merkle root computed inside an ambient
  transaction is non-mutating — it returns the exact
  in-transaction root but neither consumes dirty rows, claims
  dirty-tracking ownership, nor stores tree/trust state in the
  cache (`pg_merkle_tree_current`, `pg_merkle_tree_from_entries`,
  covering the proof fallback paths too). The pre-transaction
  (base tree, dirty rows) pair therefore stays consistent
  under commit, rollback and ambiguous commit error; the first
  root after the transaction re-derives the same dirty keys
  against committed state. Cost: one extra O(dirty) re-derive
  per block, no O(state) scan.
- `begin/commit/rollback_ambient_tx` (Postgres) hold
  `pg_merkle_lock` across the ambient-flag flip, so a root
  computation cannot straddle a transaction boundary.
- `src/consensus/p2p.rs`: proposer prev+post hashes computed
  under one execution guard (with stale-round abort); voter
  prev check under the guard, parallel signature verification
  outside it, stale-round shed + prev re-check under the guard
  before speculative execution.
- Root values are unchanged (same leaves, same scheme): no
  config-hash/scheme bump. A pre-80 validator can still poison
  its own cache and reject proposals (liveness), but cannot
  finalize a wrong state; upgrade validators together.

## Regression test

`pg_merkle_dirty_tracking_root_equivalence` (ignored PG
integration test, run against scratch Postgres) extended with
the exact consensus shape: empty dirty set, speculative root
inside ambient tx, rollback, root must equal the committed
root; a second different speculation must not compound it;
commit path root-after-commit must equal the in-tx root.
Passed. Workspace tests: `cargo test --workspace --locked`
866 passed / 0 failed / 15 ignored (same count as batch 79;
the regression extension lives in the ignored PG test above).
Release build of the node + harness helper bins green.

## Capacity measured (finalized only, honest)

Same harness as batch 79 (`scripts/benchmark_tps.py`,
`TPS_SENDER_POOL`, release build, 3 BFT validators, separate
Postgres DBs, 12s block time, native transfers, one wave of
pool-many distinct senders, count = pool):

- pool 200 / conc 200: 200 submitted / 200 finalized / 0
  rejected / 0 unresolved, 1 block, 200 ops/block, 12.715s
  elapsed, **15.73 finalized TPS**, converged all nodes.
- pool 400 / conc 400: 400/400/0/0, 1 block, 400 ops/block,
  16.106s, **24.84 finalized TPS**, converged, zero
  module-state divergence rejections in validator logs.
- pool 600 / conc 600: 600/600/0/0, 1 block, 600 ops/block,
  17.402s, **34.48 finalized TPS**, converged, zero
  divergence rejections.

Elapsed includes the harness convergence snapshot after
finalization, so these are conservative finalized TPS, not
admission TPS. Capacity above 600 tx/block is still NOT
measured and must not be quoted. One earlier pool-400 run of
the final code terminated early with 400 unresolved: the
harness polls the recipient balance on a node whose ambient
transaction makes speculative (uncommitted) balance visible,
mistook speculation for finalization, and snapshotted before
apply; the rerun above finalized 400/400. External reads
observing uncommitted speculative state is a known remaining
gap (below), not a finalized-capacity claim.

## Remaining gaps (for batch 81+)

- Non-EVM modules still persist one canonical JSON blob each
  (batch 81 target); EVM receipts/accounts are per-row.
- External reads (balance/status/proof) can observe
  uncommitted speculative state while an ambient transaction
  is open (process-global transaction); read isolation is not
  fixed here.
- Round timeout (3s in harness) is tight against 600-tx
  validation+speculation under CPU contention; stale shedding
  prevents livelock, but sustained multi-block 600/block and
  >600/block capacity are unmeasured.
- KZG/BLS fail-closed, gates 1–2 in-process only, multisig
  signers/thresholds, genesis liquidity reserve, public
  testnet and external audit remain open as before.
