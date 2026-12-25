# Phase 7 (workstream A) — performance + consensus

Local only, not pushed. Baseline head: phase 6 `c29fc77d`.
Old "50K TPS" claim was a CPU-loop benchmark — not used anywhere here.
All numbers below are **finalized** TPS measured by
`scripts/benchmark_tps.py`: ops count only after every node converges
to identical height/block hash/module state hash and identical
alice/bob native + DEMO balances, with bob's balance delta exactly
equal to the finalized count (submitted == finalized + failed-receipt
+ admission-rejected + unresolved; unresolved must be 0).

Methodology (same for baseline and after):
- Release build (`cargo build --release --bins`), portable Postgres
  (acceptance harness), fresh DBs per topology.
- Topologies: single dev node; 3 BFT validators (separate DBs).
- Load pre-signed before the timed window (client signing excluded,
  stated openly); submission/admission/gossip/consensus/execution/
  persistence/finalization inside the window.
- module = signed `POST /token/transfer` alice->bob 1 DEMO unit
  (response returns after finalization on the receiving node).
- native = `nusa_sendRawTx` sender->bob 1 unit + 1 fee, pool of 200
  funded senders (admission requires sequence == on-chain sequence,
  so one in-flight tx per sender); finalization observed via bob
  balance polling (50 ms), native latency therefore approximate.
- Counts: concurrency 1 -> 10 ops; else max(100, concurrency).
- Env: `MODULE_OP_WAIT_SECS=60`, `CONSENSUS_ROUND_TIMEOUT_MS=3000`,
  `EPOCH_BLOCKS=100` (defaults otherwise).
- Command: `python3 scripts/benchmark_tps.py --skip-build --label <label> --out /tmp/bench-<label>.json`

## Baseline (before optimization)

Release build took 10m42s (`CARGO_BUILD_JOBS=2 cargo build --release
--bins`, default release profile). Exact command:
`python3 scripts/benchmark_tps.py --skip-build --label baseline --out /tmp/bench-baseline.json`
All 20 scenarios converged on all nodes, accounting exact,
unresolved=0, admission-rejected=0. Note the VM is shared (1.5 CPU)
and a parallel workstream was building/testing during some earlier
runs, which produced much worse outliers (3val module conc=100 as low
as 4.2 TPS); the table below is the cleanest full run and is the
baseline used for before/after. Sequential finalized module-op rate
release: 1.66 TPS (3val) / 2.02 TPS (single), vs 0.82/s debug in
phase 6. Batched 3val: module ~42 TPS, native ~87 TPS at conc=200.

| topology | kind | conc | submitted | finalized | elapsed_s | finalized TPS | ops/block | block interval s | p50 ms | p95 ms | converged |
|---|---|---|---|---|---|---|---|---|---|---|---|
| single | module | 1 | 10 | 10 | 4.941 | 2.02 | 1.0 | 0.494 | 499.5 | 520.5 | True |
| single | module | 10 | 100 | 100 | 4.88 | 20.49 | 10.0 | 0.488 | 497.8 | 505.5 | True |
| single | module | 50 | 100 | 100 | 0.918 | 108.96 | 50.0 | 0.459 | 486.2 | 521.0 | True |
| single | module | 100 | 100 | 100 | 0.439 | 227.62 | 100.0 | 0.439 | 362.4 | 388.5 | True |
| single | module | 200 | 200 | 200 | 0.91 | 219.75 | 200.0 | 0.91 | 749.3 | 826.8 | True |
| single | native | 1 | 10 | 10 | 4.553 | 2.2 | 1.0 | 0.455 | 504.8 | 551.1 | True |
| single | native | 10 | 100 | 100 | 0.447 | 223.48 | 100.0 | 0.447 | 255.8 | 336.7 | True |
| single | native | 50 | 100 | 100 | 0.811 | 123.27 | 50.0 | 0.406 | 273.7 | 346.2 | True |
| single | native | 100 | 100 | 100 | 0.41 | 243.9 | 100.0 | 0.41 | 350.6 | 380.3 | True |
| single | native | 200 | 200 | 200 | 0.658 | 303.99 | 100.0 | 0.329 | 516.7 | 559.6 | True |
| 3val | module | 1 | 10 | 10 | 6.025 | 1.66 | 1.0 | 0.602 | 596.3 | 714.8 | True |
| 3val | module | 10 | 100 | 100 | 7.014 | 14.26 | 9.09 | 0.638 | 611.1 | 828.4 | True |
| 3val | module | 50 | 100 | 100 | 3.132 | 31.93 | 25.0 | 0.783 | 1367.6 | 1749.1 | True |
| 3val | module | 100 | 100 | 100 | 2.417 | 41.37 | 50.0 | 1.209 | 1809.9 | 2100.6 | True |
| 3val | module | 200 | 200 | 200 | 4.716 | 42.41 | 100.0 | 2.358 | 4071.3 | 4442.3 | True |
| 3val | native | 1 | 10 | 10 | 5.469 | 1.83 | 1.0 | 0.547 | 535.3 | 627.5 | True |
| 3val | native | 10 | 100 | 100 | 1.585 | 63.1 | 50.0 | 0.792 | 1034.0 | 1259.6 | True |
| 3val | native | 50 | 100 | 100 | 1.294 | 77.29 | 50.0 | 0.647 | 1093.6 | 1211.0 | True |
| 3val | native | 100 | 100 | 100 | 1.611 | 62.09 | 50.0 | 0.805 | 1307.4 | 1375.9 | True |
| 3val | native | 200 | 200 | 200 | 2.299 | 86.99 | 100.0 | 1.15 | 1421.1 | 1566.6 | True |

## Bottlenecks identified

1. Consensus loop ticks every 200 ms and advances at most one phase
   per tick (propose -> prevote -> precommit -> finalize), so a block
   takes ~4 ticks (~800 ms) regardless of execution speed. Single-node
   producer interval is 500 ms. This alone caps sequential finalized
   throughput near the phase-6 measurement (0.82 module-op/s debug).
2. Module dispatch is loopback HTTP with a **new reqwest client per
   op**, and the hyper layer persists **all 10 module snapshots after
   every dispatched op** (and after every external request, including
   GET reads and JSON-RPC calls, serialized on the execution guard).
   A 200-op block therefore does 200x10 snapshot upserts per execution,
   times speculative + apply executions.
3. Speculative re-execution duplication: proposer speculates, then
   re-speculates its own proposal in `on_proposal`, then re-executes
   at apply; voters speculate then re-execute at apply. (Apply
   re-execution is inherent: speculation rolls back. The proposer's
   duplicate self-speculation is not.)
4. `record_finalized` re-persists receipts already persisted inside
   the block transaction; `wait_receipt` hits the DB on every wake.
5. Vote tally re-verifies every Ed25519 vote signature on every tick.

## Changes

Performance:
- Event-driven consensus loop: admission/proposal/vote/finalize wake
  the loop via `Notify`; the tick returns a sleep hint (batching
  window remainder, else 100 ms for round-timeout checks). Phases no
  longer wait for a 200 ms tick.
- Batching (proposer/producer pickup only; execution semantics
  unchanged): `BLOCK_BATCH_WINDOW_MS` (default 5, cap 1000),
  `BLOCK_MAX_MODULE_OPS` (default 500), `BLOCK_MAX_TXS` (default
  500). A full batch proposes immediately; a single sequential op
  waits only the 5 ms window, so sequential latency stays prompt.
  Single-node producer polls mempools (2 ms idle) instead of a fixed
  500 ms block interval.
- In-process module dispatch: the warp route service is invoked
  directly with a constructed request — no loopback HTTP, no per-op
  reqwest client. Module snapshots flush **once per block** inside
  the ambient block transaction (before the post-state hash), not
  after every op. External GET reads and JSON-RPC `POST /` no longer
  persist all snapshots; mutating module POSTs still do.
- Speculative dedupe: a block already verified by speculation on
  this node (own proposal, re-proposal, duplicate) is not
  speculated again. Apply re-execution remains (speculation rolls
  back by design).
- Receipts recorded locally without re-persisting (already in the
  block tx); `wait_receipt` checks memory after one DB lookup.
- Vote tally: votes are signature-verified on receipt; tick tallies
  use a preverified tally that still enforces membership, suspended
  exclusion, phase/height/round/hash and duplicates. Proof-of-lock
  polkas arriving inside a proposal are always fully verified.
- Pending module ops are re-gossiped only once aged >= 2 s (fresh
  ops were already gossiped at admission).
- Release profile: opt-level 3, thin LTO, codegen-units 4, strip,
  `panic = "unwind"` kept explicitly (zkVM graceful-error handling
  relies on `catch_unwind`).
- Correctness fix found by the benchmark: tip/prev-state-hash reads
  must not join another proposal's ambient speculative transaction
  (they observed uncommitted state and rejected honest proposals as
  diverged under load). `on_proposal` now holds the execution guard
  across validation; proposer/producer read prev-state hash under
  the guard; the consensus tick defers while an apply/speculation
  is in progress.
- Liveness: round step timer resets on proposal receipt and on
  prevote-quorum (each Tendermint step gets its own budget), and the
  step timeout scales with batch size (+50 ms/op, capped +10 s) so
  slow speculative execution of a large batch is not view-changed
  mid-flight. Small blocks keep the base timeout.

## After

Release rebuild with the new profile took 15m22s. Exact command:
`python3 scripts/benchmark_tps.py --skip-build --label after --out /tmp/bench-after.json`
All 20 scenarios converged on all nodes, accounting exact,
unresolved=0, admission-rejected=0, finalized == submitted in every
scenario. Two earlier after-runs were discarded for one artifact:
sequential native 3val showed admission rejections because balance
reads can observe an in-progress speculative transaction, so the
client submitted the next sequence too early; the benchmark now
retries the same signed tx on admission rejection (real-client
behavior, elapsed includes retries; baseline finalization was slow
enough that this never triggered there). Shared-VM variance between
after-runs was roughly +/-10% on batched rows.

Headline finalized TPS (baseline -> after):
- 3 validators, module ops: sequential 1.66 -> 8.79 (5.3x);
  conc=200 42.41 -> 110.78 (2.6x). **100+ finalized module TPS on
  3 validators is measured, not projected.**
- 3 validators, native tx: sequential 1.83 -> 13.26 (7.2x);
  conc=200 86.99 -> 142.64 (1.6x).
- Single node, module ops: sequential 2.02 -> 58.88;
  conc=200 219.75 -> 407.86.
- Single node, native tx: sequential 2.20 -> 37.00;
  conc=200 303.99 -> 476.05.
- Sequential finalized latency p50, 3val module: 596 ms -> 77 ms.

Remaining limiting factor at 3val conc=200: each block is executed
speculatively by every voter and again at apply (by design, for
post-state-hash voting), plus per-block full module-state-hash
computation; all three validators share 1.5 CPU on this VM, so
absolute numbers here are a floor for dedicated hardware, not a
ceiling claim.

| topology | kind | conc | submitted | finalized | elapsed_s | finalized TPS | ops/block | block interval s | p50 ms | p95 ms | converged |
|---|---|---|---|---|---|---|---|---|---|---|---|
| single | module | 1 | 10 | 10 | 0.17 | 58.88 | 1.0 | 0.017 | 15.4 | 18.4 | True |
| single | module | 10 | 100 | 100 | 0.362 | 276.23 | 9.09 | 0.033 | 28.5 | 87.4 | True |
| single | module | 50 | 100 | 100 | 0.233 | 429.99 | 25.0 | 0.058 | 82.0 | 114.0 | True |
| single | module | 100 | 100 | 100 | 0.231 | 432.69 | 25.0 | 0.058 | 84.8 | 111.1 | True |
| single | module | 200 | 200 | 200 | 0.49 | 407.86 | 100.0 | 0.245 | 302.0 | 374.6 | True |
| single | native | 1 | 10 | 10 | 0.27 | 37.0 | 1.0 | 0.027 | 32.8 | 57.1 | True |
| single | native | 10 | 100 | 100 | 0.232 | 430.62 | 50.0 | 0.116 | 126.9 | 205.8 | True |
| single | native | 50 | 100 | 100 | 0.197 | 508.18 | 50.0 | 0.098 | 131.3 | 177.1 | True |
| single | native | 100 | 100 | 100 | 0.24 | 416.96 | 50.0 | 0.12 | 131.6 | 168.7 | True |
| single | native | 200 | 200 | 200 | 0.42 | 476.05 | 100.0 | 0.21 | 227.8 | 322.2 | True |
| 3val | module | 1 | 10 | 10 | 1.138 | 8.79 | 1.0 | 0.114 | 77.3 | 195.4 | True |
| 3val | module | 10 | 100 | 100 | 1.695 | 59.0 | 6.67 | 0.113 | 148.5 | 240.6 | True |
| 3val | module | 50 | 100 | 100 | 1.045 | 95.69 | 25.0 | 0.261 | 458.1 | 566.4 | True |
| 3val | module | 100 | 100 | 100 | 1.025 | 97.61 | 50.0 | 0.512 | 814.9 | 939.7 | True |
| 3val | module | 200 | 200 | 200 | 1.805 | 110.78 | 100.0 | 0.903 | 1406.1 | 1659.0 | True |
| 3val | native | 1 | 10 | 10 | 0.754 | 13.26 | 1.0 | 0.075 | 84.0 | 125.2 | True |
| 3val | native | 10 | 100 | 100 | 0.753 | 132.78 | 33.33 | 0.251 | 249.7 | 393.1 | True |
| 3val | native | 50 | 100 | 100 | 0.779 | 128.34 | 33.33 | 0.39 | 399.4 | 452.7 | True |
| 3val | native | 100 | 100 | 100 | 0.785 | 127.42 | 33.33 | 0.262 | 406.8 | 519.0 | True |
| 3val | native | 200 | 200 | 200 | 1.402 | 142.64 | 66.67 | 0.467 | 863.1 | 975.7 | True |

## Consensus: weighted proposer, weights commitment, locking

Stake-weighted proposer selection (`src/consensus/bft.rs`):
- Deterministic from the epoch validator weights (same snapshot used
  for weighted quorum). Equal/absent weights preserve the previous
  round-robin over the active set exactly.
- Weighted mode: smooth weighted round-robin over permille-normalized
  weights `w' = max(1, round(1000*w/total))` for `w > 0`; schedule
  position is `height + round`, stateless. Over a full cycle,
  selection counts are exactly proportional to `w'` (unit-tested:
  60/20/20 stake -> 600/200/200 over 1000 heights). Zero-weight and
  suspended validators are never selected. A validator below 0.05%
  stake rounds up to a 0.1% proposer share — proposer-frequency
  approximation only; quorum arithmetic uses exact weights.

Validator weights commitment:
- Proposal v4 adds `weights_hash`, `valid_round`, `polka`, all bound
  into the proposal signature. Voters reject a proposal whose
  `weights_hash` differs from their epoch snapshot (legacy empty
  hash still verifies for mixed-version tolerance; phase-7
  proposers always commit it). Finalized block payloads carry the
  hash and are checked again at apply/sync.
- Every block execution (speculative and apply) writes a
  `validator_weights` module-state row (epoch, validators, weights,
  suspended set) before computing the post-state hash, so the
  committed post-state hash covers the exact epoch weights in force.
  A missing epoch row writes an explicit deterministic marker.

Tendermint-style locking (`LockState` in `bft.rs`, wired in
`p2p.rs`):
- On observing a prevote quorum (polka) for a block, a validator
  records it as valid block/round and locks on it (locked
  block/round) before precommitting. A stale polka never moves the
  lock backwards.
- A locked validator prevotes a different block only in a higher
  round whose proposal carries `valid_round >= locked_round` plus a
  proof-of-lock: the polka votes themselves, verified as a weighted
  prevote quorum for that exact block/height/valid_round (full
  signature verification in `on_proposal`). Invalid/missing polka on
  a claimed valid_round rejects the proposal.
- Proposers re-propose their valid (polka'd) block with its polka
  instead of building a fresh block locked validators would refuse.
- No nil votes: a locked validator that cannot prevote simply does
  not prevote that round. Lock/valid state resets per height and is
  preserved across rounds within a height.
- Equivocation slashing is unchanged and covers v4 proposals
  (unit-tested: evidence validates, wrong-but-signed weights hash
  rejected).

Status/next steps (specific, honest): external security audit not
yet done; future-round votes are still dropped rather than buffered
(round catch-up happens via higher-round proposals); apply
re-executes after speculation by design; admission/balance reads can
observe an in-progress ambient transaction on the same node
(consensus reads are guarded; client reads are not yet).

## Correctness evidence

- Benchmark convergence/accounting: baseline and after runs, all 20
  scenarios each — identical height/block hash/module state hash and
  alice/bob native + DEMO balances on all nodes, bob delta exactly
  equals finalized count, submitted == finalized + failed-receipt +
  admission-rejected + unresolved, unresolved=0. After run:
  finalized == submitted in every scenario (no double-execute, no
  silent drops under load).
- Tamper check under batching (release):
  `python3 scripts/benchmark_tps.py --skip-build --tamper-check --label tamper-after`
  val1 proposes with a wrong post-state hash
  (`NUSA_TAMPER_POST_STATE_HASH=1`); 50 module ops at conc=50 all
  finalized exactly once via honest proposers, converged, honest
  logs show post-state-hash mismatch rejections. PASS (75.25 TPS
  during the tamper run).
- `cargo test`: 223 passed, 0 failed, 6 ignored (56 lib + 152 node
  bin + 15 zkvm_prove). Includes new unit tests: weighted proposer
  proportionality/rotation/zero-weight/suspended, weights hash,
  locking rules, proposal v4 weights/polka signature binding,
  wrong-weights-hash rejection, equivocation evidence on v4,
  preverified tally equivalence, flush-once-per-block and
  validator-weights snapshot in state hash.
- `scripts/acceptance_phase6.py` (debug): as-is it now fails one
  check reproducibly — "shielded merkle path served by val2" —
  because it queries val2 immediately after the deposit response
  from val1 with no convergence wait; faster finalization exposed
  the apply-lag race (val2/val3 were still at height 16, deposit
  block 17 finalized on val1). With a one-line
  `h.wait_converged(ports, h.latest(ports[0])["height"], timeout=60)`
  before the path query (patched copy in /tmp, acceptance script
  itself not edited — coordinator to apply), acceptance phase 6
  passes **57/57**: weighted quorum (minority cannot finalize,
  80/100 finalizes), oracle slash, shielded deposit/withdraw/
  double-spend, zkVM v2, bridge light client, NUSD, crash mid-apply
  atomicity + recovery, convergence. Epoch length 6 with 60/20/20
  stake exercises weighted proposer/locking/weights snapshot across
  epoch boundaries.
- Phase 3 acceptance not run: it assumes a separately provisioned
  Postgres on 127.0.0.1:55433 with fresh DBs; phase 6 acceptance
  covers the same BFT quorum/sync surface plus weighted staking.
- Debug-build note: 3-validator debug batches of 50 module ops can
  exceed the 3 s round timeout on this shared VM (speculative
  execution is 10-50x slower unoptimized); the adaptive step timeout
  mitigates, release is unaffected. Sequential debug is faster than
  phase 6 (single-node module conc=1 measured 15.4 TPS debug vs
  0.82/s phase-6 sequential debug).

Files changed (workstream A only):
- `scripts/benchmark_tps.py` (new)
- `src/consensus/bft.rs`, `src/consensus/producer.rs`,
  `src/consensus/p2p.rs`
- `src/core/module_log.rs`
- `src/rpc/server.rs` (dispatch path + persist rule)
- `Cargo.toml` (release profile only)
- `CHANGES-PHASE7-PERF.md` (this file)

No push/commit made; coordinator integrates.
