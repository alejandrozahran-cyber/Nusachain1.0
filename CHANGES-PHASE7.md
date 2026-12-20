# Phase 7 — measured TPS, batched finalization, consensus completion, hardening

Nusa Chain is a serious private blockchain project under active
development. Phase 7 focused on performance first (measured, not
claimed), then consensus completion and hardening. Detail notes:
`CHANGES-PHASE7-PERF.md` (benchmark tables/methodology),
`CHANGES-PHASE7-HARDENING.md` (decimals/oracle/miner/zkVM).

## Performance: honest benchmark, before/after

`scripts/benchmark_tps.py` (new) measures **finalized** TPS only:
release build, fresh PostgreSQL DBs, pre-signed load (client signing
excluded, stated), ops counted only after all nodes converge to
identical height/block hash/module state hash/balances, with exact
accounting (submitted == finalized + failed + rejected + unresolved;
unresolved = 0 in both runs). Reproduce:
`python3 scripts/benchmark_tps.py --skip-build --label after --out /tmp/bench-after.json`
(3 validators share one 1.5-CPU VM, so absolute numbers are a floor
for dedicated hardware; batched variance ~±10%.)

| topology | kind | concurrency | before TPS | after TPS | after p50 |
|---|---|---:|---:|---:|---:|
| 3 validators | module ops | 1 (sequential) | 1.66 | **8.79** | 77 ms |
| 3 validators | module ops | 50 | 31.93 | 95.69 | 458 ms |
| 3 validators | module ops | 200 | 42.41 | **110.78** | 1406 ms |
| 3 validators | native tx | 1 (sequential) | 1.83 | **13.26** | 84 ms |
| 3 validators | native tx | 200 | 86.99 | **142.64** | 863 ms |
| single node | module ops | 200 | 219.75 | 407.86 | 302 ms |
| single node | native tx | 200 | 303.99 | 476.05 | 228 ms |

Full 20-scenario tables in `CHANGES-PHASE7-PERF.md`. The old "50K TPS"
material was a CPU-loop benchmark and is not a chain TPS figure; it
has been removed from the README claims.

Bottlenecks removed:
- Consensus loop ticked every 200 ms advancing one phase per tick
  (~800 ms/block floor) → event-driven loop; single-node producer
  500 ms interval → mempool polling.
- Batching: `BLOCK_BATCH_WINDOW_MS=5`, `BLOCK_MAX_MODULE_OPS=500`,
  `BLOCK_MAX_TXS=500`; a full batch proposes immediately, a lone op
  waits only the 5 ms window.
- Loopback HTTP dispatch (new reqwest client per op) and persisting
  all 10 module snapshots after every op/request → direct in-process
  dispatch, snapshots flushed once per block inside the ambient
  block transaction.
- Proposer self-speculation deduped, receipts not re-persisted,
  vote signatures verified on receipt, re-gossip only for aged ops.
- Release profile: opt-3, thin LTO, codegen-units 4, strip,
  `panic="unwind"` kept (zkVM graceful errors rely on it).
- Load bug fixed: tip/prev-hash reads could join another proposal's
  speculative transaction and reject honest proposals; validation now
  holds the execution guard, round timers are per-step adaptive.

Remaining limiter: every voter speculatively executes and apply
re-executes (required for post-state-hash voting), plus a full
module state hash per block, on shared CPU.

Correctness under load: finalized == submitted in all 20 after-run
scenarios, converged, unresolved/rejected = 0. Tamper check: a
validator proposing a wrong post-state hash under 50-op load — all 50
ops finalized exactly once via honest proposers, converged.

## Consensus completion

- **Stake-weighted proposer**: deterministic smooth weighted
  round-robin over epoch weights (60/20/20 → 600/200/200 proposals
  per 1000 heights, unit-tested); zero-weight/suspended validators
  are never selected; equal weights reproduce the previous rotation.
- **Weights commitment**: proposal v4 binds `weights_hash` in the
  proposer signature; voters and apply/sync reject mismatched
  weights; each block writes the epoch `validator_weights` row before
  the post-state hash, so the committed hash covers exact weights.
- **Tendermint-style locking**: polka → valid block/round + lock
  before precommit; a locked validator prevotes a different block
  only in a higher round carrying a verified proof-of-lock polka;
  proposers re-propose the valid block; locks reset per height and
  never move backwards on stale polkas. Equivocation slashing
  unchanged and unit-tested on v4 messages.

## Hardening

- **Token decimals from the registry** (0–36, immutable, legacy
  snapshots restore as 12): lending/stablecoin/DEX valuation and
  quotes scale by actual per-token decimals; tested with 6- and
  18-decimal tokens. Native NUSA is 12 by definition.
- **Oracle crash vs deviant**: deviant submissions are held pending;
  if a quorum of oracles corroborates the new level within a tight
  band (`ORACLE_CRASH_BAND_PCT`), it is accepted as a market move and
  slash evidence is retracted. A lone deviant stays slashable.
  Slash-oracle executes only after the corroboration window
  (`ORACLE_CRASH_CORROBORATION_SECS`, default 120, compared against
  the deterministic block clock) so an honest first mover cannot be
  slashed before corroboration arrives.
- **Miner reward inside the block transaction**: unbonding, tx
  execution, block/tx insert, and miner/UBI credits commit or roll
  back together; injected failures leave tip and balances untouched.
- **zkVM**: program limit 64 → 256 instructions (≤64 keeps the exact
  phase-6 AIR, so phase-6 proofs still verify; 65–256 uses a wider
  AIR). Degenerate prover panics are caught and returned as errors.
  Measured (debug): 256-instruction proof 44,387 B, prove ~3.8 s,
  verify 5 ms.
- **Handler transactionality**: token create/transfer and stablecoin
  migration paths reordered so fallible steps precede mutation;
  rollback failures are reported instead of swallowed. Remaining
  in-memory-handler visibility during speculative execution is
  documented in `CHANGES-PHASE7-HARDENING.md`.

## README reframing

The README now describes Nusa Chain as what it is: a serious private
blockchain project under active development, with current-phase
status, measured performance, and specific engineering status/next
steps (external security audit not yet done, shielded-pool hash
upgrade planned, bridge light client scope). It does not claim
production readiness for real funds.

## Acceptance

- Benchmark before/after as above; convergence and exact accounting
  in every scenario.
- `cargo test`: **223 passed, 0 failed, 6 ignored** (phase 6: 203).
  Release and debug builds succeed.
- Acceptance: phase 6 **57/57**, phase 5 **42/42**, phase 4
  **42/42**, phase 3 **21/21**. Intentional script updates:
  phase-6 script waits for convergence before the shielded path
  query and sets `ORACLE_CRASH_CORROBORATION_SECS=0` (it slashes
  seconds after the deviant submission); phase-5 script waits for
  convergence before reading val3's oracle median. Both races were
  exposed by faster finalization, not code regressions.
- Wallet self-test and explorer `go vet`/`go test` pass.

## Remaining gaps / next steps

- Speculative + apply re-execution and full state hash per block are
  the next performance targets; client balance reads can observe an
  in-progress ambient transaction on the same node.
- Shielded-pool hash upgrade to Poseidon and larger Merkle tree
  (`docs/PHASE8-SPIKES.md`).
- Real Ethereum light client; bridge unlock gating.
- ML-DSA migration (node first, then wallet).
- Future-round votes are dropped rather than buffered.
