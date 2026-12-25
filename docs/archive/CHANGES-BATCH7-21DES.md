# Batch 7 — Wire remaining orphans (21 Dec 2026)

Audit v2 C-items. Zahran: "Kerjaaaaa woiii lanjutinnn" — everything
implemented + integrated, no unused code. Head before: `f44671a`
(batch 6 stubs, Rust 430 passed / 0 failed / 7 ignored).

## Executor modes in the production path (`NUSA_EXECUTOR_MODE`)

All executor variants now run in the live block path
(`module_log::execute_block_effects_with_context`, used by producer,
BFT apply and speculative execution; miner round too), selected by
`NUSA_EXECUTOR_MODE`, default `sequential`, unknown values fall back
to sequential with a warning:

`sequential | block-stm | block-stm-optimized | parallel | batched |
fast | mega | extreme`

- Block-STM / optimized: optimistic parallel candidates against a
  versioned snapshot; commit in block order with conflict
  abort/retry (failed or stale-read candidates re-execute), then
  apply through the same sequential `apply_nusa_tx`. The optimized
  variant previously skipped re-execution of optimistically-failed
  candidates; aligned with Block-STM.
- Parallel executor rewritten: the old version spawned apply tasks
  concurrently, so same-sender sequence conflicts could fail
  nondeterministically. Now signature/hash verification runs in
  parallel and state apply is deterministic in block order.
- Batched/fast/mega/extreme gained `*_at` forms so receipts carry
  the deterministic block timestamp in every mode.
- Equivalence: every mode through the production dispatch produces
  identical receipt statuses/order/timestamps and final
  balances/sequences as sequential on the mixed fixture (valid,
  wrong-sequence, self-transfer, insufficient balance, new
  account), plus a conflict-heavy same-sender set for
  block-stm/block-stm-optimized/parallel. `extreme` is stricter
  (rejects invalid signatures); all validators must run the same
  mode, as with any execution config.
- Benchmark: `run_in_memory_benchmark` now measures all 8 modes on
  identical signed sets from 50 independent senders, labeled
  in-memory execution, not finalized TPS. Measured numbers are in
  the batch report; official finalized TPS remains
  `scripts/benchmark_tps.py`.

## State/ultra cache in the read path

`WorldState::get_balance` / `get_sequence` /
`get_balance_and_sequence` are served by a two-level
`AccountReadCache` (LRU `StateCache` front, `UltraCache` second
level with promotion), shared across clones. Safety rules:

- Bypassed (read-through, no populate) while an ambient block
  transaction is active, so uncommitted effects are always visible.
- Cleared on ambient commit and rollback.
- Cleared after direct mutations outside a block transaction
  (create/set/add balance/sequence, transfer, apply tx).
- `NUSA_ACCOUNT_CACHE=off` disables; capacity via
  `NUSA_ACCOUNT_CACHE_CAPACITY` (default 10,000).
- Stale-read tests cover direct mutation, ambient rollback,
  ambient commit, and in-transaction visibility.

## core/governance.rs duplicate removed

The in-memory duplicate `Governance`/`Proposal` implementation is
gone. `core::governance::tally` is now the single tally rule
(strict majority + quorum) used by `rpc::governance::execute_proposal`,
with the same failure-reason wording. Vote weight remains 1 per
account (stake weighting is a separate roadmap item).

## MiningPool wired to the miner (flag, default off)

`MINING_POOL_ENABLED=true` + `MINING_POOL_ADDRESS` (required;
misconfiguration logs and falls back to direct credit) +
`MINING_POOL_FEE_PERCENT` (default 2, clamped ≤50). In pool mode
the miner registers, submits a share equal to block difficulty,
and the 98% reward is distributed by shares inside the same
ambient mining-round transaction (`distribute_reward_in_tx`);
standalone `distribute_reward` wraps its own transaction.
Default off = direct credit, byte-identical behavior. Whether PoW
mining itself stays remains Zahran's pending decision.

## Go sidecar deployed in compose

`nusa-go-sidecar` service builds from `l1-core/Dockerfile`,
healthchecks `GET /health`, binds `127.0.0.1:8081` only (no auth of
its own), serves the 16-module registry at `/v1/modules`. The Rust
node's `GO_EVENT_URL` now defaults to `http://nusa-go-sidecar:8081`
(`GO_EVENT_URL=off` runs standalone). Authority boundary unchanged:
Rust core authoritative, sidecar mirrors/measures only.
`scripts/test_compose_sidecar.py` pins the wiring statically.
**Live Docker stack not verified** (no Docker in the dev VM).

## pq-ffi production consumer

`nusa-pq-tool` (pq-ffi bin): operator CLI over the exported C ABI —
`keygen|sign|verify <scheme> <files...>`, secret files 0600 and
never printed, verify exit 1 on failure, unknown/`-aes` schemes
exit 2. Integration tests cover dilithium2 + ed25519 roundtrip,
tamper rejection, secret mode, unknown scheme.

## Remaining queue / decisions

Hard cap value + vesting, miner PoW keep/disable, UBI verification
provider, bridge withdraw/vault vs deposit-only, GameFi achievement
rules, EVM vs WASM-only, public testnet + independent validators,
external audit, CI completion (workflows permission), live Docker
stack verification, finalized-TPS re-measure per executor mode on a
live multi-validator network before any mode becomes default.
