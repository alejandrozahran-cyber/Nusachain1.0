# Phase 7 — hardening (workstream B notes for coordinator)

Nusa Chain is a serious private blockchain under active development.
This file records engineering status and next steps for the
hardening workstream; specific not-yet-audited components are called
out as status items where they occur.

Scope owned/edited: `src/rpc/token.rs`, `src/rpc/oracle.rs`,
`src/rpc/lending.rs`, `src/rpc/stablecoin.rs`, `src/rpc/dex.rs`
(decimals usage), `src/consensus/miner.rs`, `src/rpc/zkvm_real.rs`,
this file. No commits/pushes from this workstream; coordinator
integrates.

## 1. Token decimals from TokenRegistry (done)

- `CreateTokenRequest.decimals: Option<u8>` (JSON-optional, so
  `POST /token/create` accepts `"decimals": 6` with no server.rs
  change; absent = 12 at creation, the legacy phase ≤6 implicit
  value). Range 0..=36, immutable after creation (no setter).
- Registry stores decimals per token, in snapshot (`decimals`
  field; old snapshots without it restore as 12) and in
  `get_erc20_balance` / `list_erc20_tokens` responses.
- `TokenRegistry::erc20_decimals(asset)` / `asset_decimals(asset)`
  (native NUSA = `NATIVE_DECIMALS` 12 by definition of the native
  unit; unknown token = error, never an assumption).
  Pure helpers `usd_value(amount, decimals, price)` and
  `base_amount_for_usd(usd, decimals, price)`.
- Lending: `prices_for` now returns a `Valuation` {prices,
  decimals}; `value_usd`/`amount_for_usd` scale by each asset's own
  decimals. Price-dependent ops fail if the token is unknown.
- Stablecoin: mint scales collateral by collateral decimals and
  minted amount by NUSD's actual registry decimals (NUSD created
  with `NUSD_DECIMALS` = 12; a pre-existing NUSD with other
  decimals is honoured). Burn, health, position ratio, stats ratio
  and supply/per-user caps (now whole-unit caps converted at actual
  decimals) likewise. `MIN_COLLATERAL`/`MIN_MINT` remain base-unit
  dust guards (pre-existing semantics, comments corrected).
- DEX: reserves/swap amounts/LP shares are raw base units;
  constant-product amount_out and price impact are
  decimals-agnostic (documented in module doc). Whole-unit price
  (`get_pool`) and quote `rate` now use each token's registry
  decimals and expose `token_a_decimals`/`token_b_decimals`
  (`null` + raw-ratio fallback only for a legacy pool token missing
  from the registry).
- Grep audit for `1e12`/`10^12`/`1_000_000_000_000`/assumed-12 in
  owned files: remaining hits are the native-unit definition, the
  legacy creation/restore default, and tests. Ratio-only math
  (utilization, rebalance %, liquidation bonus %, DEX price
  impact) is same-asset and decimals cancel.
- Tests: `decimals_stored_snapshot_and_valuation` (6/18-decimal),
  `six_decimal_token_collateral_valued_correctly` (lending:
  10 whole SIX @ $2 → borrow power $15),
  `six_decimal_collateral_mint_and_burn` (stablecoin: 3 whole SIX
  @ $2 → 4 whole NUSD, exact burn return),
  `six_decimal_pool_price_and_swap` (DEX price 2.0 not 2e-6, swap
  ~19.9 whole SIX, whole-unit quote rate).

Coordinator note: acceptance scripts that create DEMO/NUSD without
`decimals` keep 12-decimal behaviour unchanged.

## 2. Oracle deviation guard vs market crash (done, one wiring item)

- Deviant submission (> `ORACLE_MAX_DEVIATION_PCT` from fresh
  median of others) is still rejected from the median and slash
  evidence is recorded immediately (phase-6 acceptance shape
  preserved), but it is now also held as a *pending deviation*
  (snapshot field `pending_deviations`, additive; price view
  exposes it).
- Corroboration: when pending deviants from other oracles agree
  with a new deviant submission within `ORACLE_CRASH_BAND_PCT`
  (default half the max deviation) and together reach
  `crash_quorum(active)` = ceil(2/3 · active), min 2 — active =
  distinct oracles with a fresh accepted or pending observation
  for the asset including the submitter — the move is accepted as
  a market move: corroborating pendings + current submission enter
  the median, their slash evidence is **retracted** (removed from
  the snapshot, so slash-oracle evidence verification then fails),
  response carries `"market_move": true, "corroborated_by": n`.
- Lone deviant or disagreeing deviants: unchanged — rejected,
  evidence slashable. Staleness unchanged; pendings expire with
  the staleness window (evidence remains). Accepted submission
  clears the submitter's own pending.
- Tests: `market_crash_quorum_accepted_without_slash` (2.0 → first
  mover 1.0 rejected+pending+evidence → 1.05 corroborates →
  median 1.05, evidence empty → third oracle joins at 1.02),
  `disagreeing_deviants_stay_slashable`,
  `crash_quorum_is_two_thirds_min_two`, existing deviant test
  unchanged and passing.
- **Coordinator wiring (module_log.rs, workstream A):** a slash
  executed before the quorum forms would still hit an honest first
  mover. Recommended: in `validator/slash-oracle` evidence
  verification, reject while
  `deterministic_now - evidence.judged_at < ORACLE_CRASH_CORROBORATION_SECS`
  (new env, suggest default 120, must be identical on validators).
  Trade-off: phase-6 acceptance slashes seconds after the deviant
  submission, so acceptance must set the env to 0 or wait out the
  grace. Not implemented here (file ownership).
- Honest limits: first movers are rejected until quorum forms;
  2/3 of active oracles colluding can move the price (same trust
  assumption as BFT quorum); if many configured oracles are
  offline, "active" is only the fresh set, so quorum is easier to
  reach — deliberate, documented in oracle.rs.

## 3. Miner reward inside block transaction (done in miner.rs)

- `Miner::mine_block` now holds `module_log::execution_guard()`
  and runs the whole round — unbonding release, mempool tx
  execution, block insert, tx insert, miner (98%) + UBI pool (2%)
  reward credits — inside ONE ambient WorldState transaction
  (`begin/commit/rollback_ambient_tx`, same mechanism as BFT
  apply). Any failure rolls back everything; tx-insert failure is
  now fatal to the round (previously logged and left a block with
  missing tx rows). `blocks_mined` increments only after commit.
- Integration API for coordinator/producer if rewards ever move
  into BFT apply: `Miner::reward_ops(block_number) ->
  MiningRewardOps` and `Miner::credit_reward_ops(&ops)`, which
  **refuses to run outside an ambient transaction**, so a reward
  cannot commit separately from its block. Exact integration
  point: inside the apply ambient transaction, after block insert,
  before commit — no producer/module_log change needed for
  MINING_MODE (miner is the sole producer there; main.rs wiring
  unchanged).
- `MiningPool::distribute_reward` is likewise atomic (ambient tx
  + execution guard; shares cleared only after commit; signature
  now returns `Result<(), String>` — no other callers in tree).
- Trade-off documented in miner.rs: guard + DB tx held across PoW
  search (executed tx set determines block hash), so local
  mutations wait during a mining round. In-memory backend ambient
  tx is the pre-round clone (same as BFT apply there).
- Test-only hook `NUSA_FAIL_MINER_AT=after_block_insert|after_reward`
  (default off). Tests:
  `failed_round_rolls_back_block_and_reward` (both fail points:
  tip stays genesis, no miner/UBI credit; clean round then pays
  exactly once), `credit_reward_ops_requires_ambient_tx`,
  existing sequential/reward-once test extended with UBI check.
- Not covered: Postgres crash-mid-mining-round acceptance (ambient
  tx mechanism itself is phase-6 crash-tested; miner round is a
  new caller). Suggest coordinator add a mining-mode crash check
  to acceptance.

## 4. zkVM: 256-instruction v2 + no prover panic (done)

- `MAX_V2_PROGRAM_LEN` 64 → **256**. AIR parameterized by pc bits
  chosen from program length alone: ≤64 instructions use the exact
  phase-6 AIR (6 pc bits, width 59, 65 constraints, same degrees/
  stabilizers), so **phase-6 proofs still verify** and new proofs
  for ≤64 programs are phase-6-format (shielded-pool guest,
  55 instructions, unaffected). 65..=256 use the wide AIR (8 pc
  bits, width 61, 67 constraints, MLE constraints degree 8 with
  matching stabilizer); those proofs need a phase-7+ verifier.
  v2 program-id domain unchanged. Step cap (4096) and memory
  (32 cells) unchanged; trace length still min 64 rows, power of
  two. `parse_program` cap stays 512 (v1), jump targets < 256.
- Degenerate-trace panic fixed at the API boundary: all
  prove/verify/decode calls (v1 + v2) run under `guarded()`
  (catch_unwind) → graceful `Err` naming the panic, never a panic
  into RPC. Requires panic=unwind (default profile; no
  panic=abort in Cargo.toml — coordinator: keep it that way or
  this guard is void).
- Tests: `v2_wide_256_instruction_program_proves_and_verifies`
  (255×ADDI + HALT, output 255; wrong output rejected; JMP 200
  executes), `degenerate_and_invalid_programs_never_panic`
  (constant-acc v2 + v1, empty, 257, unknown opcode, bad mem,
  INV-of-zero, 256 without HALT — all Err or valid proof).
  Measured (debug build, shared VM): 256-instruction program
  proof 44,387 B, prove 3,809 ms, verify 5 ms. Legacy Fibonacci
  proof unchanged at 51,656 B (phase-6 size), confirming the
  legacy AIR path is byte-compatible in shape. The degenerate
  constant-accumulator case reproduced the winterfell degree-check
  panic and returned it as a graceful Err (panic message still
  prints to stderr via the default hook; the process survives).
- Remaining status: not RISC-V/EVM; 256-instruction / 4096-step /
  32-cell limits are the current engineering bounds; constraint
  evaluation loops over the 256-entry program table per row, so
  wide proving is heavier than legacy — measured, not hidden.

## 5. In-memory handler transactionality (audited; fixes + precise gaps)

Already transactional in shape (validate → balance legs →
infallible ledger mutation; restores build-then-swap): lending
supply/borrow/collateral/repay/liquidate/flash-loan, stablecoin
mint/burn/rebalance/liquidate, DEX add/remove/swap (multi-leg
rollback via `move_legs`), token/oracle/lending/stablecoin/DEX
snapshot restore.

Fixed in this workstream:
- Token create: fallible creator-supply transfer now happens
  **before** inserting into any registry map (previously a failed
  transfer left a half-created token with no shadow ledger).
- Token transfer: shadow-ledger balance pre-checked before core
  transfer, so core/shadow divergence fails cleanly instead of
  being hidden by saturating shadow math.
- Stablecoin `ensure_nusd_token`: legacy migration total
  validated against supply cap **before** creating the token
  (previously a mid-migration failure stranded a half-migrated
  ledger that retries would skip).
- Rollback failures are now reported in error messages (lending
  liquidate, stablecoin mint/burn/liquidate) instead of silently
  ignored; DEX/flash-loan already reported them.
- Miner round + pool distribution: see §3.

Precise remaining non-transactional spots (honest status):
1. **In-memory module state vs ambient DB transaction** (all
   modules): during speculative/apply execution, handler state
   mutations are visible in memory before commit; reconciliation
   is by the module_log restore hook on rollback and reload from
   DB on restart — handlers are not self-transactional. A crash
   mid-apply is safe (DB tx rolls back, restart reloads), but a
   concurrent local read can observe speculative in-memory state.
   Fixing this properly needs handler state versioning/snapshotting
   per execution — coordinator-level design, not done here.
2. **Multi-leg rollback is best-effort**: if a reversal leg itself
   fails (escrow drained concurrently is prevented by locks in
   most paths, but a DB error can still do it), balances can be
   left partially moved; the failure is now always reported in
   the error. Within BFT apply the ambient DB transaction covers
   native legs; ERC20 shadow-ledger legs are in-memory (see 1).
3. **Stablecoin `ensure_nusd_token` side effect**: first mint/
   burn/liquidate/rebalance creates the NUSD token + migrates
   legacy balances even if the enclosing operation then fails.
   Idempotent initialization, but it is a state change on a failed
   op (and, in speculative execution, reconciled only via
   snapshot restore — the token registry snapshot is part of
   module state, so this is consistent across validators).
4. **Oracle deviant rejection mutates state on Err** (evidence +
   pending) — intentional and replicated; listed so nobody
   "fixes" it into losing slash evidence.
5. **DEX initial LP shares** `sqrt(amount_a·amount_b)` on raw
   units: share magnitude depends on the pair's decimals; fairness
   between providers of the same pool is preserved (ratio-based),
   cross-pool share comparability is not meaningful. Documented,
   not changed (changing it would reprice existing pools).

## Env vars introduced (must be identical on all validators)

- `ORACLE_CRASH_BAND_PCT` (default: half of `ORACLE_MAX_DEVIATION_PCT`)
- Test-only: `NUSA_FAIL_MINER_AT` (default off)
- Proposed, not implemented (coordinator): `ORACLE_CRASH_CORROBORATION_SECS`

## Test evidence (this workstream, debug build)

- token+lending+stablecoin+dex: 23 passed (incl. 4 new decimals tests)
- oracle: 7 passed (incl. 3 new crash/quorum tests)
- miner + zkvm: 14 passed (incl. 2 new miner atomicity tests,
  wide-256 and degenerate/invalid zkVM tests)
- Full `cargo test`: see final report (parallel workstream A edits
  may cause transient failures in their files)
