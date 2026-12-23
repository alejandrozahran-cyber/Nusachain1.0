# Batch 77 — eth_createAccessList tracing + sustained TPS + web3-client EVM surface (23 Dec 2026)

Founder approval: 23 Dec 2026 17:02 WIB ("Lanjut zarex dong").
Head before: `ce1c760` (batch 76). Chain IDs, cap/allocation
(19M = dev 2M + Founder 1M + public 16M), BFT-only,
reward 5, halving 1.6M blocks, 12s block time, dynamic UBI
equal split: all unchanged. VPS/testnet/watchdog/tunnel,
zahran-2-chain, domain/repo rename, anti-spam fee,
QRIS/payments, docs tidy/README showcase: untouched, as
instructed. KZG/BLS remain fail-closed (provenance still
unverified).

## 1. eth_createAccessList (done, wired + tested)

- The EVM now records actual accesses during execution
  (`traced_accounts` / `traced_slots` in `Shared`), distinct
  from the EIP-2929 warm sets: pre-warmed sender, coinbase,
  precompiles and caller-supplied access-list entries are NOT
  reported unless execution actually touches them.
- Recorded: BALANCE/EXTCODESIZE/EXTCODECOPY/EXTCODEHASH and
  CALL-family targets (via `account_access_cost`), SLOAD and
  SSTORE slots, SELFDESTRUCT beneficiary, CREATE/CREATE2 and
  top-level call/create targets.
- `TopOutcome.access_list` carries the traced list, sorted,
  with sender and precompiles 0x01..=0x09 excluded (implicitly
  warm; listing them only wastes intrinsic gas). Reverted
  execution still reports what it touched.
- RPC `eth_createAccessList` replaces the batch-76 honest
  error: pass 1 simulates with the caller-supplied list (if
  any) and traces; the traced list is merged with the
  caller's; pass 2 re-runs with the merged list so `gasUsed`
  is the cost WITH the list applied (geth semantics).
  Response `{accessList, gasUsed}`, plus `error` on revert.
  Deployment (no `to`) supported. Historical block tags
  rejected honestly (no archive state), same as eth_call.
  Traced lists exceeding the tx caps (1024 addresses / 8192
  keys) fail closed.
- No consensus change: tracing is simulation-only, execution
  semantics and gas are byte-identical, so no scheme/config
  hash bump.
- Tested: `batch77_create_access_list_tracing` (SLOAD/SSTORE
  slots, BALANCE other, sender + precompile exclusion,
  revert tracing, warm gas with traced list applied) and the
  batch-73 end-to-end RPC test now also asserts
  `eth_createAccessList` against a deployed contract.

## 2. Sustained TPS measurement (honest, multi-block)

- Harness fix (`scripts/benchmark_tps.py`): presigning more
  txs than the 200-sender pool previously repeated each
  sender's sequence (duplicates rejected). Sequences now
  advance per reuse, and counts above the pool submit in
  waves of 200, waiting for each wave to finalize (admission
  requires the exact current sequence, so one sender
  contributes at most one admitted tx per block), with
  same-tx retries while the sequence bump commits.
- Measured (release build, 3 BFT validators, separate
  Postgres DBs, canonical 12s block time, native transfers):
  600 submitted / 600 finalized / 0 rejected, 3 blocks,
  200 ops/block, elapsed 35.85s, **16.74 finalized TPS**,
  block interval 11.95s, converged on all nodes, accounting
  exact.
- Honest reading: this is sustained multi-block finalization,
  but the rate is limited by the harness's 200-sender pool
  (200 admitted txs per 12s block), not by a measured chain
  capacity ceiling. Block cap is 2500 txs
  (`MAX_TXS_PER_BLOCK`); capacity above 200/block is NOT
  measured by this run and must not be quoted. The historical
  ~149 TPS remains unreproduced; do not quote it. In-process
  bench numbers are not finalized TPS. No 50K claim.

## 3. Explorer / wallet end-to-end gap (web3-client)

- `web3-client` still claimed "Zarax has no EVM" in its
  header, README, method docs and mock tests — stale since
  batch 72. Updated to the real surface; `estimateGas` now
  passes `accessList` through, `createAccessList` normalizes
  `value` like `ethCall`, and `getLogs` was added.
- Self-tests green: web3-client 10/10 groups (mock now
  covers eth_call/getStorageAt/createAccessList/getLogs),
  explorer-frontend, web-wallet, wallet-app all pass.
- Not claimed: a live browser session against a running node
  was not part of this batch.

## 4. Per-account module-state rows (deferred, honestly)

- Still not done as a storage-format change: it changes the
  Merkle leaf set / state-root format across mem/KV/Postgres,
  snapshot/restore and state-sync — a coordinated upgrade
  deserving its own batch with migration tests. The
  `MODULE_STATE_FORMAT` config-hash binding from batch 76
  remains the mechanism that makes old nodes fail the
  handshake when that upgrade is taken. Safe while the public
  testnet is OFF.

## Tests

- Workspace: 864 passed / 0 failed / 15 ignored
  (`cargo test --workspace`).
- New: `batch77_create_access_list_tracing`; batch-73 RPC
  end-to-end extended with eth_createAccessList.

## Still waiting on Founder decisions (unchanged)

Multisig signer addresses + threshold (dev/Founder buckets),
delegation commission rate, genesis liquidity reserve vs
post-cliff pool, UBI verification provider, bridge withdraw
policy, GameFi rules, public testnet, external audit, domain
purchase, GitHub repo rename, trademark. Per-account
module-state rows remain the next coordinated-upgrade
candidate.
