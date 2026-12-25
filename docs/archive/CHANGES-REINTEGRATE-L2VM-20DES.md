# Re-integration of the public src/ feature set with phase 7 + wallet + perf (20 Dec 2026)

## Why

Consolidation commit `f2e5520f` unified phase 7, wallet compatibility
and the 20 Dec performance work into Nusachain1.0, but it overwrote
the larger public `src/` (parent `81a56f29`) wholesale instead of
merging per file. The public tree had continued evolving after
phase 6 (chain-id binding, hybrid PQ, UBI/tokenomics, bridge
light-client, rollup L2 state/WASM/ZK, WAL/fast-sync, snapshot
export/import, …), so the overwrite silently dropped real features,
most visibly the l2-vm integration in `src/rpc/rollups.rs` /
`src/rpc/server.rs` (net about −9.7k lines in `src/`, 16.8k deleted).

Zahran directed: focus on Nusachain1.0 only, it must carry the
latest features, integrate the lost work back. He explicitly
approved compiling/testing/processing/pushing after being told the
cloned code had hit an execution-risk check.

## Strategy: union, not revert

Parent `81a56f29` `src/` is the base (it is the larger, more
security-hardened feature set); phase 7 / wallet / perf features
from `f2e5520f` are ported onto it. Nothing from either side is
dropped without being named below.

## Restored from the public tree (parent 81a56f29)

- **Rollups / l2-vm**: per-rollup isolated L2 state (balances +
  contract KV), bridge deposit crediting L2 balance, withdraw
  against L2 balance, submit validating L2 balance and dry-running
  the WASM payload via `nusa-vm`, batch execution of L2
  transactions, optimistic fraud proof re-executing WASM and
  reverting state, ZK rollup validity proof (real Winterfell STARK
  over the batch transition), experimental-ZK gate
  (`NUSA_ENABLE_EXPERIMENTAL_ZK`, default off) for ZkRollup and the
  shielded pool, operator auth for rollup deploy/batch
  create/finalize, deposit log + replay protection.
- **Chain-id binding everywhere**: `active_chain_id()` /
  `validate_chain_id()`, mempool rejection of foreign-chain txs,
  proposal/vote payloads bound to chain id, bridge claim domain
  separation, signed-request canonical payload with chain id.
- **Hybrid PQ**: v2 address commits to both Ed25519 and PQ keys
  (`address_from_hybrid_pubkeys`), domain-separated Ed25519/PQ
  signing digests, hybrid signed requests, parallel batch
  signature verification, strict raw-tx trailing-byte rejection.
- **UBI + tokenomics in Rust state**: UBI claim/cooldown/sybil and
  pool guards, block-reward halving, fee split/burn, dev-fund
  vesting, contract-deploy fee, supply summary.
- **Bridge**: EVM light-client checkpoint verification, canonical
  assets + decimals, daily outflow rate limit, external
  deposit/withdraw, wrapped-token reserve accounting.
- **DeFi modules**: DEX global pools (NUSA/USDC, NUSD/USDC),
  minimum-liquidity and 256-bit math; lending interest accrual,
  withdraw/withdraw-collateral with health factor, self-liquidation
  guards, dynamic-decimals valuation; stablecoin USDC secondary
  collateral with separate ratio/threshold, NUSD boot init, burn
  solvency; GameFi unstake with principal/reward escrow isolation;
  token dynamic decimals, reserved-symbol rejection, NFT
  creator/owner guards.
- **Consensus/P2P**: equivocation detection + slashing evidence,
  BftLockState locking, WAL persistence/recovery, fast-sync
  certified snapshots, peer auth/scoring/PEX rate limits, sentry
  isolation, block/tx/op limits, validator unjail/slash/unsuspend,
  top-N validator rotation.
- **Server/state**: state snapshot export/import (guarded),
  dirty-module-only snapshot persistence, CORS handling, limited
  body reader, compute semaphore, fail-closed module-state init at
  boot, restore-from-snapshots, `/module/state-hash`,
  `/state/snapshot/export|import`, `/v1/wasm/deploy`,
  `/validator/unjail`, `/zkvm/prove` routes.
- **WASM VM sandbox**: bytecode size limit, fuel metering,
  spawn-blocking execution.

## Ported from phase 7 / wallet / perf (f2e5520f)

- **Wallet compatibility**: tx v3 secp256k1 (EIP-155 legacy +
  EIP-1559), `src/core/eth_tx.rs` RLP decoder, `src/rpc/eth.rs`
  eth_* adapter (chainId, balance, nonce, gasPrice, estimateGas,
  sendRawTransaction, tx/receipt/block lookup, no-EVM errors),
  Add Network package, explicit PQ exemption for v3 only.
  V2 keeps the parent hybrid address/digests (see above).
- **BFT**: stake-weighted proposer (smooth weighted round-robin,
  600/200/200 over a permille cycle for 60/20/20), `weights_hash`
  epoch commitment bound into proposal payload v5,
  `verify_proposal_weighted`; P2P selects/verifies/signs with it.
- **Miner**: reward credits inside the ambient block transaction
  (atomic block+txs+reward, injected-failure rollback tests).
- **Producer**: batching window/caps (`BLOCK_BATCH_WINDOW_MS`,
  `BLOCK_MAX_MODULE_OPS`, `BLOCK_MAX_TXS`), mempool polling instead
  of fixed interval, prev-state hash read under the execution guard.
- **P2P**: event-driven consensus wakeup (Notify on
  proposal/vote/tx/op arrival, 200 ms fallback for round timeouts).
- **Oracle**: crash-vs-deviant quorum with pending deviations and
  corroboration window.
- **zkVM**: 256-instruction v2 programs (wide AIR; ≤64 keeps the
  phase-6 AIR), degenerate-prover panic guard — plus the parent
  proof-bounds validation (size/width/trace-length) kept.
- **Decimals**: parent range 0..=18 kept (phase 7 allowed 0..=36;
  parent validation/tests win on conflict), `usd_value` / `base_amount_for_usd`
  helpers, `erc20_decimals` / `asset_decimals` accessors. Parent
  dynamic-decimals valuation in DEX/lending/stablecoin retained.
- **Performance**: sequence-reset 3→1 query, debit+credit single
  CTE (self-transfer sequential), admission balance+sequence one
  query, module snapshots batch-saved via UNNEST, canonical-JSON
  direct string escaping (byte-identical, hash input unchanged).
  Parent UNNEST receipt/transaction inserts and dirty-module
  tracking retained.

## Intentionally not restored / superseded

- `src/state.rs` (f2e5520f): trivial in-memory account map, unused
  by the parent tree; superseded by `WorldState`.
- `src/bin/tps_bench.rs` stub (f2e5520f): parent bench (Ed25519/PQ
  batch + Wasmtime L2 compile/cache) restored instead;
  `scripts/benchmark_tps.py` remains the finalized-TPS measure.
- Phase 7 `LockState` (f2e5520f): parent `BftLockState` already
  implements Tendermint locking with WAL persistence; kept parent.
- Phase 7 module-dispatch flush hook: parent dirty-module tracking
  already persists only mutated modules; batch UNNEST save added.
- Old `50K TPS` claims: still not used; finalized TPS numbers are
  the measured ones in `CHANGES-PERF-20DES.md`.

## Verification

Verified 20 Dec 2026 on the exact pushed tree (`8a4f365`, after
`a8bf684`), staging clone aligned to `origin/main`, clean tree:

- **Tests**: `cargo test --workspace --locked` — 351 passed,
  0 failed, 6 ignored. Per target: nusa-chain lib 93 passed /
  3 ignored, nusa-node bin 234 passed / 3 ignored, zkvm_prove
  17 passed, nusa-vm (l2-vm) 7 passed, other bins and doc-tests
  0. Exit code 0. (Compiler warnings only, mostly unused imports.)
- **Rollup/L2 surface**: 7 `rpc::rollups` tests passed, including
  L1→L2 WASM execution + batch + withdraw flow, optimistic fraud
  proof re-executing WASM and reverting state, ZK rollup real
  Winterfell STARK validity proof, deposit/withdraw moving real
  balances capped by deposits, operator-auth/deposit-replay/ZK
  gate, and snapshot restore round-trip. A live HTTP boot check
  was not run: the node requires a Postgres `DATABASE_URL` and no
  local Postgres is available in this environment; testnet stayed
  off.
- **Secret scan**: pushed diff `f2e5520f..8a4f365` (30 files,
  +16,922/−4,080) scanned for private-key headers, GitHub/AWS/
  Slack/OpenAI-style tokens, credential assignments, and
  personal/Barokah data — no hits. The only `secret`/`api_key`
  matches are code identifiers and a test-fixture derivation.
