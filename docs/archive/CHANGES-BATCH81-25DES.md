# Batch 81 — non-EVM per-entity module-state rows (25 Dec 2026)

Founder permission (25 Dec 2026 12:14 WIB): "Aku paham isi repo
bisa menjalankan kode saat diproses, lanjutkan batch 80 sampai 83
di clone itu: build, test, edit, ukur TPS, secret-scan, push tiap
batch." Head before: `6f5adec` (batch 80). Tokenomics locked and
unchanged: cap 19,000,000 = dev 2M + Founder 1M + community
airdrop 2M + public emission 14M, reward 5, halving 1,400,000
blocks, 12s block time, BFT-only. Architecture unchanged.
VPS/testnet/watchdog/tunnel, zahran-2-chain, QRIS/payments,
dynamic anti-spam fee: untouched. KZG/BLS remain fail-closed.

## What changed

Every remaining replicated non-EVM module that persisted one
whole-module JSON blob now persists per-entity
`module_state` rows, via one schema-driven decomposition
engine (`src/core/module_rows.rs`). The snapshot JSON format
of each module is unchanged; only its persisted decomposition
changed. Rows are `module-row-v4:<module>:<path…>` (path
segments percent-escaped), one row per entity, plus small
meta rows carrying the non-collection remainder (scalars /
params) of each split object and which fields were split
out. The root meta row is the format marker.

Modules now on rows (entity granularity):

- `token` (marked dirty by almost every module op — the most
  frequently written blob): per ERC20/ERC721 token meta row,
  per-holder balance row, per owner→spender allowance row,
  per token-id owner/approval row, per-owner operator row.
- `oracle`: per asset→oracle submission row, per deviation /
  slash-evidence row, per pending-deviation row.
- `dex`: per pool, per user position list. `lending`: per
  pool, per user position meta + per user→asset amount rows.
  `stablecoin`: per user position (+ protocol meta).
  `marketplace`: per NFT / listing / auction / collection.
  `bridge`: per transaction / processed claim / locked asset
  / wrapped token / validator / outflow window / withdrawal.
  `rollups`: per rollup, per depositor, per L2 balance /
  storage entry. `gamefi`: per game / NFT / player /
  tournament / guild / staking pool / lootbox / pending
  lootbox / achievement / marketplace listing.
- `shielded`: per leaf / hash commitment / auth pubkey /
  root / nullifier (index rows; order preserved, gaps fail
  closed). `private-contracts`: per contract (keyed by id),
  per nullifier. `wasm-rpc-registry`: per contract meta
  (bytecode) + per storage entry, so a storage-changing
  execute no longer rewrites bytecode rows.
- Core state: `validator-delegations-v1` per delegation
  (validator/delegator/status/release-height key),
  `system:ubi` per verified identity / used proof id,
  `system:tokenomics` meta + per genesis allocation / vesting
  release id (the per-block reward save now rewrites only the
  small meta row).

Still a blob, stated plainly: `wasm-storage` only — it is
local-only state excluded from the state hash by design
(batch 16), not replicated state. EVM accounts/receipts were
already per-row (batches 78/79).

## Semantics

- Save diffs the decomposed row set against stored rows:
  only changed/new entity rows are written, rows of
  deleted/pruned entities are deleted (batch delete, Merkle
  dirty trigger is per-row on Postgres; memory/KV dirty
  tracking likewise), untouched entity rows are not rewritten
  and stay byte-identical.
- Migration: a legacy blob under the bare module name loads
  read-only and migrates deterministically to rows on the
  first save under this format, deleting the blob (RPC
  modules migrate at boot persist; delegations/UBI/tokenomics
  on their first core save; WASM registry on first
  deploy/execute persist). If rows and a stale blob both
  exist, rows win — a crash between writing rows and deleting
  the blob cannot resurrect it (batch-78 rule).
- Rollback: row writes/deletes ride the ambient block
  transaction, so speculative execution and block rollback
  undo migration and row writes together; the in-memory
  restore hook reassembles module snapshots from the raw
  row listing (or a legacy blob) exactly as before.
- Snapshot export/import and state-sync carry the rows like
  every other `module_state` entry; the restore hook
  reassembles from them. Reassembly is fail-closed: rows
  without a root marker, unknown/leftover rows, and array
  index gaps are errors, never a partial load.
- Coordinated upgrade: the leaf set changes versus batch 80,
  so `MODULE_STATE_FORMAT` is bumped to
  `module-state-v4:evm-per-account-rows-receipt-per-tx-rows-non-evm-per-entity-rows-legacy-migrates-on-first-save`,
  bound into the consensus `config_hash` — pre-81 nodes are
  rejected at handshake instead of diverging. Safe while the
  public testnet is OFF; all validators upgrade together.

## Honest limits / remaining gaps (batch 82+)

- In-memory module services still hold whole state and
  `snapshot()` still serializes the whole module; saving
  reads the module's existing rows to diff, and load is
  whole-module reassembly at boot/rollback. What became
  per-entity is the persisted leaf set and the write set:
  a mutation touches O(changed entities) module-state
  leaves instead of one whole-module leaf. Loading only
  touched entities into the services is NOT done: they
  validate cross-entity invariants on restore (token
  balances sum to supply, bridge/lending escrow coverage,
  shielded roots), so on-demand entity load needs a service
  redesign; `load_module_entity` provides the single-entity
  row read for future callers.
- External reads observing uncommitted speculative state
  (batch-80 gap), sustained multi-block 600/block and
  >600/block capacity, KZG/BLS fail-closed, gates 1–2
  in-process only, multisig signers/thresholds, genesis
  liquidity reserve, public testnet and external audit
  remain open as before.

## Tests

New regression tests in `src/core/module_rows.rs`:
decompose→reassemble round-trip for all 15 row modules;
legacy token blob migration (blob deleted, untouched holder
row byte-identical after a mutation + token deletion,
deleted entity rowless, diff-write count = changed entities
only, on-demand entity read, reload from rows into a fresh
state with identical snapshot and identical
`module_state_hash` root); ambient-transaction rollback
undoes migration (blob restored, no rows, root unchanged);
reassembly fails closed on missing root marker and array
index gaps. Existing module snapshot/restore, rollback-hook,
dirty-module, shielded, WASM registry and oracle-evidence
tests updated to read reassembled snapshots and pass.

Workspace: `cargo test --workspace --locked` — 874 passed /
0 failed / 15 ignored (4 new module-rows tests included).
