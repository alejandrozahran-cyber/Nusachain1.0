# Batch 78 — EVM per-account module-state rows (24 Dec 2026)

Founder approval: 24 Dec 2026 08:57 WIB ("Lanjuttt zarex dong").
Head before: `59fe4f2` (batch 77). Chain IDs, cap/allocation
(19M = dev 2M + Founder 1M + public 16M), BFT-only, reward 5,
halving 1.6M blocks, 12s block time, dynamic UBI equal split:
all unchanged. VPS/testnet/watchdog/tunnel, zahran-2-chain,
domain/repo rename, anti-spam fee, QRIS/payments, docs
tidy/README showcase: untouched. KZG/BLS remain fail-closed
(provenance still unverified).

## Per-account rows (done, wired + tested)

- EVM contract accounts now persist as per-account
  module-state rows (`evm-account-v2:0x<40 hex>`), receipts in
  one row (`evm-receipts-v2`, pruned to the most recent
  10,000), plus a small format marker
  (`evm-state-format-v2`). Other modules keep one canonical
  JSON value each.
- Accounts load on demand: execution, `eth_call`/estimate,
  `eth_getCode`/`eth_getStorageAt` and the coded-address
  pre-check fetch only the account rows they touch
  (`ensure_account`); receipts load only for receipt/log
  queries or when a new receipt is recorded. Saving writes
  only changed account rows, deletes pruned account rows
  (new `WorldState::delete_module_state`, Merkle dirty
  tracking on memory/KV and Postgres), and rewrites the
  receipts row when a receipt was recorded. An EVM tx now
  touches O(touched accounts) module-state leaves instead of
  cloning/canonicalising the whole EVM blob per save.
- Migration: a legacy batch-73..77 blob under `evm-state-v1`
  loads read-only in legacy mode and migrates deterministically
  to rows on the first EVM save (every account, including
  untouched ones, plus receipts), deleting the blob. Fresh
  state is row format from birth. If the marker exists, rows
  win over any stale blob. Writes ride the ambient block
  transaction, so a block rollback undoes migration and row
  writes together; snapshot/restore and state-sync carry the
  rows like every other module-state entry.
- Coordinated upgrade, stated plainly: the leaf set and
  therefore the state-root format change versus batch 76/77.
  `MODULE_STATE_FORMAT` bumped to
  `module-state-v2:evm-per-account-rows-…`, bound into the
  consensus `config_hash`, so pre-78 nodes are rejected at
  handshake instead of diverging. Safe while the public
  testnet is OFF; all validators upgrade together.
- Honest remaining O(state) terms: the receipts row is
  rewritten per EVM tx (bounded by the 10,000-receipt prune),
  call frames snapshot-clone the touched-accounts-only world,
  and non-EVM modules still persist whole-JSON blobs.
- Tested: `batch78_legacy_blob_migrates_to_per_account_rows`
  (migration, untouched account byte-identical, deleted
  account rowless, receipts preserved, reload + root equality
  with an independently built row state),
  `batch78_row_mode_prune_deletes_row_and_fresh_state_is_rows`,
  and the batch-73/74 deploy/call/revert/two-validator tests
  now run against rows (50 seeded dummy accounts migrate
  byte-identical on deploy).

## Tests

- Workspace: 866 passed / 0 failed / 15 ignored
  (`cargo test --workspace`).
- EVM state: 6 passed / 0 failed.

## Still waiting on Founder decisions (unchanged)

Multisig signer addresses + threshold (dev/Founder buckets),
delegation commission rate, genesis liquidity reserve vs
post-cliff pool, UBI verification provider, bridge withdraw
policy, GameFi rules, public testnet, external audit, domain
purchase, GitHub repo rename, trademark.
