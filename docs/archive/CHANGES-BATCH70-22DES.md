# Batch 70 — 22 Dec 2026

Rollup restore escrow coverage + L2/deposit equality. This
completes the escrow-vs-ledger restore sweep (GameFi 67,
shielded 68, rollups 70; bridge/stablecoin/DEX/lending/
marketplace/governance/fungible were covered in earlier
batches).

- `RollupService::restore_checked` (async) is now the
  production path on boot and rollback/state-sync: recorded
  deposits per rollup must be covered by the actual L1 escrow
  balance `system:rollup:{id}:escrow`. A tampered snapshot can
  no longer invent withdrawable deposits. Plain `restore`
  remains the ledger-unchecked variant for tests/local use,
  documented as such.
- Invariants on every restore, before live state is touched:
  deposits only for existing rollups, from non-system
  addresses, totals checked-add; L2 balances sum exactly to
  recorded deposits per rollup (deposit/withdraw adjust both,
  L2 transfers conserve, fraud-revert replays both); no L2
  balances without deposits.

## Tests
`batch70_restore_checked_escrow_coverage_and_l2_equality`.
Full workspace: 790 passed / 0 failed / 15 ignored.
