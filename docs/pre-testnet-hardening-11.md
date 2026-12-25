# Pre-testnet hardening 11 — fail-closed genesis startup (candidate)

Previously the storage constructors ignored genesis insertion errors,
and main logged a failed tip read but continued. The four fixed system
account inserts also discarded DB errors and printed success.

The genesis header operation now returns Result and startup stops on
unreadable state or failed initialization. The dev, founder, community
and zero-funded UBI accounts are initialized or checked together in a
storage transaction, before optional development allocations and RPC/
consensus start. Existing balances are preserved. After height zero,
a missing system account stops startup rather than re-crediting a
potentially spent allocation. Investigate and restore from verified
state; do not reset the database. The original amounts, hard cap,
vesting and reward/fee rules are unchanged.

Regression tests cover initial balances, restart without replacing
spent zero balances, missing system accounts after genesis and rollback
of a simulated missing row on the CI scratch Postgres database. The
existing boot/restart and supply invariant integration tests remain.

This does not prove all storage invariants or recover corrupt history.
Height-zero legacy partial initialization remains repairable by
create-if-absent; coordinated genesis spec and external testnet/audit
remain necessary. No live deployment or key removal.
