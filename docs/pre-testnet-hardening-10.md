# Pre-testnet hardening 10 — committed epoch authority (candidate)

Live quorum formerly fell back to current stakes on absent/unreadable
epoch records and equal weights for legacy empty weight rows. Two nodes
could then choose different validator authority at the same height.

Proposal and vote admission, consensus ticking, proposal signing and
certified block apply now use the same committed epoch validation as
certified snapshot import. Epoch zero uses the configured static set.
Later epochs require the correctly numbered and effective-height record,
a locally committed boundary, a unique non-empty active set and positive
complete weights without overflow. Invalid records fail closed; no
live/static or equal-weight fallback on missing weights. The epoch lookup
uses the execution guard to avoid reading ambient speculative state.
Invalid newly derived P2P boundary sets abort apply rather than be saved.
The status endpoint reports epoch_error instead of substitute voters, and
the handshake config hash binds the policy.

Signed regressions reject static certificates before the epoch record is
committed, reject invalid records, and ensure ambient epoch writes rolled
back before lookup cannot authorize voting. Valid committed sets accept
votes. Existing multi-replica epoch tests verify consensus convergence.

This is a coordinated pre-testnet change. Invalid/legacy state may halt
instead of finalizing under the wrong set. Sync or investigate; do not
remove database state or keys. This does not establish external checkpoint
trust, a minimum dynamic validator count, or distributed liveness. No
economy, chain ID or deployment change; independent testnet/audit remain.
