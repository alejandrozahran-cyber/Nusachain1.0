# Pre-testnet hardening 04 — certified snapshot trust (candidate)

A shared snapshot MAC authenticates the envelope but cannot establish
independent consensus trust. Certified snapshot import/export now require
a complete block header and recompute its committed hash. Export rejects
missing/corrupt stored block payloads, transaction encodings and root/tip
mismatches instead of producing a partial header.

Snapshot quorum verification at epoch zero uses the configured genesis
validator set. At later epochs it requires a locally committed epoch
record and its boundary, a unique nonempty active set, and complete
positive, non-overflowing weights. It never falls back to current stakes,
the static set, empty weights, or an incoming snapshot's own epoch data.
A fresh node without the epoch checkpoint must sync the intervening
blocks first. No change to the general consensus quorum formula here.

Tests cover complete header export and import, omitted/changed header
despite re-signing the MAC, a validly signed future epoch with no local
trust anchor, empty epoch weights and a valid local record.

This does not yet remove the shared MAC, implement authenticated epoch
transition proofs, preserve historical payloads after restoration, or
certify crash-atomic restore and post-restore module reload. A restored
node without a complete local tip payload cannot export a certified
snapshot until it obtains a valid finalized payload. The shared MAC
remains required in production. External audit and independent testnet
remain required; no tokenomics, chain ID, or deployment changes.
