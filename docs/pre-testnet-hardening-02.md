# Pre-testnet hardening 02 — consensus replay state

Base: merged PR #2 (main commit 34e63cd). That exact PR head passed
13/13 CI jobs, 883 Rust tests, PostgreSQL restart and Docker node build;
cargo audit reported zero known vulnerabilities (11 allowed warnings),
pip-audit clean. This is internal CI evidence, not an external audit.

## H-02: replay domain and state commitment

Previously local HTTP auth and replicated module ops shared the same
nonce store and neither was committed by the Merkle root. The new
persistent logical namespaces distinguish local and consensus claims.
Only consensus claims are Merkle leaves (escaped signer + full u64
nonce), with incremental dirty tracking in memory/KV and Postgres
row triggers. Local claims never consume consensus nonces and cannot
join an ambient block transaction. Unprefixed old claims have ambiguous
provenance: retain them as local replay history, never promote them to
finalized consensus claims.

Exported snapshots v3 contain only consensus nonce pairs, restore the
authenticated root, reject duplicate nonce pairs and old versions, and
preserve the destination's local replay history. PostgreSQL's signed
BIGINT representation preserves all u64 bits. In-process tests cover
root change, backend incremental vs full root, local/consensus domain
separation, rollback, snapshot tampering and local state preservation.

## Pre-testnet protocol cutover

State hash scheme is now `merkle-v2-consensus-auth-nonces`, included
in the handshake config hash. Snapshot version 3 is incompatible with
v1/v2. Startup refuses a non-genesis database missing the new schema
marker. Do not overwrite or delete legacy data, keys, or any backup:
use a fresh isolated pre-testnet database and coordinated validators.
No chain ID, token supply, Ed25519/ML-DSA format or monetary policy
changes. No live deployment is authorized.

## H-08: partial admission isolation

Local HTTP nonce claiming and replicated HTTP/P2P module admission
serialize against the process-global execution lock during their
state-sensitive checks. The guard is released before waiting for
finalization or network broadcast. This is not yet complete committed
read isolation: all external queries, event streams, receipt fallback,
tx admission and long-running reads need their own coherent committed
read policy and regression tests. Resource fairness and bounded nonce
retention are still open.

## Remaining release gates

CI proof for this patch is pending. Public testnet, independent
validators, snapshot certificates across independent secrets, external
audit and production readiness remain unproven. No mainnet go-ahead.

## Review follow-up

A local KV replay claim previously could be acknowledged before the
background flusher, allowing a crash/restart replay. Persist new local
claims before returning success, and test reopening without a block
commit. Snapshot import now attempts restoration on root computation,
root mismatch or KV durability error, and propagates rollback failure
instead of hiding it. This is not yet crash-atomic snapshot replacement
on PostgreSQL; coordinated independent recovery remains a separate gate.
