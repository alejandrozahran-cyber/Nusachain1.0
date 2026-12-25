# Pre-testnet hardening 09 — authenticated snapshot export budget (candidate)

The P2P fast-sync export path already limits outbound transfers and caps
JSON serialization at 32 MiB, but authenticated HTTP snapshot export
could enqueue unlimited expensive exports and buffer oversized replies.

HTTP export now tries the same two outbound slots as P2P when consensus
is active, or two local slots for a standalone recovery node. A busy
request returns HTTP 429 before it acquires the execution guard or reads
state. Serialization uses the same bounded writer as P2P; overflow
returns HTTP 413 instead of constructing a larger serialized response.
Each successful HTTP body owns its permit along with its allocated bytes
so the slot is released when the response bytes are drained or dropped.
Errored or canceled exports release their permits normally. The existing
internal API-key gate and snapshot format/MAC/certificate are unchanged.

Regression tests cover slot exhaustion, collection through the same
single-frame Hyper adapter, retained clones, and release on drop.
Existing P2P writer-cap, queued frame and committed-read tests remain.

The cap is on serialized snapshot bytes, not total process RSS or DB
row materialization. A slow client can occupy a slot; this bounds
concurrency but does not guarantee throughput or socket write deadlines.
HTTP import retains its existing configured request-body cap. No real
network deployment or state/key deletion. Independent testnet and
external audit remain prerequisites.
