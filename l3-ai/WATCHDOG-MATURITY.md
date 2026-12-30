# L3 watchdog maturity: local controls and remaining mainnet gates

This is a pre-mainnet watchdog, not an external security audit, permissionless
data-availability proof, or replacement for finalized L1 adjudication.

## Monitoring

The authenticated scan/status API distinguishes an observed **global** scan
from a targeted/manual result. An empty filter is rejected. Unknown rollup
types, invalid status flags, inconsistent retained IDs/tail/roots, invalid
deadline data, missing finalized transaction history and dangling or duplicate
transaction identities cannot be mistaken for complete coverage.

- `replay_coverage_complete` applies to challengeable batches actually observed
  in that scan. It does not claim an authenticated view of all rollups.
- `coverage_complete` is deliberately stricter: nonempty full-scope live scan,
  complete replay, no anomalies or limitations. Dry-run and targeted views
  are never global live coverage.
- The latest attempt and last successful global observation age are separate.
  Ages use monotonic time, and subset scans cannot refresh global readiness.
  `watchdog_status` can be idle, dry_run, limited, anomaly, stale, scanning,
  not_scanned or covered. HTTP liveness remains independent.
- Scope is active optimistic unfinalized batches in **the observed RPC
  snapshot**. ZK/Sovereign rollups are not covered by this fraud watchdog.
  `independent_da_verified` is always false.
- Earliest-finalization time and near/past-window counts are informational,
  compared to local wall time. A batch is still challengeable until actually
  finalized/reverted; the clock alone is not a verdict.

The configured RPC response reader rejects duplicate JSON object members,
non-UTF-8 encoding and non-finite numeric values, including in journaled
receipt bodies. An invalid receipt is not proof of nonexecution or permission
to retry; preserve the reserved operation and reconcile its exact identity.
This does not authenticate a remote node or independently prove finality.
The L3 HTTP client does not inherit proxy environment variables or environment
TLS trust overrides. It uses the configured RPC origin, normal certificate
verification and no redirects. This prevents an inherited proxy from
receiving a scoped RPC credential or signed body. Use an explicitly trusted
direct connection or the operator's authenticated tunnel, never disable TLS
verification to work around a trust error. This is not remote node attestation.


## Durable challenge intent journal (optional direct client, required live service)

Dry run remains the default and opens no journal. A deployed auditor started
with `DRY_RUN=false` now also requires:

- `AUDITOR_CHALLENGE_JOURNAL_PATH`: absolute path inside an existing
  service-owned private directory (0700), e.g. a dedicated persistent volume.
- `AUDITOR_CHAIN_FINGERPRINT`: the independently approved exact height-zero
  genesis identifier as 64 lower-case hex characters (without the `0x` prefix),
  not a fingerprint obtained from the same untrusted RPC endpoint. The live
  journaled auditor checks the node's reported chain ID and stored genesis at
  startup, each scan, before signing a challenge and before reconciliation.
  Mismatch/unavailability is fail-closed. Its credential may read only this
  dedicated identity endpoint in addition to existing scoped routes. This
  detects accidental wrong network/anchor, not authentication against a malicious
  endpoint; independently authenticate transport and node before deployment.
  Preserve old journals whose historical scope used a different fingerprint;
  no automated migration, reassignment or deletion.
- `NUSA_NONCE_FILE`: persistent, private path for the dedicated challenge key's
  nonce counter; one signer/process/journal/nonce set, never shared with trading
  or operator keys. Provision an existing service-owned directory (0700)
  and a private regular nonce file (0600), or leave the file absent only
  for a newly provisioned signer. A corrupt, out-of-range, linked,
  shared-readable, or unexpectedly changed file stops live signing;
  no automatic reset. Writes sync the file and directory before signing.
  If persistence fails, stop the process and inspect the high-water mark
  before restarting; do not delete it to bypass this guard.
- If using `NUSA_KEY_FILE`, provision a bounded regular file (0600) in a
  service-owned private directory (0700) on trusted ancestors; links and
  hard links are refused in both dry-run and live modes. A missing, empty,
  or invalid explicitly selected file stops startup rather than choosing
  an ephemeral identity. The loaded regular file must remain stable across
  the bounded read; this is not a trust boundary against a hostile owner. With no key or file configured, dry-run may
  still generate an ephemeral identity. Existing 32-byte seed and matching
  64-byte seed-plus-public-key encodings remain accepted. An inconsistent
  64-byte keypair is refused. Keep old keys/backups; no file migration or
  deletion is performed.
- Explicit dedicated Ed25519 key and scoped read/fraud-only RPC credential.
  Do not assign a consensus validator or operator private key to the watchdog.
  The L3 compose credential is configured separately as `RPC_WATCHDOG_API_KEY`
  on the node. It permits only the watchdog's signed fraud-proof POST and
  explicit rollup/receipt/health reads; it cannot authorize operator routes.
  Verify the distinct key configuration and node identity before enabling
  a persistent live watchdog. Other service roles require separate review.

No existing compose profile is automatically enabled by these changes.
Direct scratch/test clients can construct the watchdog without a durable
journal, but their unresolved submission outcomes are blocked only in
process until restart and are **not** a production deployment mode.

The journal takes an exclusive local lock, checks private ownership and modes,
uses SQLite full synchronous transactions, and reserves exact ModuleOp IDs
before network submission. It stores only chain/signer scope, rollup ID,
batch ID, root digest, operation ID, status and timestamps/receipt height.
No private key, signed body, signature, proof, node credential or raw root is
stored. The existing Rust content ID uses SHA256 over domain and UTF-8
length-prefixed fields followed by BE nonce/timestamp/chain ID.

A 202, timeout, missing or mismatched response identity, unavailable receipt,
or inconsistent batch observation does not authorize re-signing. A successful
POST or receipt alone is not called a successful challenge. The journal
requires matching receipt ID/height/success and a fresh committed node
observation of the exact batch ID and claimed-root digest marked reverted
(and not finalized). A reversion observed without the matching successful
receipt is unattributed. A receipt rejection is terminal for this local
reservation. Unknown/pruned outcomes are never automatically retried.
Decimal batch identifiers must match the locally reserved canonical decimal
representation exactly; leading-zero strings or other malformed encodings
cannot resolve an uncertain submission. Offline synthetic backup fixtures
cover both a prepared reservation and a successful receipt with unresolved
batch state. The copy retains their exact operation IDs, refuses duplicate
reservations and contradictory receipts, and leaves the source unchanged.
A separate synthetic child exits abruptly just after its synchronous
reservation commits; reopening the journal retains the pending intent and
refuses a replacement. This is process-exit evidence, not a power-loss test.
This is local SQLite evidence only: no live client, nonce recovery, signing
or automatic resubmission is performed. A copy must never be activated as a
second live watchdog; independently reviewed recovery and exclusive operator
authority remain required.

The operator must investigate them; do not delete/reinitialize the database
to clear reservations. The journal retains all reservations and fails closed
at its 10,000 record limit. Audited archival/retention, durable volume backup,
and a replica coordination policy are required before scaling.

Only already-existing trusted-node GET endpoints
`/module/op/<id>` and `/rollups/<id>/batch/<id>` are used for reconciliation.
Reconciliation is bounded to four pending records per global scan, in
least-recently-checked order. The local node is not an independently certified
data availability source. Do not expose these full reads on a broad public
admin endpoint or give the verifier credentials that can import snapshots or
produce blocks.

## Independent WASM replay protocol draft

`src/wasm_replay_protocol.py` is a **non-authorizing interface draft**.
It neither executes WASM nor contacts or spawns a worker. The
watchdog still treats verification based on RPC-reported WASM outputs as
monitor-only (`wasm_execution_output_used_not_independent_vm`).
The draft prepares bounded canonical UTF-8 JSON requests:

- protocol `zarax-l2-replay-v1`, trusted release/rules fingerprint, previous root;
- prestate balances as decimal u128 strings and string KV state;
- original ordered raw transactions: hash, from, to, decimal value, base64 data;
- SHA256 request correlation over exact canonical body (domain-separated).

Reported execution output, fuel and unrelated RPC fields are **omitted**.
The response is bounded to 4 KiB and must match the request ID, protocol,
and pinned rules fingerprint. Computed root and fuel/count or a structured
error/availability observation are shape-checked. Every parsed response
explicitly returns `usable_for_challenge: false`. Matching metadata from a
worker is not execution attestation.

Required implementation/activation steps:

1. Share the exact L1/L2 batch execution and Wasmtime engine via the Rust
   `nusa-vm` crate, not a second ad-hoc Python implementation. Use the pinned
   Cargo.lock and Wasmtime 36.0.25 in this revision, no imports/WASI/FS/network.
   Preserve exact output/KV extraction semantics, including UTF-8 lossy
   decoding, serde JSON, signed i32/i64 return, two-i32 pointer/len ABI,
   NaN canonicalization, 1M fuel per tx, memory/table/output/write limits.
2. Worker process/container has clean env, no wallet or RPC credentials/mounts,
   no inherited sensitive FDs, no network, non-root read-only FS, bounded CPU,
   RSS, process count and stdout, wall time and bounded compiled-module cache.
   Kill/reap on timeout. Worker infrastructure failures, unsupported rules
   versions or malformed input remain **coverage limitations**, never fraud.
   Distinguish deterministic VM failures from resource/host-local failures
   in L1 adjudication before enabling WASM auto-challenge.
3. Pin consensus VM rules version per active batch/upgrade epoch, retain
   compatible old engines through the complete challenge window. Avoid
   changing interpreter behavior retroactively for unfinalized historical batches.
4. Get bounded L1 replay manifests/chunks containing ordered tx bytes and
   prestate, consistent counts/cursors, immutable view tied to a committed
   certified L1 tip and authenticated artifact/state commitment. A 32 MiB
   client receive limit alone does not prevent L1 full-history clone/serialization
   exhaustion or guarantee completeness. The existing full /rollups snapshot
   is not production DA; independent watchers cannot freely validate it now.
5. Test real worker and L1 on matching and dishonest WASM batches: forged
   reported output ignored, exact root and fuel, Unicode/nested JSON and
   1024 KV cap, invalid pointers/len, imported host function rejection,
   traps/infinite fuel, memory growth, unsupported return types, wasm version
   mismatch, worker timeout/kill, oversized requests/outputs, restart replay,
   reversion/rebatch convergence, and only bounded valid signed challenge.
   Existing L1 remains sole adjudicator. No unilateral rollback authority.
6. External review, independent replay/data-availability and multi-host
   watchdog/testnet soak remain mainnet blockers.

## Tests

Run:

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s l3-ai/tests -v
```

Unit and HTTP mock fixtures test controls, journal recovery and deterministic
encoding. They do not exercise the real Rust worker or establish a certified
mainnet replay source. The actual module-op ID/receipt agreement still needs
a live isolated Rust-node integration fixture before live activation.

## Offline Rust replay worker (pre-mainnet increment)

The `l2_replay_worker` binary uses the same shared transaction transition and
BLAKE3 root implementation as L1. It receives strictly canonical bounded
requests on stdin; its Wasmtime budget, output/working-state limits and error
handling are deliberately conservative. The Linux-only Python offline runner
requires a locally trusted executable SHA-256 and pinned rules fingerprint,
executes the same open file descriptor with resource/time/output limits and a
minimal environment, and validates the response. It opens nonblocking before
checking file type, rejects FIFO/symlink inputs and caps hashing to the initial
size plus a single growth probe. Operators must keep the pinned release
immutable; this does not defend against a hostile local owner. It does not implement a
general OS network sandbox and must not be used for arbitrary executable code.
The worker itself has no signing, network, live RPC or key access. No worker
computed result is a fraud proof; errors are unavailable, not adjudicated as
fraud. No automated challenge or live watchdog activation is wired here.

For the disposable integration fixture only:

```sh
cargo build --locked --bin l2_replay_worker
python3 scripts/test_l2_replay_worker.py --worker target/debug/l2_replay_worker
```

The helper fingerprint binds source and dependency lock, but is not external
attestation, and self-reported values cannot be trusted in production. An
operator must pin a verified release/binary independently. No prestate or
transaction-availability proof is provided by this worker; authenticated
retention/history, versioned runtime activation, certified L1 commitments,
independent host verification and exit liveness are still release gates.

## Offline signed testnet retained observations

`src/retained_replay_observation.py` verifies a deliberately separate,
non-authorizing testnet evidence format. The verifier supplies an expected
roster of 2–8 distinct observer labels and distinct, independently pinned
32-byte Ed25519 public keys, an independently verified **testnet** checkpoint
(height, tip hash and state root), exact batch/rules identity and a fresh
unpredictable 32-byte challenge identifier in lowercase hex. The operator
must establish these inputs out of band and enforce one-time use and expiry;
this module has no clock, registry, persistent replay tracking or certificate
validation. Never reuse wallet, consensus, bridge, or production signer keys.

The public statement is the domain `zarax-offline-testnet-retained-observation-v1`
followed by a NUL byte and canonical ASCII JSON (sorted keys, no whitespace).
It binds testnet chain ID 1313376901 as a context tag, verifier challenge,
observer label, rollup/batch/rules identity, claimed checkpoint and root,
request identity, transaction count and SHA-256 of the exact request and proof
bytes. The context tag alone does not prove the capture came from that chain.
Every roster member must have a valid detached signature; duplicate keys,
unknown/repeated labels, missing members, changed bytes or context and
over-budget captures fail closed. The existing Merkle inclusion and exact
replay corroboration checks still run for every capture, even with valid
signatures. The module does not sign, access private keys, contact any node,
or execute a worker. The tests sign disposable synthetic fixture material only.

A valid result authenticates statements against **only the supplied pinned
keys** and verifies inclusion relative to the **supplied trusted root**. It
does not establish independent operator ownership, certified L1 finality,
durable DA, an observed live network, or challenge authority. Classical
Ed25519 observation signatures are test tooling only, not the chain's PQ
signer migration or a proposed on-chain protocol. Before any live evidence
workflow, agree the trust roster and checkpoint acquisition, challenge
lifetime/storage, independent key custody, collection and fault/recovery plan
with the actual test operators and complete the security review.

For offline review of existing **test-only** signed artifacts, run on Linux
with the existing L3 environment:

```sh
python l3-ai/src/retained_replay_observation_cli.py \
  --trusted-context /path/to/verifier-trust.json \
  --observations /path/to/collected-observations.json
```

The first file must be independently prepared by the verifier, not taken
from an observer or generated from its apparent checkpoint. It is a JSON
object with exactly these fields: integer `chain_id` (1313376901),
`challenge_id` (64 lowercase hex), `rollup_id`, canonical decimal string
`batch_id`, `rules_fingerprint` (64 lowercase hex), integer
`trusted_height`, `trusted_tip_hash` and `trusted_root` (0x-prefixed
lowercase 32-byte hex), and `roster` (array of objects with `label`
and `public_key`, the latter 64 lowercase hex). Only test observation
public keys are appropriate here.

The separate observations file is an array with one object per roster
member: `observer`, `signature` (128 lowercase hex), `request_id`,
`request_base64`, `claimed_root`, `tip_height` (canonical decimal string),
`tip_hash`, integer `tx_count`, and `proof_base64`. The base64 fields
contain the exact original request and proof bytes in canonical padded
base64, not reserialized JSON. The CLI refuses duplicate/extra fields,
noncanonical values, non-regular files and symlinks, caps trust input at
16 KiB and encoded evidence at 45 MiB, and retains the 32 MiB decoded
aggregate cap. It does not create or modify files, sign, contact a network
or store a challenge. On failure it exits nonzero and prints a generic
error without echoing the source data; on success it outputs only a compact
non-authorizing observation result. Always check the result's explicit
ownership, finality, availability and challenge flags, which remain false.

### Optional local single-use observation session (test-only Python API)

`retained_replay_observation_session.issue_session(path, trusted_context,
ttl_seconds)` accepts the same independently pinned testnet context as
above, **without** a challenge ID. The verifier chooses a new directory
beneath its own trusted local parent. The API generates a fresh 32-byte
random challenge with a 1–3600 second local-clock lifetime, validates
context and roster, and writes a private, exclusive session record. Share
only the returned public context, never copy/share the session directory.
The untracked read-only CLI remains unchanged.

`verify_once(path, evidence_bytes)` uses the verifier's stored context
and the same artifact, signature and inclusion verifier; it requires a
fresh local clock before/after validation and after marker creation. A
successful result is returned only after an exclusive consumption
marker has been flushed, including the local directory. Invalid evidence
does not consume the session; concurrent or later callers using the same
directory cannot obtain another successful result. An interrupted issuance,
consumption or I/O failure may require discarding the session and issuing a
new challenge rather than retrying. Do not delete the marker to reuse a
challenge. The result retains all existing non-authorizing flags.

This is a local test-only API, **not** the network fraud challenge journal,
an authenticated time service, a cross-host registry, or an independently
operated evidence workflow. It requires a trusted verifier-owned local
filesystem, private session state and a reliable wall clock; copying or
restoring old directories, deliberate local tampering, clock manipulation
and storage power-loss recovery are outside its guarantees. Real operators
must separately agree checkpoint provenance, independent roster and key
custody, evidence transport, expiry and retention procedures. Never use
these sessions or classical observation keys to authorize live challenges.

## Static contract-source analysis boundary

The separate `/audit` source heuristic is not a compiler, semantic analyzer,
proof system, or security attestation. Its compatibility `is_safe` flag only
means the recognized source patterns did not cross the heuristic risk
threshold; even a clean result requires an independent audit. Malformed
Solidity (including incomplete comments/literals and mismatched delimiters)
or declaration-only source cannot return a safe result. Bare snippets,
masked inline assembly, unknown/partially modeled WAT instructions and
WAT with no local executable function are marked known limited coverage;
existing recognized risks remain visible. The response reports
`coverage_limited`, `assessment_scope=source_heuristics_only` and
`usable_as_security_attestation=false`. A false coverage-limited flag is
not a claim of complete grammar, type, dependency, inheritance or runtime
verification. No contract is deployed, endorsed, or authorized by the scan.


The legacy optimistic watchdog also refuses impossible admitted-transaction
observations (including invalid u128 values, oversize data/addresses, system
addresses, duplicate transaction identity, invalid/reverted-pending markers).
It checks all reported input shapes before treating an execution failure as
deterministic. Such data is a coverage limitation, not independent fraud
evidence. Existing valid overdraft and root-mismatch behavior is unchanged;
L1 remains authoritative and authenticating predecessor/history/DA is still a
separate required release gate. These checks do not introduce a new rule version.

RPC transport diagnostics: the L3 client emits an HTTP status-only `httpx.HTTPStatusError` with synthetic request/response metadata (no original endpoint, authorization, headers, redirect location or body). Transport exceptions are reduced to timeout/failure/invalid URL classes; the actual outbound request and durable challenge reservation are unchanged. This is not redaction of third-party debug logging or externally logged client config.
