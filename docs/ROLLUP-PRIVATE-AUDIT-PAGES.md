# Private, bounded retained-rollup replay-input pages

This is a **node-local read aid**, not an on-chain data-availability
commitment, external proof, independent verifier, exit proof, or
authentication of the historical prestate. No mainnet activation or public
exposure is implied.

Use `GET /state/rollup-replay/page` on an operator-controlled private RPC
connection. It requires an internal `RPC_API_KEY` or one of the shared
internal keys; the public Caddy allowlist and the restricted watchdog role
do not permit it. Do not distribute a broader internal credential to a
watchdog or public user. Responses are marked `Cache-Control: no-store`.
The existing committed-read guard and the rollup mutation gate keep the
page construction out of speculative or partially applied state.

Query parameters:

- `rollup_id` (string, max 256 bytes);
- `batch_id` (positive decimal string, u128);
- `section` = `manifest` (default), `transactions`,
  `prestate_balances`, or `prestate_storage`;
- `snapshot`: omit to start the manifest read, then reuse the exact returned
  opaque token for **every** section and page of the same observation;
- `cursor`: omit for the first page of each section, then send the exact
  `next_cursor` (URL-encode every query value).

The token identifies this process instance, its rollup mutation revision,
and the observed committed height/hash. It is not an access key, signature,
or transferable consensus hash. Every acquired rollup mutation attempt
(including restore and escrow updates) invalidates cursors conservatively;
a changed committed tip, process restart, or reading from another replica
also invalidates them. On HTTP 409 stale snapshot, discard **all** collected
sections and restart the manifest. At high activity the read may repeatedly
become stale; this API deliberately does not hold state locked across
requests or cache whole snapshots. Stable independent archive delivery
requires a separately reviewed protocol/commitment and retained data store.

Each response includes node-observed tip, exact section, batch metadata,
retention policy, pruned watermark, retained count, next batch counter,
and a local coverage classification. Missing batch above the watermark is
404; known pruned prefix is 410, not zero activity. A reverted batch may
have had inputs reassigned: manifest is explicit, replay sections return
409. Missing prestate returns 409, excessive historical input returns 422,
busy state returns 503, and the separate two-response memory budget can
return 429. HTTP 200 never signifies that a proof is independently verified.

Transaction pages retain vector ordering, scan at most 256 entries per
request, and return at most 16 matching records. A sparse scan may yield
zero rows but a non-null cursor; keep paging. The records contain only
actual stored transaction inputs (hash, sender, recipient, exact decimal
value, raw data as hex, source index), **not claimed execution outputs**.
Prestate maps page by lexicographically increasing key (exact storage values
and decimal balances). There is also a 2 MiB encoded-response cap, validated
row-size bounds, bounded query/cursor/metadata, and two in-flight page
responses per process. An oversized legacy key/value/input is an explicit
coverage error, never silently truncated or skipped. Root strings larger
than 256 bytes are redacted from the manifest with their byte length; no
complete replay claim should be made for a redacted root.

`section_exhausted=true` only means that this retained section has reached
its end when using the supplied cursor. A complete client starts from the
manifest and the first page of every section, follows all cursors, checks
strict ordered unique source indices/keys, and verifies record counts
against the declared transaction and prestate counts. A caller can choose
arbitrary starting cursors; exhaustion alone is not proof of completeness.
Missing/reverted/malformed data, inconsistent counts, changed token, or
redacted roots are coverage limitations, not evidence of fraud. An
independent replay worker must still derive outputs from admitted input
and the agreed VM, and compare roots without treating operator claims as
verification.

Remaining release gates include authenticated complete prestate and input
commitments, versioned canonical commitment/activation, independent
availability and deterministic replay, queue and bridge/exit safety,
archive/pruning compatibility, multi-host testing and external audit. This
change does not alter the serialized consensus snapshot, retention policy,
proof format, challenge/finality rules, tokenomics, or write authorization.

## Offline capture assembly (optimistic rollups only)

`l3-ai/src/retained_replay_collector.py` accepts an iterable of
`CapturedPage` values. Each contains the actual recorded rollup/batch,
section, request snapshot/cursor, HTTP status and raw response bytes. It
does **not** fetch RPC data, hold credentials, write files, contact the live
watchdog, or initiate challenges. Start from a manifest, then collect
transactions, prestate balances and prestate storage, in precisely that
order; no section may be skipped or resumed from a later cursor. The
capture producer is outside this offline API. Treat even its recorded
request metadata as an untrusted observation. Keep raw captures private.

`collect_replay_pages(..., rollup_id=..., batch_id=...,
rules_fingerprint=...)` returns the exact canonical worker request bytes,
request ID, claimed root, node-observed tip, and transaction count. The
caller must supply the independently pinned rules fingerprint. It checks
status/identity/version, identical snapshot/tip/batch/retention metadata,
coverage, no redacted/malformed roots, all section starts and terminal
pages, monotone numeric scan cursors (including sparse empty pages), row
ranges, unique inputs/hash/order/map keys, cursor progression and exact
manifest counts. Every non-200 status, missing/extra/malformed page,
inconsistent field or over-budget input raises `ReplayProtocolError`:
discard the *entire* capture and obtain a new one if possible. No partial
request is returned. Additional conservative total limits: 2 MiB per page,
64 MiB raw capture bytes, 16,384 pages, one million retained transaction
vector records, and the same raw/request/transaction/state limits as the
offline replay protocol. Even valid larger history may be unavailable.

Successful assembly identifies a **locally consistent capture**, not a
certified L1 state or independently available history. Both the collection
and worker observations explicitly carry `usable_for_challenge=False`.
The separately pinned offline worker computes a replay root from inputs;
a matching or differing root still does not establish authenticity or
fraud. CI's synthetic fixtures and loopback disposable-chain audit exercise
the collector against the actual worker's canonical request and known
committed Wasmtime execution. No runtime or public entrypoint is enabled.

### Future authenticated checkpoint binding (design only)

Before any independent validator can trust replay history, define a
reviewed, versioned commitment that binds the exact network/chain,
rollup/batch identity, predecessor root, ordered admitted input bytes and
count, canonical prestate representation, runtime/rules activation, and
result root. Independently verify its inclusion in the exact L1 certified
history with the applicable validator set/quorum and an explicit trusted
checkpoint/transition history, rather than merely accepting an endpoint's
tip hash. Obtain complete data from independent available archives; verify
content commitments and retention/recovery under partition, rollback,
pruning, and mixed-version activation. A matching request ID or identical
page metadata cannot substitute for those commitments. Define migration,
rollback, challenge/exit semantics and independent availability/verification
evidence before enabling public asset paths. This is a design gate, not a
new protocol, proof format, activation or trust assertion.

## Bounded L1 inclusion check at an independently supplied checkpoint

For a small retained optimistic-rollup entity, the existing committed
Merkle API can supply the `module/module-row-v4:rollups:rollups:<escaped-id>`
leaf. This is not a new consensus commitment or RPC. The existing 64 KiB
canonical value cap remains in force; large or unavailable proofs must
fail closed, not be replaced with a node's claims. The current row format
commits the retained batch vector, transaction vector and historical
prestate as one entity.

The offline `retained_replay_anchor.bind_retained_replay` helper takes a
completed collector result, the exact rollup/batch and independent rules
fingerprint, raw proof response, and an **independently trusted** L1 block
height, hash and committed root. It verifies the expected key/format,
bounded BLAKE3 Merkle path (including position and odd-tail duplication),
checkpoint equality and canonical committed row bytes, then reconstructs
the ordered replay inputs and prestate directly from that verified row.
Only byte-identical worker requests and matching historical claimed roots
are accepted. It never derives trust from the proof or page response
itself. The existing pinned native BLAKE3 provider is used when installed;
tests also compare the pre-existing fallback against native large inputs.

This binds a small retained observation to the **supplied** root, not to
a certificate the helper has independently validated. Supplying a root
read from the same untrusted RPC does not provide independent trust.
The live synthetic differential fixture obtains the known scratch
committed root separately and checks the actual Rust inclusion proof;
it establishes interoperability only. There is no automatic challenge,
cryptographic data-availability guarantee, archival completeness,
independent validator authorization, verified activation history, or exit
liveness. Oversized/pruned history requires a separately reviewed
versioned commitment/proof and retention design; no production rule is
changed by this helper.


### Corroborate separately collected captures offline

The operator-side `corroborate_retained_replays` helper accepts a tuple of
two to eight labeled `CapturedAnchor` objects from separately arranged
collections. Each contains a completed local collector result and its
own bounded raw proof. The operator must provide the exact same
independently verified L1 checkpoint and pinned rules fingerprint.
The helper independently checks **every** proof and exact canonical
replay input, rejects duplicate/invalid labels, and refuses a result if
even one capture is missing, differs, or is unavailable. It returns only
checkpoint, request ID, and capture count; labels are not independent
operator authentication and are not output. Distinct labels alone cannot
demonstrate distinct hosts or sustained data availability. Its
`independently_authenticated_sources` and `usable_for_challenge` fields
remain explicitly false. Do not substitute this comparison for verified
validator-set history, certificate verification, or an independent
archive retention/exit test. No network, worker execution, signing,
live watchdog or consensus behavior is enabled.
