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
