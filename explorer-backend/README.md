# ZaraX explorer backend (batch 10: real indexer)

**Deployment status: not publicly deployed.** This backend and the
static frontend in `../explorer-frontend/` run locally / on a dev
machine against a local node. There is no public explorer URL; do not
advertise one until it is actually hosted, synced against a real
network, and monitored.

Two pieces, no fake stack:

- **`explorer-backend/`** — Go (stdlib only, no external modules)
  indexer + JSON API.
- **`../explorer-frontend/`** — static page, no build step, fetches
  this API (`/api/status`, `/api/blocks`, `/api/blocks/{h}/txs`,
  `/api/tx/{hash}`, `/api/address/{addr}[/history]`, `/api/supply`,
  `/api/ubi/pool`, `/api/validators`, token/UBI lookups).

## How indexing works

A poller follows the node (default every 2s):

1. `nusa_getLatestBlock` for the node tip.
2. **Reorg check:** compare the hash at `min(indexed tip, node tip)`;
   on mismatch walk down the node's chain to the common ancestor and
   roll the index back to it (persisted rollback marker), then
   re-index the new fork. A node tip that moved backwards onto the
   common chain also rolls the index back.
3. For each new height, fetch the header (`nusa_getBlock`) **and** the
   tx detail (`GET /explorer/block/{height}`: native txs + module
   ops) and cross-validate: height/hash/prev_hash must agree, the
   detail tx count must equal header `tx_count`, tx hashes must be
   new, amounts/fees must be non-negative integers. Anything else —
   node down, an old node without `/explorer/block/*`, inconsistent
   data — **fails the sync without advancing the index**
   (fail-closed; no header-only or partial blocks).
4. Consecutive failures back off exponentially (interval × 2ⁿ, capped
   by `EXPLORER_POLL_MAX_BACKOFF`, default 60s) and recover
   automatically when the node returns.

### Store

Append-only JSONL at `$EXPLORER_INDEX_DIR/index.jsonl` (default
`./explorer-index-data`, dir `0700`, file `0600`) — dependency-light
by design, no SQLite driver, no Postgres, no hardcoded credentials.
Each record is a full indexed block or a rollback marker; every
append is fsynced before the in-memory index changes, so restarts
replay to exactly the acknowledged state. A torn final line (crash
mid-write) is truncated on open; corruption elsewhere, a height gap,
a broken parent-hash chain, or a duplicate tx hash makes startup
fail rather than serve a suspect index. The log is compacted on open
when reorgs have left mostly superseded records.

Block/tx/address/stats endpoints are served **from the index**, so
they keep working while the node is down; `/api/status` and
`/api/stats` label that state (`stale`, `last_poll_error`,
`node_tip_*`) instead of pretending to be live. Before the first
successful sync they return **503** ("index not yet synced") rather
than a fake empty chain or misleading 404s.

Balance/sequence, supply, UBI, validators and token balances remain
live node proxies — current account state is not derivable from the
block index alone. Address history is served from the index with a
live balance when the node answers, or `balance: null` +
`balance_error` when it does not (never a fabricated balance).

Setting `EXPLORER_INDEX_ENABLED=false` restores the previous
stateless RPC-proxy behaviour (in-memory LRU block cache, history
proxied from the node) for every endpoint; `/api/stats` and
`/api/address/{addr}/txs` then return 503, since they need the index.

## Run

```bash
# 1. node (example; see ../DEV-SETUP.md)
FAUCET_ENABLED=true DATABASE_URL=postgres://... ./target/debug/nusa-node

# 2. explorer backend  -> http://127.0.0.1:8090
cd explorer-backend
go build -o /tmp/nusa-explorer-backend .
EXPLORER_RPC_URL=http://127.0.0.1:8545 EXPLORER_LISTEN=127.0.0.1:8090 \
EXPLORER_INDEX_DIR=./explorer-index-data \
  /tmp/nusa-explorer-backend
#    (or simply: go run .)

# 3. frontend (pick one)
#    a) static server on another port; page defaults to API 127.0.0.1:8090
cd ../explorer-frontend && python3 -m http.server 8091 --bind 127.0.0.1
#       -> http://127.0.0.1:8091/?api=http://127.0.0.1:8090
#    b) same-origin: let the backend serve the page too
EXPLORER_STATIC_DIR=../explorer-frontend /tmp/nusa-explorer-backend
```

Config (env): `EXPLORER_RPC_URL` (default `http://127.0.0.1:8545`),
`EXPLORER_LISTEN` (default `127.0.0.1:8090`), `EXPLORER_STATIC_DIR`
(optional), `EXPLORER_INDEX_ENABLED` (default `true`),
`EXPLORER_INDEX_DIR` (default `./explorer-index-data`),
`EXPLORER_INDEX_START_HEIGHT` (default `0`; first height indexed on
an empty store — earlier history is then absent, by operator choice),
`EXPLORER_POLL_INTERVAL` (default `2s`), `EXPLORER_POLL_MAX_BACKOFF`
(default `60s`), `EXPLORER_INDEX_BATCH` (default `500` blocks/poll),
`EXPLORER_CORS_ORIGINS` (comma-separated allowlist; empty =
same-origin only, never `*`), `EXPLORER_RATE_LIMIT_RPS` /
`EXPLORER_RATE_LIMIT_BURST`, `RPC_API_KEY` (forwarded to the node).
Public `rpc_url` status fields and transport diagnostics expose only the configured RPC origin (scheme and host), never URL userinfo, path, query, or fragment. The actual request target and credentials are unchanged; this does not redact arbitrary upstream response content.
`DATABASE_URL` is accepted for compatibility but **unused** (logged
as such) — the index is the local JSONL store, not Postgres.

## API

| Endpoint | Source | Returns |
|---|---|---|
| `GET /health` | index | `{"status":"ok"\|"degraded","indexed":bool,"indexed_tip_height":N\|null,...}` (503 only when indexed mode has never synced and the node is failing) |
| `GET /api/status` | index | `{"tip_height":N,"tip_hash":"...","tip_ts":...,"indexed":true,"stale":bool,"last_poll_error":"...","node_tip_height":N,...}`; 503 before first sync |
| `GET /api/stats` | index | block/tx/module-op/address counts, `total_fees` (base units, decimal string), first/tip height+hash, node tip, last poll success/error, `reorg_count`, `blocks_dropped_reorg`, `stale` |
| `GET /api/blocks?limit=20` | index | `{"tip_height":N,"blocks":[{height,hash,prev_hash,ts,tx_count}, ...]}` newest first, limit max 100 |
| `GET /api/blocks/{height}` | index | one block header, or 404 if not in index |
| `GET /api/blocks/{height}/txs` | index | `{height,hash,prev_hash,timestamp,ts,tx_count,txs:[{hash,height,from,to,amount,fee,sequence,status,ts}],module_ops:[{op_id,path,signer,success}]}` (`proposer`/`state_root` only when the node reports them) |
| `GET /api/tx/{hash}` | index | `{hash,height,from,to,amount,fee,sequence,status,ts}`, or 404 |
| `GET /api/address/{addr}` | node + index | `{"address":...,"balance":"...","sequence":"...","indexed_tx_count":N}` (raw units), 400 on invalid address |
| `GET /api/address/{addr}/history` | index (+ live balance) | `{"address":...,"balance":"..."|null,"history":[{height,kind,hash,counterparty,amount,direction,status,path,success,...}]}` newest first, max 200 |
| `GET /api/address/{addr}/txs?limit=100` | index | `{"address":...,"txs":[...],"count":N,"indexed_tip_height":N}` newest first, limit max 1000 |
| `GET /api/supply`, `/api/circulating-supply`, `/api/ubi/pool`, `/api/ubi/status/{addr}`, `/api/validators`, `/api/token/balance/{token}/{addr}` | node proxy | node JSON passed through |

Errors are JSON `{"error": "..."}`. In proxy mode, node unreachable →
502 with only the RPC origin named (scheme and host; no userinfo, path, query, or fragment), and the history endpoints keep their
phase-5 semantics (older node without `/explorer/*` → 502 naming the
missing endpoint; node 400/404 JSON errors preserved).

## Tests

```bash
cd explorer-backend && go vet ./... && go test ./...
```

Mock-node tests cover sync + serving from the index with the node
down, reorg rollback/re-index (longer and shorter forks, persisted
across restart), restart persistence incl. torn-tail truncation and
corrupt-log refusal, RPC failure / old-node / tx-count-mismatch
fail-closed behaviour, exponential backoff, the polling loop's
recovery, start-height anchoring, and duplicate-tx rejection — plus
the pre-existing proxy-mode API, CORS, rate-limit and cache tests.

## Known gaps (not hidden)

- **Not publicly deployed** (see top). No hosting, TLS, monitoring or
  alerting is set up for this backend.
- Indexing requires the node's phase-5 `GET /explorer/block/{height}`
  endpoint for txs/module ops; against an older node the indexer
  refuses to advance and reports the error in `/api/status` +
  `/api/stats` (proxy mode still serves headers/balance/tx-by-hash).
- The whole index is held in memory (JSONL on disk is the durable
  log); fine at dev/testnet scale, not a high-traffic public
  explorer design. No search index beyond tx-hash/address lookups, no
  token/contract pages.
- `EXPLORER_INDEX_START_HEIGHT > 0` anchors at that height: earlier
  blocks/txs are absent from the index and address history is partial
  before it.
- Account balances/sequences and supply/UBI/validator data are live
  node reads, so those endpoints still 502 when the node is down
  (history degrades to `balance: null`, see above).

Node-facing JSON observations use the pinned Go toolchain's strict,
case-sensitive JSON decoder. Duplicate member names, invalid UTF-8 and
case-alias overrides of a canonical identity are not accepted as observations.
Fresh and cached block reads require an explicit height and hash; requested
block heights must match before caching. HTTP detail reads request identity
encoding and reject compressed/oversized responses. These are observer
boundaries, not independent finality or proof of authoritative chain state.
