# Nusa Chain explorer (phase 5: block txs + address history)

Two honest pieces, no fake stack:

- **`explorer-backend/`** — Go (stdlib only) JSON API. It is a
  **stateless RPC proxy with a small in-memory cache**, not a database
  indexer. The node already stores blocks/txs in its own Postgres and
  serves them over JSON-RPC, so the explorer translates that RPC into a
  browser-friendly REST API. (The previous `indexer.go` never fetched a
  block, hardcoded a wrong DB URL/password, and returned stub
  `{"status":"ok"}` handlers; the previous `package.json` here falsely
  claimed Next.js/React — there is no Next.js code — and has been
  removed.)
- **`../explorer-frontend/index.html`** — one static HTML file, no build
  step, no framework, no external assets. It fetches the backend API.

## Run

```bash
# 1. node (example; see ../DEV-SETUP.md)
FAUCET_ENABLED=true DATABASE_URL=postgres://... ./target/debug/nusa-node

# 2. explorer backend  -> http://127.0.0.1:8090
cd explorer-backend
go build -o /tmp/nusa-explorer-backend .
EXPLORER_RPC_URL=http://127.0.0.1:8545 EXPLORER_LISTEN=127.0.0.1:8090 \
  /tmp/nusa-explorer-backend
#    (or simply: go run .)

# 3. frontend (pick one)
#    a) static server on another port; page defaults to API 127.0.0.1:8090
cd ../explorer-frontend && python3 -m http.server 8091 --bind 127.0.0.1
#       -> http://127.0.0.1:8091/?api=http://127.0.0.1:8090
#    b) same-origin: let the backend serve the page too
EXPLORER_STATIC_DIR=../explorer-frontend /tmp/nusa-explorer-backend
#       -> http://127.0.0.1:8090/  (set "API base" in the page to
#          http://127.0.0.1:8090, or pass ?api=http://127.0.0.1:8090)
```

Config (env): `EXPLORER_RPC_URL` (default `http://127.0.0.1:8545`),
`EXPLORER_LISTEN` (default `127.0.0.1:8090`), `EXPLORER_STATIC_DIR`
(optional). `DATABASE_URL` is accepted but **unused** (logged as such) —
there is no explorer database and no hardcoded credentials anywhere.

## API

| Endpoint | Returns |
|---|---|
| `GET /health` | `{"status":"ok","service":...,"rpc_url":...}` |
| `GET /api/status` | `{"tip_height":N,"tip_hash":"0x...","tip_ts":...,"rpc_url":...}` |
| `GET /api/blocks?limit=20` | `{"tip_height":N,"blocks":[{height,hash,prev_hash,ts,tx_count}, ...]}` newest first, limit max 100 |
| `GET /api/blocks/{height}` | one block, or 404 beyond tip |
| `GET /api/blocks/{height}/txs` | `{height,hash,prev_hash,timestamp,txs:[{hash,from,to,amount,fee,sequence,status}],module_ops:[{op_id,path,signer,success}]}` |
| `GET /api/tx/{hash}` | `{hash,height,from,to,amount,fee,sequence,status,ts}`, or 404 |
| `GET /api/address/{addr}` | `{"address":...,"balance":"...","sequence":"..."}` (raw units), 400 on invalid address |
| `GET /api/address/{addr}/history` | `{"address":...,"balance":"...","history":[{height,kind,...}]}` (native txs + module ops) |

The two history endpoints proxy the node's phase-5 HTTP endpoints
(`GET /explorer/block/{height}`, `GET /explorer/address/{addr}/history`)
and pass their JSON through (unknown fields preserved; `txs` /
`module_ops` / `history` are normalized to arrays if the node sends
null/missing). Against an older node without those routes they return
**502** naming the missing endpoint — the frontend then still shows
the block header / balance and says the list is unavailable. Node
JSON errors keep their semantics (400 invalid address, 404 unknown
block). History responses are not cached.

CORS is enabled (`Access-Control-Allow-Origin: *`, GET/OPTIONS) so the
static page can be served from any local port. Errors are JSON
`{"error": "..."}`; node unreachable → 502 with the RPC URL named.

Caching: blocks are cached in memory (immutable below the tip; cache is
bounded and refetchable), the tip for 1 second. Restarting the backend
loses nothing — it holds no state of its own.

## Known gaps (not hidden)

- Block tx lists and address history depend on the node's phase-5
  `/explorer/*` endpoints; on older nodes those two API routes return
  502 (see above) and only headers/balance/tx-by-hash work.
- No search index, no token/contract pages, no pagination contract
  beyond whatever the node history endpoint returns — those would
  need new node endpoints or a real indexer. This backend
  deliberately does not pretend to have them.
- `/api/blocks` walks heights one RPC call at a time (cached after the
  first fetch); fine for dev scale, not for a public high-traffic
  explorer.
