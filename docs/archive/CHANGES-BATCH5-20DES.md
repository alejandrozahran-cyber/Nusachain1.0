# Changes — Batch 5 (audit v2 S-items), 20 Dec 2026

Scope: the S-sized items from audit v2
(`audit-nusachain1.0-2026-12-20-v2.md` §8 rows 1–2). Zahran:
"Fixxxx" 23:41 WIB, continuing everything-implemented-and-integrated,
no unused code.

## 1. archive/ + tombstones removed

`archive/` (73 files, incl. the dangerous deterministic-mnemonic
`archive/kms/wallet.go` and live↔archive duplicates) and the Wave-1
tombstone files (15 legacy `web3-client/*.js|txt`, 4 `monitoring/`
stubs, `scripts/ubi-server.service`, empty docker/grafana/prometheus/
docs `.txt` placeholders, `l1-core/pkg/ubi/ubi.txt`) are deleted from
the tree. History remains in git. Live replacements already exist:
web3-client `index.mjs`, monitoring Prometheus/Grafana wiring, kms
rewrite, Go sidecar modules, executor variants, optimizer script.
Deletion pushed via plain git/SSH on 21 Dec 2026 after Zahran added
the VM deploy key (snapshot push could not delete paths).

## 2. kms CLI restored

`kms/cmd/kms/main.go` was missing from the pushed tree (snapshot
manifest omission in batch 3) while README/CHANGES claimed it. The CLI
consumer is back: create/restore/export/import/sign/verify, secrets
via env or no-echo prompt (never argv), mnemonic printed only with
`create --show-mnemonic`, keyfile written 0600. Verified by building
and running create/import/sign against a throwaway wallet.

## 3. PQ default aligned: OFF everywhere

Was: node code `NUSA_REQUIRE_PQ=false`, but docker-compose,
validator-kit compose + init script, `.env.example`, and
`deploy/vps/.env.mainnet.example` defaulted `true`. L3 and the web
wallet sign Ed25519-only today, so the official stack would silently
reject them.

Now: default OFF on every surface, with the rationale documented in
each config and next to the L3 compose service. Enabling PQ is an
explicit operator choice for when every client can produce Dilithium2
signatures; validator-kit validation still fails closed if PQ is
enabled without valid Dilithium2 keys. Consistency is enforced by
`scripts/test_pq_defaults.py`.

## 4. Small audit items

- Superseded banners added to the remaining 3 docs:
  `docs/PARALLEL_EXECUTION.md`, `GOVERNANCE_IMPLEMENTATION.md`,
  `DOCKER_QUICKSTART.md` (whose false "Requires WorldID proof" line
  is also corrected in place).
- Startup banner no longer claims stub modules are "ready": contract
  call and upgrade manager are labeled stubs, governance/token
  modules carry their current limits.
- Explorer CORS: empty `EXPLORER_CORS_ORIGINS` now means same-origin
  only (no `Access-Control-Allow-Origin` header), never `*`.
  Allowlisted origins are echoed; others get no header. Covered by
  `TestCORSAllowlist` + updated `TestExplorerAPI`.
- `gen_nusa_tx` no longer prints private keys (Ed25519 or PQ) by
  default. Keys go to `$NUSA_KEY_OUT` with mode 0600, or print only
  with explicit `NUSA_PRINT_PRIVATE_KEY=true` plus a stderr warning.

## Verification

See the batch report for exact test counts (cargo workspace, kms Go,
explorer Go, PQ-default script, kms CLI smoke, gen_nusa_tx run).
Secret scan of the diff: clean (no generated keys/mnemonics committed;
smoke-test wallet lived only in /tmp).

## Remaining queue (unchanged, decision-gated)

Hard cap value (5M vs 19M) + global enforcement + vesting, miner PoW
keep-or-disable, UBI verification provider, bridge withdraw/vault vs
deposit-only, GameFi achievement rules, EVM vs WASM-only, public
testnet + independent validators, external audit, CI completion
(workflows permission).
