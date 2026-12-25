# Changelog

Condensed history of ZaraX. Full per-batch/per-phase records are
in [`docs/archive/`](docs/archive/README.md) (`CHANGES-*.md`);
archived files use the previous name and superseded numbers and
must not be quoted as current state. Current state:
[`README.md`](README.md) / [`ROADMAP.md`](ROADMAP.md).

## Unreleased (pre-mainnet; no release has been cut)

### Batch 85 (25 Dec 2026) — proxy/container/key hardening + sustained TPS
- Caddy public RPC is now an explicit allowlist with default
  deny (operator/admin/compute routes absent) and injects only
  the distinct public-scope `RPC_PUBLIC_API_KEY`; the node also
  refuses operator endpoints for the public key. Allowlist is
  unit-tested (`scripts/test_caddy_allowlist.py`); live proxy
  smoke on a deployment host is still required before any
  public RPC announcement.
- Node/validator containers run non-root (uid 10001); compose
  services each get a distinct internal RPC key
  (`RPC_API_KEYS` keyring), no shared key.
- Validator kit: no placeholder PQ keys or seed hosts are ever
  written; keygen is fail-closed and `--check-only` validates
  key material, .env match, permissions and seed hosts
  (`scripts/test_validator_kit.py`).
- Sustained load measured honestly: first 800/block attempt
  livelocked (fixed 3s round timeout discarded large-block
  validation every view change; harness also admitted waves on
  speculative balance reads). Round timeout now grows per round
  (Tendermint-style, capped 60s) and the harness waits for a
  converged height per wave. Result: 800 tx/block x 3 blocks,
  2,400/2,400 finalized, 55.65 finalized TPS, converged.
  Above 800/block remains unmeasured.
- GitHub About/topics/release metadata prepared in
  `.github/repository-metadata.md`, not yet applied (repo
  rename/website/social preview remain Founder decisions).

### Batch 84 (25 Dec 2026) — deeper audit, small-detail sweep
- Clippy triaged by category (385 unique warnings at 875b52d:
  dead_code 181, needless_range_loop 42, doc style 30,
  unnecessary_map_or 14, type_complexity 13, rest long tail);
  machine-applicable safe fixes applied (385→314 unique), no behaviour change.
- Honesty fixes: web wallet no longer fabricates $1.00 vault
  price / 0.00% peg / ~100% validator uptime (unknown shows —);
  add-network + web3-client docs corrected to transfers+EVM;
  explorer chain-id/finality pills no longer static-fake.
- HIGH config fix: community multisig env now reaches the node
  in both compose files + VPS template (production boot was
  impossible); consensus-bound env passthroughs completed.
- Stale dangerous artefacts archived: testnet-config.toml,
  parallel_config.toml, optimize-tps-phase1.sh, superseded
  docs/API+PARALLEL+TPS+WHITEPAPER. Root MD stays 8.

### Batch 83 (25 Dec 2026) — total internal audit + docs tidy
- Root documentation consolidated from 115 Markdown files to 8
  core files; all `CHANGES-*` records and older reports archived
  under `docs/archive/` (nothing deleted, git history intact).
- Stale claims fixed: ZaraX capital-X branding, finalized TPS
  now the batch-80 figures (200=15.73 / 400=24.84 / 600=34.48;
  ~149 and ~50,000 retired), tokenomics distribution table sums
  to 19M (community 2M row, UBI share ~280k), EVM described as
  wired, multisig described as implemented-but-unconfigured.
- Internal audit written up in `AUDIT.md`; explorer/wallet gaps
  closed where the backend already existed; `cargo fmt` applied.

### Batch 82 (25 Dec 2026) — wallet/explorer/airdrop frontends
- Professional ZaraX Scan explorer home, web wallet (local QR
  receive, device-local + indexer history, WZRAX balance, send
  validation) and honest airdrop campaign pages (eligibility
  undecided, no claim button, no promised amounts).
- Rose Pink × Champagne Gold palette, text wordmark (no approved
  logo yet), deep links, stricter search. Frontend tests 16/16 +
  25/25.

### Batch 81 (25 Dec 2026) — module-state rows
- Every replicated non-EVM module persists per-entity
  `module_state` rows instead of one JSON blob (schema-driven
  decomposition, legacy blob migration, rows-win on crash).
  `wasm-storage` stays a local-only blob by design. Rust tests
  874 passed / 0 failed / 15 ignored.

### Batch 80 (25 Dec 2026) — capacity fix + measured TPS
- Fixed Postgres Merkle dirty-tracking cache poisoning that
  livelocked consensus above 200 tx/block (speculative roots no
  longer mutate the cache; proposer/voter prev-hash under the
  execution guard, stale-round shedding).
- Finalized capacity measured: 200/400/600 tx per block all
  finalized (15.73 / 24.84 / 34.48 TPS). Above 600 unmeasured.
  Known gap: external reads can see speculative state.

### Batches 78–79 (24–25 Dec 2026)
- EVM per-account module-state rows + legacy migration (78);
  community airdrop allocation 2M added by Founder decision —
  cap stays 19M, public emission 16M → 14M (2+1+2+14), EVM
  receipts per-tx rows (79).

### Batches 73–77 (23 Dec 2026) — EVM wired
- EVM execution wired to replicated state/Merkle root:
  deploy/call via `eth_sendRawTransaction`, CREATE/CALL family,
  BN254 pairing `0x08`, Cancun gas, warm/cold EIP-2929,
  intrinsic gas, access lists EIP-2930, `eth_createAccessList`.
  KZG/BLS12-381 precompiles fail closed. WASM keeps running
  (multi-VM). Rebrand to ZaraX / ZRAX / ZRAXD (batch 75) after
  name/ticker collisions with live projects.

### Batches 66–72 (22 Dec 2026) — tokenomics locked
- Allocation locked (66), escrow-vs-ledger restore invariants
  across GameFi/DEX/marketplace/bridge/stablecoin/token/lending/
  rollups/shielded (64–70), PoW miner disabled fail-closed and
  emission retuned to reward 5 / halving 1,400,000 / 12s (71),
  dynamic UBI equal split cap 5 floor 0.01 (72).

### Earlier (Dec 2026)
- Batches 10–65: publication gates 1–2 proven in-process,
  supply cap 19M enforced on all mint paths, Merkle state
  root/proofs consensus-committed, per-record KV storage,
  explorer indexer, signed module requests with replay
  protection, compose static verification, websocket tip stream.
- Phases 2–7: BFT consensus, rollup VM + fraud proofs, zkVM
  STARK (gated), shielded pool (gated), committee bridge,
  DeFi modules. Detail in `docs/archive/CHANGES-PHASE*.md`.

## Historical note

Pre-audit claims in archived files (production-ready, high TPS,
Multi-VM/IPFS/TurboBFT feature lists, the old `0.1.0` entry) were
superseded and never described the shipped code. They are kept
only as history in `docs/archive/`.
