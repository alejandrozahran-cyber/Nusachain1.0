# ZaraX

Pre-mainnet Layer-1 blockchain in Rust: Tendermint-style BFT
consensus, multi-VM execution (EVM + WASM), replicated DeFi/UBI
modules, a Go block explorer with a real indexer, a web wallet and
a zero-dependency CLI wallet.

- Native coin **ZRAX**, stablecoin **ZRAXD**, wrapped **WZRAX**.
- Chain ID `1313376900`. Legacy protocol identifiers (`nusa1...`
  addresses, `NUSA_*` env vars, crate names) predate the ZaraX name
  and are kept for compatibility; the repository has not been
  renamed yet.

> **Status (25 Dec 2026, batch 85): not a live mainnet, not
> production-hardened.** The public testnet is **OFF**, the public
> RPC is not live, seed peers / the independent validator set are
> operator-supplied (none live yet), and there has been **no external security audit**
> (internal audits only — see [`AUDIT.md`](AUDIT.md)). Publication
> gates 1–2 (10 validators with identical state roots; safety with
> offline/equivocating validators) are proven **in-process only**;
> multi-machine proof requires a public testnet with independent
> validators. Do not deploy with real value. Current state and
> remaining work: [`ROADMAP.md`](ROADMAP.md).

## Public branding and planned network endpoint

The public brand is **ZaraX** (ZRAX). `zahran.live` is the chosen domain
namespace; `wallet.zahran.live` remains the existing wallet CNAME.
`validator.zahran.live:30303` is reserved in the plan for a public testnet
sentry/seed, **not a live node**. No DNS record or validator deployment has
been confirmed. See [validator kit configuration](validator-kit/README.md).
Canonical protocol addresses (`nusa1…`), chain IDs and signatures are not
renamed by the branding decision.

## Tokenomics (locked)

Hard cap **19,000,000 ZRAX** = dev fund 2,000,000 + Founder
1,000,000 + community airdrop 2,000,000 (all genesis, inside the
cap, 6-month cliff + 24 monthly vesting releases, spendable only
via multisig co-signed `POST /vesting/release`; signer
sets/thresholds come from env and production boot fails closed
unconfigured) + public emission 14,000,000 via BFT block rewards
(reward 5 ZRAX, halving every 1,400,000 blocks, 12s block time;
98% proposer / 2% UBI pool). The PoW miner is disabled fail-closed
— BFT validators are the only emission path. The cap is enforced
on every native mint path (`total_minted <= MAX_SUPPLY`); the
dev-only faucet is forced off in production/mainnet/testnet.
Full math: [`TOKENOMICS.md`](TOKENOMICS.md).

Airdrop eligibility criteria, snapshot and per-person amounts are
**not decided yet** and no eligibility backend exists — the
explorer/wallet airdrop pages say exactly that and promise nothing.

## Measured throughput (finalized only)

3 BFT validators, separate Postgres DBs, 12s block time, native
transfers, one wave of distinct senders (batch 80, 25 Dec 2026):

| Tx per block | Finalized | Finalized TPS |
| --- | --- | --- |
| 200 | 200/200 | 15.73 |
| 400 | 400/400 | 24.84 |
| 600 | 600/600 | 34.48 |

Sustained multi-block (batch 85, same harness): 800 tx/block x
3 consecutive blocks, 2,400/2,400 finalized, 0 rejected,
converged on all 3 validators, **55.65 finalized TPS** over
43.13s elapsed (block interval 14.38s — validation of an
800-tx block stretches the 12s target on this shared VM).
PR #16 repeated the strict release benchmark (one shared GitHub Actions
runner, 4 logical CPUs, 15.7 GB reported RAM, separate Postgres databases,
800 senders, 100 concurrent submissions):

| Validators | Finalized | Elapsed | Finalized TPS |
| --- | --- | --- | --- |
| 3 | 2,400/2,400 | 41.84 s | 57.36 |
| 4 | 2,400/2,400 | 40.72 s | 58.94 |

PR #17 repeated the same strict release scenarios on a shared 4-vCPU
AMD EPYC 9V74 Actions runner with separate PostgreSQL databases:

| Validators | Finalized | Elapsed | Finalized TPS |
| --- | --- | --- | --- |
| 3 | 2,400/2,400 | 42.923 s | 55.91 |
| 4 | 2,400/2,400 | 42.214 s | 56.85 |

[PR #17 CI evidence](https://github.com/alejandrozahran-cyber/Nusachain1.0/actions/runs/51847856185).

Zero rejected, failed or unresolved; every committed receipt matched on
every node. These are same-host native-transfer measurements, not a
production-network TPS guarantee. Capacity above 800 tx/block is
**not measured** and must not be quoted. Older figures (~149 TPS, ~50,000 TPS) came from different
harnesses (in-process / in-memory micro-benchmark) and are not
chain throughput — do not quote them.

## Architecture

| Layer | Where | What |
| --- | --- | --- |
| L1 node | `src/` (Rust) | BFT consensus + P2P (port 30303), JSON-RPC/REST (8545), replicated modules (token, DEX, lending, ZRAXD, oracle, governance, committee bridge, GameFi, UBI), Merkle-committed state, embedded KV (redb) or Postgres storage with per-entity module-state rows |
| EVM | `src/vm/evm.rs`, `src/core/evm_state.rs`, `src/rpc/eth.rs` | Wired into replicated state: deploy/call via `eth_sendRawTransaction`, CREATE/CALL family, precompiles incl. BN254 pairing `0x08`; KZG `0x0a` and BLS12-381 `0x0b..=0x11` fail closed. `eth_call`, `eth_estimateGas`, `eth_createAccessList`, receipts/logs over per-tx rows |
| WASM | `src/vm/wasm.rs`, `l2-vm/` | WASM contracts with host storage (replicated deploy/execute) + Wasmtime rollup VM with escrow bridge and optimistic fraud proofs |
| L3 agents | `l3-ai/` (Python) | Rollup watchdog auditor (default stack); trading bot is profile-gated and dry-run by default |
| Explorer | `explorer-backend/` (Go) + `explorer-frontend/` | Indexer + JSON API + static UI (ZaraX Scan) on `127.0.0.1:8090`; not publicly deployed |
| Wallets | `web-wallet/`, `wallet-app/` | Browser wallet (local keys, QR receive, EIP-3085 add-network) and Node.js CLI wallet (BIP39, encrypted keyfiles) |
| Bridge | `bridge-relayer/` | One-way EVM→ZaraX committee-attested deposit relayer. **Not** a trustless light client; no withdraw relayer / Solidity vault yet |
| Validator kit | `validator-kit/` | External operator compose + hybrid keygen (fail-closed, no placeholder keys); seed/validator values are operator-supplied, none live yet |

Post-quantum coverage is limited: ML-DSA-44 applies to hybrid
tx v4 and signed module requests only, is off by default
(`NUSA_REQUIRE_PQ=false`), and does not cover consensus, L3, the
bridge or the web wallet. This is not quantum-resistant end-to-end.

## Quick start (Docker Compose)

```bash
cp .env.example .env
chmod 600 .env
# Fill in strong credentials; compose refuses to start without them.
# For an isolated local run, set NUSA_NETWORK=dev in .env.
# For mainnet/testnet, configure the real genesis validator set and vesting first.
# Node runs non-root (uid 10001); bind-mounted ./data must be writable by it:
mkdir -p data && sudo chown 10001:10001 data
docker compose up -d --build
curl -s http://127.0.0.1:8545/health
curl -s http://127.0.0.1:8090/health
```

Minimum `.env` values (see `.env.example` for the full list):

```env
POSTGRES_USER=nusa
POSTGRES_PASSWORD=
POSTGRES_DB=nusa_chain
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=
# Bare IP only (the node parses RPC_BIND as an IP address).
# Inside the container 0.0.0.0 is correct: compose publishes the
# port on 127.0.0.1 only, so the RPC stays loopback-only on the host.
RPC_BIND=0.0.0.0
RPC_API_KEY=
EXPLORER_RPC_API_KEY=
L3_RPC_API_KEY=
TRADING_RPC_API_KEY=
GO_SIDECAR_RPC_API_KEY=
RPC_PUBLIC_API_KEY=
L3_API_KEY=
GO_EVENT_TOKEN=
# Required on mainnet (the compose default): Ed25519 admin PUBLIC
# key (64 hex) for upgrade proposals; the node refuses to start in
# production without it. For a purely local dev stack instead set
# NUSA_NETWORK=dev and leave this empty. Mainnet/testnet also require
# at least four distinct canonical genesis validators in VALIDATORS.
NUSA_UPGRADE_ADMIN_PUBKEY=
NUSA_SNAPSHOT_MAC_KEY=
NUSA_CHAIN_ID=1313376900
CHAIN_ID=1313376900
NUSA_REQUIRE_PQ=false
DRY_RUN=true
FAUCET_ENABLED=false
```

The L3 service key `L3_RPC_API_KEY` is mapped to the node's
`RPC_WATCHDOG_API_KEY`, separate from the internal/operator key list.
Only signed fraud submission and the designated read endpoints are allowed.
Default watchdog remains dry-run; a live watchdog requires a separately
reviewed persistent private challenge journal, nonce file and verified
chain fingerprint (see [L3 maturity notes](l3-ai/WATCHDOG-MATURITY.md)).
This does not deploy a public network or activate real-value fraud challenges.

| Service | Binding | Purpose |
| --- | --- | --- |
| `nusa-node` | `127.0.0.1:8545`, `0.0.0.0:30303` | L1 JSON-RPC/REST + P2P/BFT |
| `nusa-l3-ai` | internal `8000` | Rollup watchdog (trading bot not in default stack) |
| `explorer-backend` | `127.0.0.1:8090` | Explorer API + UI |
| `postgres` | internal `5432` | State/block storage (or embedded KV) |
| `nusa-go-sidecar` | `127.0.0.1:8081` | Go module-registry sidecar (token-required) |
| `prometheus` / `grafana` | `127.0.0.1:9090` / `127.0.0.1:3001` | Metrics + dashboard |

The compose stack is statically verified
(`scripts/verify_compose_static.py`) and CI-covered; a live Docker
build/up on a deployment host and a live Postgres-backed
multi-node run outside the TPS harness are not yet verified.

## Development

```bash
cargo test --workspace --locked
cargo fmt --all -- --check
node explorer-frontend/test.mjs
node web-wallet/test.mjs
node wallet-app/test.mjs
python3 scripts/verify_compose_static.py
python3 -m unittest scripts.test_caddy_allowlist scripts.test_validator_kit
```

## Documentation

Root docs are intentionally few; everything else is archived
history (see [`docs/archive/README.md`](docs/archive/README.md)).

- [`TOKENOMICS.md`](TOKENOMICS.md) — cap, allocation, vesting, emission, UBI math.
- [`ROADMAP.md`](ROADMAP.md) — honest current state, publication gates, open decisions.
- [Full-system internal audit (26 Dec)](docs/full-system-audit-2026-12-26.md) — all layers, measured evidence, remaining risks.
- [`AUDIT.md`](AUDIT.md) — earlier internal audit and known gaps.
- [`SECURITY.md`](SECURITY.md) — how to report vulnerabilities.
- [`CHANGELOG.md`](CHANGELOG.md) — condensed history; per-batch records in `docs/archive/`.
- [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- API references: module docs in `docs/` (superseded API/whitepaper records are in `docs/archive/`).
- Component guides: [`validator-kit/README.md`](validator-kit/README.md),
  [`bridge-relayer/README.md`](bridge-relayer/README.md),
  [`wallet-app/README.md`](wallet-app/README.md),
  [`explorer-backend/README.md`](explorer-backend/README.md).

## License

MIT — see [`LICENSE`](LICENSE).
