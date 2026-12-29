# ZaraX Chain

<p align="center"><img src="assets/tokens/png-wallet/ZRAX.png" width="96" alt="ZRAX native coin"></p>

<p align="center"><strong>An open-source, Rust-based blockchain built in Indonesia.</strong><br>Layer 1 consensus · Layer 2 rollups · Layer 3 verification and monitoring</p>

<p align="center"><a href="LICENSE">MIT License</a> · <a href="https://github.com/alejandrozahran-cyber/ZaraX-Chain/issues/34">Join the worldwide developer &amp; validator call</a> · <a href="ROADMAP.md">Roadmap</a> · <a href="SECURITY.md">Security</a></p>

<p align="center"><a href="https://wallet.zahran.live/">Wallet UI</a> · <a href="https://wallet.zahran.live/explorer-frontend/">ZaraX Scan UI</a> <em>(static frontends; no live mainnet RPC)</em></p>

> **Pre-mainnet · 28 Dec 2026.** Experimental codebase with internal CI and scratch-network evidence. Public testnet and RPC are not live; no external security audit has been completed. **Do not use real assets.** Independent multi-host testing, external audit/remediation and operational recovery sign-off are required before launch.

## Three protocol assets

| <img src="assets/tokens/png-wallet/ZRAX.png" width="64" alt="ZRAX"> | <img src="assets/tokens/png-wallet/ZRAXD.png" width="64" alt="ZRAXD"> | <img src="assets/tokens/png-wallet/WZRAX.png" width="64" alt="WZRAX"> |
| :---: | :---: | :---: |
| **ZRAX** | **ZRAXD** | **WZRAX** |
| Native gas and staking coin | Stablecoin targeting USD 1 | Wrapped native coin |

There is no verified public market price for these assets. Asset icons are presentation, not a token offering or proof of liquidity or collateral value.

## Explore ZaraX

| Area | Implemented / exercised | Important boundary |
| --- | --- | --- |
| **L1 consensus** | Rust BFT, peer networking, Merkle state, validator rotation, staking, slashing, PostgreSQL and restart testing | Independent operator network still required |
| **L2 contracts and rollups** | EVM and WASM execution, optimistic batches, withdrawal escrow and fraud proofs | Independent data availability, authenticated full replay and safe forced exits remain release gates |
| **L3 watchdog** | Scoped Python monitoring, replay checks, challenge journal and signed observation verification | Dry-run by default; not an independent proof of finality or availability |
| **Post-quantum** | Ed25519 + ML-DSA-44 hybrid native/module requests; client interoperability fixtures and fail-closed policies | Not end-to-end; BFT identity/signers, transport, web wallet and bridge still need migration |
| **DeFi and assets** | DEX/AMM, lending, stablecoin, oracle, tokens, NFT marketplace and governance | Internal tests are not an economic safety certification; review liquidation, bad debt, collateral and oracle behavior |
| **Products** | Go explorer/indexer, web wallet, CLI wallet, validator kit, monitoring | Static UI is not a live chain; public RPC and independent mainnet launch are not operational |
| **Experimental** | Custom Winterfell STARK proof VM, privacy/ZK research, committee-attested one-way bridge | Not a general-purpose zkVM or full validity-rollup proof; no trustless bridge withdrawal |

**Protocol compatibility:** chain ID `1313376900`. Legacy addresses (`nusa1...`),
`NUSA_*` configuration identifiers and crate names predate the ZaraX brand and
remain unchanged for compatibility.

## Public branding and planned network endpoint

The public brand is **ZaraX** (ZRAX). `zahran.live` is the chosen domain
namespace; `wallet.zahran.live` is the wallet site namespace. Static frontend availability does not establish a live blockchain.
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

[PR #17 CI evidence](https://github.com/alejandrozahran-cyber/ZaraX-Chain/actions/runs/51847856185).

Recent comparative evidence (27 Dec 2026):

| Validators | Ed25519 finalized TPS | Hybrid Ed25519 + ML-DSA-44 finalized TPS |
| :---: | ---: | ---: |
| 3 | 58.71 | 28.41 |
| 4 | 55.97 | 32.89 |

All four paired scenarios finalized 2,400/2,400 synthetic transfers with no
admission rejection, failed receipt or unresolved submission. See the [paired
benchmark method, latency and limitations](docs/benchmarks/2026-12-27-paired-pq.md).
Latest internal full-runtime audit (PR #35): 2,400/2,400 native transfers
finalized in each same-host topology at **57.81 TPS (3 validators)** and
**56.16 TPS (4 validators)**, with matching committed state
([CI evidence](https://github.com/alejandrozahran-cyber/ZaraX-Chain/actions/runs/52159574068)).
The previous PR #33 run achieved 56.11 and 51.30 TPS respectively
([CI evidence](https://github.com/alejandrozahran-cyber/ZaraX-Chain/actions/runs/52153064495)).

Zero rejected, failed or unresolved; every committed receipt matched on
every node. These are same-host native-transfer measurements, not a
production-network TPS guarantee. Capacity above 800 tx/block is
**not measured** and must not be quoted. Older figures (~149 TPS, ~50,000 TPS) came from different
harnesses (in-process / in-memory micro-benchmark) and are not
chain throughput — do not quote them.

## Architecture

```mermaid
flowchart TB
    W[Web and CLI wallets] -->|Signed requests| R[RPC gateway]
    R --> L1["Layer 1 · Rust BFT<br/>Consensus / execution / committed state"]
    L1 <-->|Replicated rollup module| L2["Layer 2 · WASM<br/>Optimistic batches / escrow / fraud proofs"]
    L3["Layer 3 · Python watchdog<br/>Replay / monitoring / scoped challenges"] -->|Scoped reads of observed batch evidence| R
    L3 -.->|Optional signed challenge; dry-run default| R
    L1 -->|Finalized blocks and receipts| E[Go indexer and ZaraX Scan]
    L1 --> P[(PostgreSQL or redb)]
```

The diagram shows code-level integration, not a deployed independent network.
The watchdog observes the configured RPC and is not a replacement for L1
adjudication, independent data availability, or consensus finality.

| Layer | Where | What |
| --- | --- | --- |
| L1 node | `src/` (Rust) | BFT consensus + P2P (port 30303), JSON-RPC/REST (8545), replicated modules (token, DEX, lending, ZRAXD, oracle, governance, committee bridge, GameFi, UBI), Merkle-committed state, embedded KV (redb) or Postgres storage with per-entity module-state rows |
| EVM | `src/vm/evm.rs`, `src/core/evm_state.rs`, `src/rpc/eth.rs` | Wired into replicated state: deploy/call via `eth_sendRawTransaction`, CREATE/CALL family, precompiles incl. BN254 pairing `0x08`; KZG `0x0a` and BLS12-381 `0x0b..=0x11` fail closed. `eth_call`, `eth_estimateGas`, `eth_createAccessList`, receipts/logs over per-tx rows |
| WASM | `src/vm/wasm.rs`, `l2-vm/` | WASM contracts with host storage (replicated deploy/execute) + Wasmtime rollup VM with escrow bridge and optimistic fraud proofs |
| L3 agents | `l3-ai/` (Python) | Rollup watchdog auditor (default stack); trading bot is profile-gated and dry-run by default |
| Explorer | `explorer-backend/` (Go) + `explorer-frontend/` | Indexer + JSON API + static UI (ZaraX Scan) on `127.0.0.1:8090`; no verified public backend |
| Wallets | `web-wallet/`, `wallet-app/` | Browser wallet (local keys, QR receive, EIP-3085 add-network) and Node.js CLI wallet (BIP39, encrypted keyfiles) |
| Bridge | `bridge-relayer/` | One-way EVM→ZaraX committee-attested deposit relayer. **Not** a trustless light client; no withdraw relayer / Solidity vault yet |
| Validator kit | `validator-kit/` | External operator compose + hybrid keygen (fail-closed, no placeholder keys); seed/validator values are operator-supplied, none live yet |

Post-quantum coverage is limited: ML-DSA-44 applies to hybrid
tx v4 and signed module requests only, is off by default
(`NUSA_REQUIRE_PQ=false`), and does not cover consensus, L3, the
bridge or the web wallet. This is not quantum-resistant end-to-end.

## Quick start (Docker Compose)

The container builds pin official base-image digests. Local Go development
and CI use Go 1.27.5 (or a later compatible security patch); installation
from the supported release line is required for all three Go modules.
JavaScript CI and local wallet, SDK, bridge and staging UBI tests use
Node.js 24.24.0 LTS (or a later security patch on the supported 24.x line).
The older Node 18/20 releases are unsupported; legacy engine minima in
package metadata describe compatibility, not a security support policy.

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
Authenticated L3 auditor and trading POST endpoints accept bounded UTF-8
JSON (including application/*+json), with a 256 KiB body and 64-level
structural nesting cap. Duplicate object members, non-finite numbers,
invalid Unicode and malformed JSON return 400 before endpoint execution;
valid bodies retain normal schema validation and optional-body behavior.
This does not change auth, dry-run or trade/challenge execution policy.
For reported WASM outputs the read-only watchdog uses Rust whitespace
semantics and bounds rendered output size and JSON nesting/Unicode.
Unverified serialization is a coverage limitation, never independent
VM execution or automatic evidence of fraud; the existing WASM replay
limitation and challenge policy are unchanged.
The pinned offline replay worker response is UTF-8 JSON; alternate
encodings and BOM are rejected, and results remain non-authorizing.

| Service | Binding | Purpose |
| --- | --- | --- |
| `nusa-node` | `127.0.0.1:8545`, `0.0.0.0:30303` | L1 JSON-RPC/REST + P2P/BFT |
| `nusa-l3-ai` | internal `8000` | Rollup watchdog (trading bot not in default stack) |
| `explorer-backend` | `127.0.0.1:8090` | Explorer API + UI |
| `postgres` | internal `5432` | State/block storage (or embedded KV) |
| `nusa-go-sidecar` | `127.0.0.1:8081` | Go module-registry sidecar (token-required) |
| `prometheus` / `grafana` | `127.0.0.1:9090` / `127.0.0.1:3001` | Metrics + dashboard |

**Go sidecar authority boundary:** Rust L1 is the only canonical chain state.
The Go service mirrors events and exposes module statistics; it does not finalize
blocks or mint assets. It no longer polls the Rust block-production control
endpoint; the Rust producer or BFT consensus drives block production. Optional
PostgreSQL mirror persistence is disabled in
the default Compose stack. If running the sidecar separately, use
`NUSA_GO_DATABASE_URL` with a dedicated database and role, alongside the event
token. Never give it the Rust node's `DATABASE_URL`. Reads and writes are
confined to the `zarax_sidecar_events` schema, and startup refuses a database
containing ledger or legacy mirror relations outside that schema. Existing
legacy mirror data is not automatically migrated or deleted; retain it
separately and rebuild the new mirror from trusted event data if needed.

The standalone Rust producer sends observer events through one bounded,
best-effort FIFO worker, independently of block application. Up to four
batches may wait while one is in flight; individual requests have a
two-second timeout and a batch has a 30-second delivery deadline.
Redirects and inherited HTTP proxies are not used. Overload, timeout,
or process shutdown can leave gaps; dropped/incomplete batches are
logged when detected. The mirror is not a durable event journal or
finality proof. Use authenticated Rust committed data to reconcile
missing observations; `GO_EVENT_URL=off` disables the standalone sender.
BFT consensus does not depend on this worker. Bounded observer idempotency keys are
scoped to each event route and the validated typed payload for ten minutes.
Equivalent retries are deduped; reusing a key with a different event gets
HTTP 409. The cache is process-local, not a durable write acknowledgment
or replay journal.

The internal GET `/v1/modules` and `/v1/modules/{name}` API lists the 16 legacy
Go model/capability categories. Observed event counters are not canonical
chain totals. Research modules are not marketed as production features:
legacy simulated supply, inflation, price, TPS, UBI, gas and validator
figures are intentionally not exposed as live metrics. Use Rust RPC or a
verified external market source for actual data. The Go model source remains
available for isolated research/tests.

To reproduce the sidecar isolation drill locally (requires Go and PostgreSQL
binaries; uses a new disposable loopback database cluster):
```bash
(cd l1-core && go build -buildvcs=false -o /tmp/zarax-sidecar ./cmd/nusa)
python3 scripts/audit_go_sidecar_isolation.py --sidecar-bin /tmp/zarax-sidecar --pg-bin /path/to/postgresql/bin
```

The compose stack is statically verified (`scripts/verify_compose_static.py`)
and CI covers image builds, node boot and PostgreSQL restart persistence.
Scratch-network runtime audits exercise L1/L2/L3, recovery and financial
flows; independent multi-host deployment and production operation remain unverified.

## Contribute to the network

We welcome independent protocol engineers, Rust/Go/Python maintainers,
security reviewers, frontend developers and Linux node operators worldwide.
Start with [the open call for contributors and validators](https://github.com/alejandrozahran-cyber/ZaraX-Chain/issues/34)
and [contribution guidelines](CONTRIBUTING.md). Do not post private keys,
seed phrases, access tokens or server credentials in comments or issues.
Report vulnerabilities via [SECURITY.md](SECURITY.md), not public exploit details.
No payment, token purchase or investment is required to express interest.

The [validator kit](validator-kit/README.md) specifies at least 4 CPU cores,
8 GB RAM and 100 GB SSD per operator. A four-address bootstrap minimum is
not decentralization: release evidence requires ten independently administered
hosts with separate credentials, key custody, and recovery backups. Until a
reviewed test-only network specification, genesis, peers and signed release
are available, run only isolated local development tests without real funds.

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
- [Pre-testnet hardening and release gates](docs/pre-testnet-hardening.md)
- [ZKVM maturity boundary](docs/ZKVM-MATURITY.md) and [L3 watchdog maturity](l3-ai/WATCHDOG-MATURITY.md)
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
