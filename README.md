# Nusa Chain

Experimental **3-Layer blockchain architecture** (pre-mainnet, not production-hardened) combining a Rust Layer-1 node (`src/`), an embedded WebAssembly Layer-2 rollup VM (`l2-vm/`), Python Layer-3 agents (`l3-ai/` — rollup watchdog only in the deployed stack), a Go stateless block explorer (`explorer-backend/` + `explorer-frontend/`), a zero-dependency Node.js CLI wallet (`wallet-app/`), a one-way committee-attested EVM bridge relayer (`bridge-relayer/`), and an external validator distribution kit (`validator-kit/`).

> **Status & Security Notice (20 Dec 2026):** This is a pre-mainnet codebase, **not a live mainnet and not production-hardened**. The official deployment stack is single-node; seed peers and the independent validator set are still placeholders, the public RPC is not live, and there has been **no external security audit yet** (internal audits only; `351+` tests passing). The bridge is a **committee-attested bridge**, not a trustless EVM light client: a committee of Ed25519 signers attests to external-chain headers, and the committee seeds currently live on one relayer host. Post-quantum coverage is limited: Dilithium2 applies to hybrid tx v2 and signed module requests only, is **off by default** (`NUSA_REQUIRE_PQ=false`), and does not cover consensus, L3, the bridge, or the web wallet — this is not quantum-resistant end-to-end. Do not deploy with real value until an independent third-party audit, a public testnet, and independent validators exist.

---

**Tokenomics:** NUSA hard cap is **19,000,000 NUSA** (decided 21 Dec 2026), enforced in code as `MAX_SUPPLY = 19_000_000 * 10^12` base units on every native mint path (genesis, block reward, miner, faucet) via the supply invariant `total_minted <= MAX_SUPPLY`. See `TOKENOMICS.md`.

## 3-Layer Architecture

```text
+-------------------------------------------------------------------+
|  Layer-3: Agents (l3-ai/ - Python, internal port 8000)          |
|  - Rollup Watchdog Auditor (src/auditor.py)                       |
|  - AI Trading Bot (src/trading_bot.py; code only, NOT deployed)   |
|  - Ed25519 + BLAKE3 + Bech32 v2 Client (src/nusa_client.py)       |
+---------------------------------+---------------------------------+
                                  | Signed HTTP (x-nusa-*, x-api-key)
                                  | & Raw Tx JSON-RPC (chain_id=1313376900)
                                  v
+-------------------------------------------------------------------+
|  Layer-1: Nusa Node (src/ - Rust, ports 8545 RPC / 30303 P2P)     |
|  - Tendermint-style Multi-Round BFT (locking, weighted quorum,    |
|    equivocation slashing, auto-jail/unjail, Top-50 rotation)      |
|  - Parallel Rayon Batch Verification (Ed25519 + Dilithium2 PQ)    |
|  - NusaTxV1 (domain-separated v2 PQ binding, BLAKE3 Bech32)       |
|  - Fast State-Sync Snapshots (+2/3 precommit quorum certificates) |
|  - Replicated Modules: Token, DEX (NUSA/USDC, NUSD/USDC), Lending,|
|    NUSD (NUSA + USDC collateral), Oracle, Governance, committee bridge, |
|    GameFi, gated ShieldedPool & Winterfell STARK zkVM             |
|  - Atomic PostgreSQL State Persistence (dirty-module & UNNEST)    |
+---------------------------------+---------------------------------+
                                  | In-process RollupService <-> NusaVM
                                  v
+-------------------------------------------------------------------+
|  Layer-2: Wasmtime Rollup VM (l2-vm/ - nusa-vm crate)             |
|  - Deterministic Wasmtime 14.0 execution (fuel, NaN canon, 16MiB) |
|  - LRU Compiled Module Cache (BLAKE3-keyed, 256-module capacity)  |
|  - Isolated namespaced L2 balances & KV storage (ns:to:from:key)  |
|  - Deterministic BLAKE3 state roots & L1 bridge escrow finality   |
|  - Optimistic fraud-proof cascade revert & Winterfell STARK verify|
+-------------------------------------------------------------------+

Supporting Services & Kits:
- Explorer (127.0.0.1:8090): explorer-backend/ (Go RPC proxy w/ LRU & rate-limiter) + explorer-frontend/
- CLI Wallet: wallet-app/ (Node.js >= 18, BIP39 mnemonic + AES-256-GCM/scrypt v2 + Hybrid PQ support)
- Bridge Relayer: bridge-relayer/ (one-way EVM deposit watcher & committee-signed checkpoint submitter; no withdraw relayer / Solidity vault yet)
- Validator Kit: validator-kit/ (isolated Docker Compose, keygen script, sentry & fast-sync guide; seed/validator values are placeholders, no live network yet)

```

### Layer-1 (`src/` — Rust Node)

* **BFT Consensus, Decentralization & P2P ([`src/consensus/bft.rs`](https://www.google.com/search?q=src/consensus/bft.rs), [`src/consensus/p2p.rs`](https://www.google.com/search?q=src/consensus/p2p.rs)):**
* Tendermint-style multi-round voting (`Prevote` + `Precommit`) with stake-weighted quorum, round-robin proposer rotation, `BftLockState` locking rules, and `VoteTracker` equivocation slashing bound to `NUSA_CHAIN_ID`.
* **Validator Set & Liveness (code implemented; no live independent validator set yet):** Automatic Top-50 active validator rotation (`MAX_ACTIVE_VALIDATORS`), per-block liveness tracking (`LIVENESS_WINDOW_BLOCKS`), automatic jailing for offline validators without slashing stake, and cooldown-protected `/validator/unjail`. Seed peers/validators in the shipped configs are placeholders.
* **Fast State-Sync & PEX:** Quorum-certified state snapshots (`GET /state/snapshot/export`, `POST /state/snapshot/import`, P2P `GetSnapshot`/`SnapshotChunk`), rate-limited Peer Exchange (`GetPeers`/`Peers`), peer scoring, and `SENTRY_MODE` / `PRIVATE_PEERS` isolation.


* **Transactions, Hybrid PQC & Parallel Verification ([`src/core/nusa_tx.rs`](https://www.google.com/search?q=src/core/nusa_tx.rs), [`src/core/mempool.rs`](https://www.google.com/search?q=src/core/mempool.rs)):**
* Binary `NusaTxV1` format signed with Ed25519 over BLAKE3 plus optional **Dilithium2** post-quantum signatures on hybrid tx v2 / signed module requests only, off by default (`NUSA_REQUIRE_PQ=false`); consensus, L3, bridge, and web wallet are not PQ-covered.
* Domain-separated v2 hybrid address derivation (`blake3("nusa-addr:v2" || ed25519_pubkey || pq_pubkey)[0..20]`) and parallel signature verification via `rayon` (`2,500` txs/block capacity).


* **State Persistence & Module Replication ([`src/core/state.rs`](https://www.google.com/search?q=src/core/state.rs), [`src/core/auth.rs`](https://www.google.com/search?q=src/core/auth.rs), [`src/core/module_log.rs`](https://www.google.com/search?q=src/core/module_log.rs)):**
* PostgreSQL-backed `WorldState` with ambient block transactions, **dirty-module tracking** (only modified modules are serialized and persisted), and multi-row `UNNEST` batch inserts for transactions and receipts.
* Mutating module routes enforce `v2` `x-nusa-*` Ed25519/PQ request signatures, `x-nusa-chain-id` binding, actor binding, and replay-protected nonces.


* **Application Modules, Cross-Chain Bridge, zkVM & Privacy (`src/rpc/`):**
* **DeFi & Token Suite:** Dynamic-decimal Token Registry (with reserved system tickers `NUSA`, `NUSD`, `USDC`, `USDT`, `WETH`), 256-bit constant-product DEX (`0.05%` stable pairs `NUSD/USDC`, `0.30%` `NUSA/USDC`), collateralized Lending (normalized shares, reserve factor, health-factor checks, liquidation debt repayment), and NUSD stablecoin (primary `NUSA` + secondary `USDC` collateral vaults).
* **Committee-Attested Bridge ([`src/rpc/bridge.rs`](https://www.google.com/search?q=src/rpc/bridge.rs)):** A committee of Ed25519 signers attests to domain-separated EVM header commitments (`nusa-ext-header:v2` with `state_root`/`receipts_root`); this is **not** a trustless EVM light client (no Ethereum consensus / Merkle-Patricia receipt / sync-committee verification), and committee seeds currently sit on one relayer host. Includes checkpoint age bounds, cross-chain replay protection (`{chain_id}:{event_id}`), and per-asset daily outflow rate limits (`MAX_DAILY_BRIDGE_OUTFLOW`). One-way only: no Solidity vault contract or withdraw relayer yet.
* **Oracle, Governance, GameFi, zkVM & Privacy:** Signed median price oracle with deviation slashing, on-chain governance, GameFi staking (`stake`/`unstake`/reward pools) & tournaments, Winterfell 0.13 STARK prover/verifier (`src/rpc/zkvm_real.rs`, incl. `/zkvm/compress` batch proof compression: 2-5 v1 executions into one aggregate STARK, verified via `/zkvm/compress/verify`; not block compression or recursive aggregation), and `ShieldedPool` (gated behind `NUSA_ENABLE_EXPERIMENTAL_ZK=true`; the legacy `/privacy/*` stub endpoints were removed).



### Layer-2 (`l2-vm/` — Wasmtime Rollup VM)

* Implemented as the workspace crate `nusa-vm` ([`l2-vm/src/lib.rs`](https://www.google.com/search?q=l2-vm/src/lib.rs)) and wired directly into Layer-1's [`RollupService`](https://www.google.com/search?q=src/rpc/rollups.rs) via `Arc<nusa_vm::NusaVM>`.
* **Hardened Deterministic Execution:** Runs WASM payloads (`\0asm`) inside Wasmtime 14.0 with `consume_fuel(true)` (`DEFAULT_FUEL_LIMIT = 1_000_000`), `cranelift_nan_canonicalization(true)`, `StoreLimitsBuilder` (`16 MiB` memory cap), `512 KiB` bytecode limit, and an LRU compiled module cache (`256` modules keyed by BLAKE3 bytecode hash).
* **Isolated L2 State & BLAKE3 Roots:** Maintains per-`rollup_id` `L2State` (`balances` + namespaced KV storage `ns:{to}:{from}:{key}`) with deterministic BLAKE3 state roots (`nusa-l2-state-root:v1`).
* **Bridge Escrow & Proof Verification:**
* `bridge_deposit` locks native NUSA into `system:rollup:{rollup_id}` on L1 and credits the user's L2 balance; `bridge_withdraw` enforces batch finality before releasing L1 funds.
* **Optimistic Rollups:** `submit_fraud_proof` re-executes disputed batch transactions in `NusaVM` and cascade-reverts invalid batches (`>= batch_id`) while replaying L1 deposits.
* **ZK Rollups:** Gated behind `NUSA_ENABLE_EXPERIMENTAL_ZK=true`; verifies Winterfell STARK proofs bound to `(prev_state_root, state_root, batch_id, tx_count)`.



### Layer-3 (`l3-ai/` — Python Agents; watchdog deployed, trading bot not)

* Runs as the `nusa-l3-ai` FastAPI service on internal port `8000` protected by Bearer/API-Key authentication (`hmac.compare_digest`), `256 KiB` request body limits, strict Pydantic input validation, bounded `deque(maxlen=1000)` history buffers, and monotonic `DRY_RUN` enforcement.
* **Rollup Watchdog Auditor ([`l3-ai/src/auditor.py`](https://www.google.com/search?q=l3-ai/src/auditor.py)):** Continuously polls `GET /rollups`, verifies Optimistic batch linkage, `tx_count`, balances, and deterministic BLAKE3 roots, and submits signed challenges to `POST /rollups/proof/fraud`.
* **AI Trading Bot ([`l3-ai/src/trading_bot.py`](https://www.google.com/search?q=l3-ai/src/trading_bot.py)) — code only, not deployed, no autonomous loop:** Queries L1 balances, DEX pools, oracle prices, and L2 rollup state via RPC, enforcing per-trade caps (`MAX_TRADE_AMOUNT`), 24h rolling volume limits (`MAX_DAILY_VOLUME`), risk levels, and oracle-vs-AMM price deviation circuit breakers. The only autonomous agent in the deployed stack is the rollup watchdog above.

### Supporting Tools & Kits

* **Explorer ([`explorer-backend/indexer.go`](https://www.google.com/search?q=explorer-backend/indexer.go), [`explorer-frontend/index.html`](https://www.google.com/search?q=explorer-frontend/index.html)):** Stateless Go stdlib RPC proxy with HTTP timeouts, per-IP token-bucket rate limiting, bounded LRU block cache, and a same-origin static HTML UI on `127.0.0.1:8090`.
* **CLI Wallet ([`wallet-app/nusa-wallet.mjs`](https://www.google.com/search?q=wallet-app/nusa-wallet.mjs), [`wallet-app/README.md`](https://www.google.com/search?q=wallet-app/README.md)):** Node.js ≥ 18 zero-dependency wallet supporting BIP39 mnemonics, scrypt + AES-256-GCM encrypted v2 keyfiles, raw `NusaTxV1` transfers, hybrid PQ signing flags, and `v2` `x-nusa-chain-id` signed module requests.
* **Bridge Relayer ([`bridge-relayer/relayer.mjs`](https://www.google.com/search?q=bridge-relayer/relayer.mjs), [`bridge-relayer/README.md`](https://www.google.com/search?q=bridge-relayer/README.md)):** Zero-dependency Node.js one-way EVM→Nusa deposit watcher and committee-signed checkpoint submitter (`DRY_RUN=true` by default; no withdraw path).
* **Validator Kit ([`validator-kit/`](https://www.google.com/search?q=validator-kit/README.md)):** Standalone `docker-compose.validator.yml` and `init-validator.sh` key generator for external node operators.

---

## Quick Start (Docker Compose)

### 1. Configure `.env`

Copy `.env.example` to `.env`, set strong credentials, and restrict file permissions:

```bash
cp .env.example .env
chmod 600 .env

```

Minimum required variables in `.env`:

```env
POSTGRES_USER=nusa
POSTGRES_PASSWORD=<strong-postgres-password>
POSTGRES_DB=nusachain
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=<strong-grafana-password>

RPC_BIND=127.0.0.1:8545
RPC_API_KEY=<strong-random-api-key>
NUSA_CHAIN_ID=1313376900
CHAIN_ID=1313376900
NUSA_REQUIRE_PQ=false
DRY_RUN=true
FAUCET_ENABLED=false

```

> Keeping `DRY_RUN=true` allows `nusa-l3-ai` to monitor L1/L2 and build signed payloads without broadcasting state-changing transactions. Set `DRY_RUN=false` and configure `NUSA_PRIVATE_KEY` + `ALLOWED_RECIPIENTS` only when ready to submit live signed operations.

### 2. Start All Services

```bash
docker compose up -d --build

```

### 3. Service Ports & Health Checks

| Service | Container | Binding / Port(s) | Purpose |
| --- | --- | --- | --- |
| `nusa-node` | `nusa-node` | `127.0.0.1:8545`, `0.0.0.0:30303` | L1 JSON-RPC / REST (incl. `/rollups/*` L2) & P2P/BFT gossip |
| `nusa-l3-ai` | `nusa-l3-ai` | Internal Docker network (`8000`) | L3 Rollup Watchdog Auditor (trading bot not deployed) |
| `explorer-backend` | `nusa-explorer` | `127.0.0.1:8090` | Go Block Explorer API & static UI proxy |
| `postgres` | `nusa-postgres` | Internal Docker network (`5432`) | PostgreSQL L1/L2 state & block storage |
| `prometheus` | `nusa-prometheus` | `127.0.0.1:9090` | Scrapes node `GET /metrics` (`nusa_block_height`, `nusa_tx_total`); config in `monitoring/` |
| `grafana` | `nusa-grafana` | `127.0.0.1:3001` | Monitoring dashboard, provisioned from `monitoring/grafana/` (`admin` / `GRAFANA_ADMIN_PASSWORD`) |

Quick health verification:

```bash
curl -s [http://127.0.0.1:8545/health](http://127.0.0.1:8545/health)
curl -s [http://127.0.0.1:8090/health](http://127.0.0.1:8090/health)

```

### Local Development, Benchmarks & Test Commands

```bash
# Rust workspace tests & release build
cargo test --workspace
cargo build --release --bin nusa-node

# Local in-memory pipeline & WasmVM benchmark (NOT chain throughput)
cargo run --release --bin tps_bench

# Go Explorer tests
(cd explorer-backend && go test -v ./...)

# Node.js CLI Wallet & Bridge Relayer tests (Node >= 18)
node wallet-app/test.mjs
node --test bridge-relayer/test.mjs

# Python L3 Agents security test suite
python3 -m unittest discover -s l3-ai/tests -v

```

---

## Feature Status Matrix

| Component / Feature | Status | Details & Operational Notes |
| --- | --- | --- |
| **L1 Core, `NusaTxV1` & Hybrid PQ** | **Implemented** | Ed25519 + optional Dilithium2 PQ on tx v2 / signed module requests only, off by default (`NUSA_REQUIRE_PQ=false`; not consensus/L3/bridge/web wallet), BLAKE3 Bech32 `nusa1...`, enforced `NUSA_CHAIN_ID=1313376900`, parallel `rayon` signature verification, atomic Postgres block commits. |
| **BFT Consensus & Validator Set** | **Implemented, no live network** | Multi-round Tendermint-style BFT (`valid_round`/`polka_votes`), weighted stake quorum, `VoteTracker` equivocation slashing, Top-50 rotation, liveness auto-jail + `/validator/unjail`, PEX, and quorum-certified Fast State-Sync snapshots. Shipped stack is single-node; seeds/validators are placeholders, public RPC not live. |
| **L2 Rollup VM (`l2-vm/`)** | **Implemented** | Wasmtime 14.0 fuel-metered execution (`16 MiB` RAM cap, NaN canonicalization), BLAKE3 LRU compiled module cache, namespaced `L2State`, escrow bridge finality checks, and Optimistic cascade-revert fraud proofs. |
| **L3 Agents (`l3-ai/`)** | **Partial** | `nusa_client.py` + `RollupWatchdogAuditor` are the deployed autonomous agent. `AITradingBot` is code only — no loop, not deployed. `v2` `x-nusa-chain-id` signing, API-key middleware, monotonic `DRY_RUN=true`. |
| **DeFi Suite (Token, DEX, Lending, NUSD, Oracle)** | **Implemented** | Dynamic-decimal tokens, 256-bit AMM DEX (`NUSA/USDC` 0.30%, `NUSD/USDC` 0.05%, minimum liquidity lock), Lending (normalized shares, reserve factor, health-factor checks, debt-repaying liquidations), NUSD (`NUSA` + `USDC` collateral vaults), and signed median oracle. |
| **Committee-Attested Bridge & Relayer** | **Partial, one-way** | Committee Ed25519 attestation of EVM header commitments (`nusa-ext-header:v2`) — not a trustless light client, seeds on one relayer host. EVM→Nusa deposits only; no Solidity vault, no withdraw relayer. Checkpoint age validation, replay protection, daily outflow limits (`USDC`, `USDT`, `WETH`). |
| **GameFi** | **Implemented** | Separate principal/reward staking escrows, accrued rewards with `stake`/`unstake`, tournaments, and creator/operator-authorized NFT upgrades & lootboxes. |
| **Explorer, CLI Wallet & Validator Kit** | **Implemented, not live** | Rate-limited Go explorer proxy (`explorer-backend/`, `explorer-frontend/`; not an indexer), encrypted v2/PQ CLI wallet (`wallet-app/`), and external node setup kit (`validator-kit/`, placeholder seeds). Public RPC is not live, so hosted wallet/explorer cannot reach a network yet. |
| **zkVM STARK, `ShieldedPool` & ZK Rollup** | **Gated OFF by default** | Real Winterfell 0.13 STARK prover/verifier (`src/rpc/zkvm_real.rs`), `ShieldedPool` (`src/rpc/privacy.rs`), and ZK-rollup proofs are all disabled by default; enable explicitly via `NUSA_ENABLE_EXPERIMENTAL_ZK=true` for local testing only. |

### Throughput & Benchmarks

* **Measured finalized throughput** (concurrency 200, shared VM, Dec 2026): ~**149 TPS** 3-validator native transfers, ~**106 TPS** 3-validator module ops, ~**471 TPS** single-node module ops. These are the only end-to-end (consensus + Postgres + finality) numbers measured so far; expect them to move with hardware and tuning, and re-measure before quoting.
* **In-memory pipeline micro-benchmark (`cargo run --release --bin tps_bench`):** ~**50,000 TPS** for `2,500`-tx Ed25519 batches and ~**21,200 TPS** for Hybrid PQ batches. This measures signature-verification/execution pipeline speed in memory only — it is **not** chain throughput and must never be quoted as production TPS.

---

## Documentation

* [`CHANGES-FOUNDATION.md`](https://www.google.com/search?q=CHANGES-FOUNDATION.md), [`CHANGES-PHASE2.md`](https://www.google.com/search?q=CHANGES-PHASE2.md), [`CHANGES-PHASE3.md`](https://www.google.com/search?q=CHANGES-PHASE3.md), [`CHANGES-PHASE4.md`](https://www.google.com/search?q=CHANGES-PHASE4.md), [`CHANGES-PHASE5.md`](https://www.google.com/search?q=CHANGES-PHASE5.md), [`CHANGES-PHASE6.md`](https://www.google.com/search?q=CHANGES-PHASE6.md) — phase-by-phase engineering records.
* [`validator-kit/README.md`](https://www.google.com/search?q=validator-kit/README.md) — external validator setup, sentry architecture, fast state-sync, and unjail guide.
* [`bridge-relayer/README.md`](https://www.google.com/search?q=bridge-relayer/README.md) — one-way committee-attested bridge relayer configuration and operation.
* [`wallet-app/README.md`](https://www.google.com/search?q=wallet-app/README.md) — CLI wallet usage, keyfile v2 encryption, Hybrid PQ signing, and BIP39 recovery.
* [`explorer-backend/README.md`](https://www.google.com/search?q=explorer-backend/README.md) — Go explorer API and endpoints.

## License

MIT — see [`LICENSE`](https://www.google.com/search?q=LICENSE).
