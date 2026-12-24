# Zarax

> **Identity (batch 75, 23 Dec 2026):** Founder rebrand — chain
> **Zarax**, native coin **ZRAX**, stablecoin **ZRAXD** — after the
> previous name/tickers were found to collide with live projects
> (NusaCoin/NUX, Nusa Finance NUSA, Neutrl/Nexus NUSD). Chain IDs
> and economics are unchanged (cap 19M = dev 2M + Founder 1M +
> community 2M + public 14M, BFT-only). Historical `CHANGES-*.md` records keep
> the old name; the GitHub repository and domains are not renamed
> yet; `nusa1...` addresses and `NUSA_*` env vars remain as legacy
> protocol identifiers. See `CHANGES-BATCH75-23DES.md`.

Experimental **3-Layer blockchain architecture** (pre-mainnet, not production-hardened) combining a Rust Layer-1 node (`src/`), an embedded WebAssembly Layer-2 rollup VM (`l2-vm/`), Python Layer-3 agents (`l3-ai/` — rollup watchdog in the default stack; trading bot is a profile-gated, dry-run-default polling loop, not in the default stack), a Go block explorer with a real indexer (`explorer-backend/` + `explorer-frontend/`, not publicly deployed), a zero-dependency Node.js CLI wallet (`wallet-app/`), a one-way committee-attested EVM bridge relayer (`bridge-relayer/`), and an external validator distribution kit (`validator-kit/`).

> **Status & Security Notice (22 Dec 2026):** This is a pre-mainnet codebase, **not a live mainnet and not production-hardened**. The official deployment stack is single-node; seed peers and the independent validator set are still placeholders, the public RPC is not live, the **public testnet is OFF** (not launched), and there has been **no external security audit yet** (internal audits only; 801 Rust workspace tests passing, 0 failed, 15 ignored at batch 72; batches 28-44 added per-record KV keys with dirty-tracking persist (encode O(changed)), Merkle state root/proofs now consensus-committed with scheme/chain/genesis binding (batch 34, snapshot v2, pre-34 nodes rejected at handshake), incremental Merkle root + proof cache, copy-on-write sharded in-memory state, fail-closed legacy local contract routes and corrupt-vs-absent read paths, governance anti-Sybil floors, paid marketplace royalties, SHA-pinned CI actions, DEX canonical pairs/deadlines/LP transfer, checked height/sequence conversions (no silent u128/u64 wrap), and hard caps on security-relevant env parameters (peer limits, auth replay window, oracle staleness/deviation, active validators, round timeout); batches 45-65 added exact integer DEX price impact and slippage guards, explorer long-poll + websocket tip stream, capped RPC/replicated env parameters bound into the config hash, bridge-relayer restart safety, rollup empty-batch/pending caps and default-off history retention, WASM caller threading, marketplace cancel with escrow refund, GameFi/DEX/marketplace/bridge/stablecoin/token/lending restore invariants including escrow-vs-ledger coverage checks at restore (phantom reserves/bids/collateral rejected before live state is touched), lending interest on chain time, Postgres Merkle dirty-tracking triggers, and compose static verification). The Postgres storage path and the Docker compose stack are statically verified and CI-covered, but a live Postgres-backed multi-node run and a live Docker build/up on the deployment host are **not yet verified**; measured finalized TPS is ~149 (3-validator in-process harness), not the old 50k in-memory micro-benchmark figure.. Publication gates 1–2 (10 independent validators, identical state roots, safety with offline/equivocating validators) are proven **in-process only**, including stake-weighted epoch execution (batch 20); multi-machine proof still requires a public testnet with independent validators. The bridge is a **committee-attested bridge**, not a trustless EVM light client: a committee of Ed25519 signers attests to external-chain headers, and the committee seeds currently live on one relayer host. Post-quantum coverage is limited: Dilithium2 applies to hybrid tx v2 and signed module requests only, is **off by default** (`NUSA_REQUIRE_PQ=false`), and does not cover consensus, L3, the bridge, or the web wallet — this is not quantum-resistant end-to-end. Do not deploy with real value until an independent third-party audit, a public testnet, and independent validators exist.

---

**Tokenomics:** ZRAX hard cap is **19,000,000 ZRAX**, allocation **locked by Founder Zahran (22 Dec 2026, batch 66)**: dev fund **2,000,000** + Founder **1,000,000** (both genesis, inside the cap, 6-month cliff + 24 monthly vesting releases, spendable only via multisig co-signed `POST /vesting/release`; signer sets/thresholds/Founder address from env, production boot fails closed unconfigured, no personal address hardcoded) + community airdrop **2,000,000** + public emission **14,000,000** via block rewards (98% producer = 13,720,000 / 2% UBI pool = 280,000). Enforced on every native mint path (genesis, BFT validator reward, dev-only faucet forced off in production/mainnet/testnet) via gate-4 `total_minted <= MAX_SUPPLY`; extra genesis allocations refused in production. **Batch 71: PoW miner disabled fail-closed (Founder decision — BFT only; `MINING_MODE`/`MINING_POOL_ENABLED` refuse startup in every environment). Emission retuned (option A): reward 5 ZRAX, halving every 1,400,000 blocks, canonical 12s block time (production floor 12s); era 0 emits 7,000,000 and the schedule totals exactly 14,000,000 to the base unit, so the cap never truncates a scheduled reward (99.2% emitted after era 6, ~4.3 years; dust tail to height 88,200,000).** 5 ZRAX/day UBI is deficit-bound beyond ~144 claimants/day in era 0 at 12s. Full math: [`TOKENOMICS.md`](TOKENOMICS.md).

## 3-Layer Architecture

```text
+-------------------------------------------------------------------+
|  Layer-3: Agents (l3-ai/ - Python, internal port 8000)          |
|  - Rollup Watchdog Auditor (l3-ai/src/auditor.py)                 |
|  - AI Trading Bot (l3-ai/src/trading_bot.py; profile-gated,       |
|    dry-run-default polling loop, NOT in the default stack)        |
|  - Contract auditor: Solidity rules + WAT parser (NUSA101-113)    |
|  - Ed25519 + BLAKE3 + Bech32 v2 Client (l3-ai/src/nusa_client.py) |
+---------------------------------+---------------------------------+
                                  | Signed HTTP (x-nusa-*, x-api-key)
                                  | & Raw Tx JSON-RPC (chain_id=1313376900)
                                  v
+-------------------------------------------------------------------+
|  Layer-1: Zarax Node (src/ - Rust, ports 8545 RPC / 30303 P2P)     |
|  - Tendermint-style Multi-Round BFT (locking, weighted quorum,    |
|    equivocation slashing, auto-jail/unjail, Top-50 rotation)      |
|  - Parallel Rayon Batch Verification (Ed25519 + Dilithium2 PQ)    |
|  - NusaTxV1 (domain-separated v2 PQ binding, BLAKE3 Bech32)       |
|  - Fast State-Sync Snapshots (+2/3 precommit quorum certificates) |
|  - Replicated Modules: Token, DEX (ZRAX/USDC, ZRAXD/USDC), Lending,|
|    ZRAXD (ZRAX + USDC collateral), Oracle, Governance, committee bridge, |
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
- Explorer (127.0.0.1:8090): explorer-backend/ (Go indexer + JSON API, fail-closed poller, reorg rollback; proxy mode retained) + explorer-frontend/ (not publicly deployed)
- CLI Wallet: wallet-app/ (Node.js >= 18, BIP39 mnemonic + AES-256-GCM/scrypt v2 + Hybrid PQ support)
- Bridge Relayer: bridge-relayer/ (one-way EVM deposit watcher & committee-signed checkpoint submitter; no withdraw relayer / Solidity vault yet)
- Validator Kit: validator-kit/ (isolated Docker Compose, keygen script, sentry & fast-sync guide; seed/validator values are placeholders, no live network yet)

```

### Layer-1 (`src/` — Rust Node)

* **BFT Consensus, Decentralization & P2P ([`src/consensus/bft.rs`](src/consensus/bft.rs), [`src/consensus/p2p.rs`](src/consensus/p2p.rs)):**
* Tendermint-style multi-round voting (`Prevote` + `Precommit`) with stake-weighted quorum, round-robin proposer rotation, `BftLockState` locking rules, and `VoteTracker` equivocation slashing bound to `NUSA_CHAIN_ID`. Stake-weighted epoch execution is proven end-to-end **in-process** (10 replicas, epoch rotation, whale-offline safe halt, minority-weight equivocation cannot finalize conflicts; batch 20) — multi-machine behaviour is not yet proven.
* **Validator Set & Liveness (code implemented; no live independent validator set yet):** Automatic Top-50 active validator rotation (`MAX_ACTIVE_VALIDATORS`), per-block liveness tracking (`LIVENESS_WINDOW_BLOCKS`), automatic jailing for offline validators without slashing stake, and cooldown-protected `/validator/unjail`. Seed peers/validators in the shipped configs are placeholders.
* **Fast State-Sync & PEX:** Quorum-certified state snapshots (`GET /state/snapshot/export`, `POST /state/snapshot/import`, P2P `GetSnapshot`/`SnapshotChunk`), rate-limited Peer Exchange (`GetPeers`/`Peers`), peer scoring, and `SENTRY_MODE` / `PRIVATE_PEERS` isolation.


* **Transactions, Hybrid PQC & Parallel Verification ([`src/core/nusa_tx.rs`](src/core/nusa_tx.rs), [`src/core/mempool.rs`](src/core/mempool.rs)):**
* Binary `NusaTxV1` format signed with Ed25519 over BLAKE3 plus optional **Dilithium2** post-quantum signatures on hybrid tx v2 / signed module requests only, off by default (`NUSA_REQUIRE_PQ=false`); consensus, L3, bridge, and web wallet are not PQ-covered.
* Domain-separated v2 hybrid address derivation (`blake3("nusa-addr:v2" || ed25519_pubkey || pq_pubkey)[0..20]`) and parallel signature verification via `rayon` (`2,500` txs/block capacity).


* **State Persistence & Module Replication ([`src/core/state.rs`](src/core/state.rs), [`src/core/auth.rs`](src/core/auth.rs), [`src/core/module_log.rs`](src/core/module_log.rs)):**
* PostgreSQL-backed `WorldState` with ambient block transactions, **dirty-module tracking** (only modified modules are serialized and persisted), and multi-row `UNNEST` batch inserts for transactions and receipts.
* Mutating module routes enforce `v2` `x-nusa-*` Ed25519/PQ request signatures, `x-nusa-chain-id` binding, actor binding, and replay-protected nonces.


* **Application Modules, Cross-Chain Bridge, zkVM & Privacy (`src/rpc/`):**
* **DeFi & Token Suite:** Dynamic-decimal Token Registry (with reserved system tickers `ZRAX`, `ZRAXD`, `USDC`, `USDT`, `WETH`) including ERC-20-like `approve`/`allowance`/`transferFrom` (batch 14) and ERC-721-like NFT `approve`/`setApprovalForAll`/`transferFrom` (batch 15), actor-bound and persisted in snapshots; fungible mint/burn authority is **not** implemented (pending decision). 256-bit constant-product DEX (`0.05%` stable pairs `ZRAXD/USDC`, `0.30%` `ZRAX/USDC`), collateralized Lending (normalized shares, reserve factor, fixed-point health-bps checks, partial liquidation with recorded bad debt; batch 25), and ZRAXD stablecoin (primary `ZRAX` + secondary `USDC` collateral vaults) with collateral-backed rebalance: expansion is capped by excess collateral at the 150% base ratio and fails closed on stale/below-quorum oracle feeds (batches 17+25). Pause (stablecoin + lending) blocks risk-increasing ops only — repay/burn/withdraw/liquidate stay open.
* **WASM Contracts:** Per-contract host storage via `nusa.storage_*` imports (capped key/value/entries, commit-on-success, trap rollback; batch 16). `POST /wasm/deploy` + `/wasm/execute` are replicated module ops with content-addressed contract ids, and the registry is bound into `module_state_hash` (batch 19); `/wasm/call` stays read-only local. **EVM compatibility is the direction** (Founder correction, batch 72): a stage-1 EVM bytecode interpreter core (`src/vm/evm.rs` — 256-bit stack, memory, storage trait, gas metering, jump validation, tested with hand-assembled bytecode) exists alongside the WASM VM, which keeps running; it is **not yet wired** into consensus/state/`eth_call`, so contract execution via `eth_call` still returns an honest error until the integration stage (replicated contract storage, CREATE/CALL, gas parity, precompiles) lands wired+tested. Min validator stake default is 1,000 ZRAX (production floor). UBI (batch 72) is a dynamic equal daily split of the pool across operator-verified claimants, capped at 5 ZRAX/day, floor 0.01.
* **Committee-Attested Bridge ([`src/rpc/bridge.rs`](src/rpc/bridge.rs)):** A committee of Ed25519 signers attests to domain-separated EVM header commitments (`nusa-ext-header:v2` with `state_root`/`receipts_root`); this is **not** a trustless EVM light client (no Ethereum consensus / Merkle-Patricia receipt / sync-committee verification), and committee seeds currently sit on one relayer host. Includes checkpoint age bounds, cross-chain replay protection (`{chain_id}:{event_id}`), and per-asset daily outflow rate limits (`MAX_DAILY_BRIDGE_OUTFLOW`). One-way only: no Solidity vault contract or withdraw relayer yet.
* **Oracle, Governance, GameFi, zkVM & Privacy:** Signed median price oracle (batch 25: median only with >=3 distinct fresh submitters, production floor 3, operator is not auto-oracle in production) with deviation slashing, on-chain governance, GameFi staking (`stake`/`unstake`/reward pools), tournaments (winners bound to registered entrants + advertised prize pool), developer/operator-authorized paid NFT mint/upgrade and commitment+secret lootboxes (single draw), Winterfell 0.13 STARK prover/verifier (`src/rpc/zkvm_real.rs`, incl. `/zkvm/compress` batch proof compression: 2-5 v1 executions into one aggregate STARK, verified via `/zkvm/compress/verify`; not block compression or recursive aggregation), and `ShieldedPool` (gated behind `NUSA_ENABLE_EXPERIMENTAL_ZK=true`; the legacy `/privacy/*` stub endpoints were removed).



### Layer-2 (`l2-vm/` — Wasmtime Rollup VM)

* Implemented as the workspace crate `nusa-vm` ([`l2-vm/src/lib.rs`](l2-vm/src/lib.rs)) and wired directly into Layer-1's [`RollupService`](src/rpc/rollups.rs) via `Arc<nusa_vm::NusaVM>`.
* **Hardened Deterministic Execution:** Runs WASM payloads (`\0asm`) inside Wasmtime 14.0 with `consume_fuel(true)` (`DEFAULT_FUEL_LIMIT = 1_000_000`), `cranelift_nan_canonicalization(true)`, `StoreLimitsBuilder` (`16 MiB` memory cap), `512 KiB` bytecode limit, and an LRU compiled module cache (`256` modules keyed by BLAKE3 bytecode hash).
* **Isolated L2 State & BLAKE3 Roots:** Maintains per-`rollup_id` `L2State` (`balances` + namespaced KV storage `ns:{to}:{from}:{key}`) with deterministic BLAKE3 state roots (`nusa-l2-state-root:v1`).
* **Bridge Escrow & Proof Verification:**
* `bridge_deposit` locks native ZRAX into `system:rollup:{rollup_id}` on L1 and credits the user's L2 balance; `bridge_withdraw` enforces batch finality before releasing L1 funds.
* **Optimistic Rollups:** `submit_fraud_proof` re-executes disputed batch transactions in `NusaVM` and cascade-reverts invalid batches (`>= batch_id`) while replaying L1 deposits.
* **ZK Rollups:** Gated behind `NUSA_ENABLE_EXPERIMENTAL_ZK=true`; verifies Winterfell STARK proofs bound to `(prev_state_root, state_root, batch_id, tx_count)`.



### Layer-3 (`l3-ai/` — Python Agents; watchdog deployed, trading bot not)

* Runs as the `nusa-l3-ai` FastAPI service on internal port `8000` protected by Bearer/API-Key authentication (`hmac.compare_digest`), `256 KiB` request body limits, strict Pydantic input validation, bounded `deque(maxlen=1000)` history buffers, and monotonic `DRY_RUN` enforcement.
* **Rollup Watchdog Auditor ([`l3-ai/src/auditor.py`](l3-ai/src/auditor.py)):** Continuously polls `GET /rollups`, verifies Optimistic batch linkage, `tx_count`, balances, and deterministic BLAKE3 roots, and submits signed challenges to `POST /rollups/proof/fraud`.
* **AI Trading Bot ([`l3-ai/src/trading_bot.py`](l3-ai/src/trading_bot.py)) — profile-gated, dry-run by default, not in the default stack:** Polling loop (`docker compose --profile trading`) with kill switch and daily position/loss limits; queries L1 balances, DEX pools, oracle prices, and L2 rollup state via RPC, enforcing per-trade caps (`MAX_TRADE_AMOUNT`), 24h rolling volume limits (`MAX_DAILY_VOLUME`), risk levels, and oracle-vs-AMM price deviation circuit breakers. Live trading is not enabled. The only autonomous agent in the default stack is the rollup watchdog above.
* **Contract Auditor ([`l3-ai/src/auditor.py`](l3-ai/src/auditor.py)):** Heuristic rule engine — Solidity rules NUSA000-016 plus a structural WAT parser with rules NUSA101-113 (batch 18), grounded in the real `nusa.*` host-import allowlist; malformed WAT fails closed (`analyzed=False`). Heuristics, not a proof of safety.

### Supporting Tools & Kits

* **Explorer ([`explorer-backend/indexer.go`](explorer-backend/indexer.go), [`explorer-frontend/index.html`](explorer-frontend/index.html)):** Go stdlib indexer (batch 10): fail-closed RPC poller, persistent JSONL store, reorg rollback, API served from the index, plus the retained proxy mode with HTTP timeouts, per-IP token-bucket rate limiting, and bounded LRU block cache; same-origin static HTML UI on `127.0.0.1:8090`. Not publicly deployed.
* **CLI Wallet ([`wallet-app/nusa-wallet.mjs`](wallet-app/nusa-wallet.mjs), [`wallet-app/README.md`](wallet-app/README.md)):** Node.js ≥ 18 zero-dependency wallet supporting BIP39 mnemonics, scrypt + AES-256-GCM encrypted v2 keyfiles, raw `NusaTxV1` transfers, hybrid PQ signing flags, and `v2` `x-nusa-chain-id` signed module requests.
* **Bridge Relayer ([`bridge-relayer/relayer.mjs`](bridge-relayer/relayer.mjs), [`bridge-relayer/README.md`](bridge-relayer/README.md)):** Zero-dependency Node.js one-way EVM→Zarax deposit watcher and committee-signed checkpoint submitter (`DRY_RUN=true` by default; no withdraw path).
* **Validator Kit ([`validator-kit/`](validator-kit/README.md)):** Standalone `docker-compose.validator.yml` and `init-validator.sh` key generator for external node operators.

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
POSTGRES_DB=nusa_chain
GRAFANA_ADMIN_USER=admin
GRAFANA_ADMIN_PASSWORD=<strong-grafana-password>

# Bare IP only (the node parses RPC_BIND as an IP address).
# Inside the container 0.0.0.0 is correct: compose publishes the
# port on 127.0.0.1 only, so the RPC stays loopback-only on the host.
RPC_BIND=0.0.0.0
RPC_API_KEY=<strong-random-api-key>
L3_API_KEY=<openssl rand -hex 32>
GO_EVENT_TOKEN=<openssl rand -hex 32>
# Required on mainnet (the compose default): Ed25519 admin PUBLIC
# key (64 hex) for upgrade proposals; the node refuses to start in
# production without it. For a purely local dev stack instead set
# NUSA_NETWORK=dev and leave this empty.
NUSA_UPGRADE_ADMIN_PUBKEY=<64 hex chars>
NUSA_SNAPSHOT_MAC_KEY=<openssl rand -hex 32>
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
| `nusa-go-sidecar` | `nusa-go-sidecar` | `127.0.0.1:8081` | Go module-registry sidecar fed by node block/tx events (`GO_EVENT_URL`, token-required) |
| `grafana` | `nusa-grafana` | `127.0.0.1:3001` | Monitoring dashboard, provisioned from `monitoring/grafana/` (`admin` / `GRAFANA_ADMIN_PASSWORD`) |

Quick health verification:

```bash
curl -s http://127.0.0.1:8545/health
curl -s http://127.0.0.1:8090/health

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
| **L1 Core, `NusaTxV1` & Hybrid PQ** | **Implemented** | Ed25519 + optional Dilithium2 PQ on tx v2 / signed module requests only, off by default (`NUSA_REQUIRE_PQ=false`; not consensus/L3/bridge/web wallet), BLAKE3 Bech32 `nusa1...`, enforced `NUSA_CHAIN_ID=1313376900`, parallel `rayon` signature verification, atomic block commits (Postgres legacy or embedded KV/redb since batch 27, per-record keys since batch 28; `NUSA_STORAGE=postgres|rocksdb`, fresh nodes default to KV). |
| **BFT Consensus & Validator Set** | **Implemented, no live network** | Multi-round Tendermint-style BFT (`valid_round`/`polka_votes`), weighted stake quorum, `VoteTracker` equivocation slashing, Top-50 rotation, liveness auto-jail + `/validator/unjail`, PEX, and quorum-certified Fast State-Sync snapshots. Gates 1–2 proven in-process incl. stake-weighted epoch execution (batch 20); multi-machine unproven. Shipped stack is single-node; seeds/validators are placeholders, public RPC not live, public testnet OFF. |
| **L2 Rollup VM (`l2-vm/`)** | **Implemented** | Wasmtime 14.0 fuel-metered execution (`16 MiB` RAM cap, NaN canonicalization), BLAKE3 LRU compiled module cache, namespaced `L2State`, escrow bridge finality checks, and Optimistic cascade-revert fraud proofs. |
| **L3 Agents (`l3-ai/`)** | **Partial** | `nusa_client.py` + `RollupWatchdogAuditor` are the default-stack autonomous agent. `AITradingBot` has a polling loop but is profile-gated and dry-run by default (live trading not enabled). Contract auditor: Solidity NUSA000-016 + WAT NUSA101-113 heuristics. `v2` `x-nusa-chain-id` signing, API-key middleware, monotonic `DRY_RUN=true`. |
| **DeFi Suite (Token, DEX, Lending, ZRAXD, Oracle)** | **Implemented** | Dynamic-decimal tokens with ERC-20-like approve/allowance/transferFrom and ERC-721-like NFT approvals (fungible mint/burn authority pending decision), 256-bit AMM DEX (`ZRAX/USDC` 0.30%, `ZRAXD/USDC` 0.05%, minimum liquidity lock), Lending (normalized shares, reserve factor, fixed-point health bps, partial liquidation + bad-debt ledger, pause allows exit), ZRAXD (`ZRAX` + `USDC` collateral vaults, collateral-backed rebalance, partial liquidation + bad debt), and signed median oracle with >=3-submitter quorum (batch 25). |
| **WASM Contracts + EVM stage-1 core** | **WASM implemented; EVM core tested, not yet wired** | Per-contract host storage (`nusa.storage_*`, capped, trap-rollback); `/wasm/deploy` + `/wasm/execute` replicated module ops, content-addressed ids, registry bound into state hash. EVM direction per Founder (batch 72); `eth_call` honest error until integration. |
| **Committee-Attested Bridge & Relayer** | **Partial, one-way** | Committee Ed25519 attestation of EVM header commitments (`nusa-ext-header:v2`) — not a trustless light client, seeds on one relayer host. EVM→Zarax deposits only; no Solidity vault, no withdraw relayer. Checkpoint age validation, replay protection, daily outflow limits (`USDC`, `USDT`, `WETH`). |
| **GameFi** | **Implemented** | Separate principal/reward staking escrows, accrued rewards with `stake`/`unstake`, tournaments (registered-entrant winners only, prize bounded by pool+escrow), developer/operator-authorized paid NFT mint (Mythic 100 ZRAX) & paid upgrades, and lootboxes requiring commitment+secret (batch 25; GameFi reward rules still pending decision, mint/upgrade escrows locked with no withdrawal path). |
| **Explorer, CLI Wallet & Validator Kit** | **Implemented, not live** | Go explorer indexer + API (`explorer-backend/`, `explorer-frontend/`; not publicly deployed), encrypted v2/PQ CLI wallet (`wallet-app/`), and external node setup kit (`validator-kit/`, placeholder seeds). Public RPC is not live and the public testnet is OFF, so hosted wallet/explorer cannot reach a network yet. |
| **zkVM STARK, `ShieldedPool`, Private Contracts & ZK Rollup** | **Gated OFF by default** | Real Winterfell 0.13 STARK prover/verifier (`src/rpc/zkvm_real.rs`), `ShieldedPool` (`src/rpc/privacy.rs`), private contracts, and ZK-rollup proofs are all disabled by default; enable explicitly via `NUSA_ENABLE_EXPERIMENTAL_ZK=true` for local testing only. Batch 24: shielded/private-contract authorization is bound by a BLAKE3 hash commitment + Ed25519 auth signature per record (the algebraic leaf alone was forgeable); v2 withdraw is linkable to its deposit record — **not** Tornado-style unlinkable privacy. WASM bytecode commitment is a BLAKE3 hash, **not KZG** (public-seed KZG removed). Go sidecar has no PQ signature scheme (Ed25519 + Kyber512 KEM only). |

### Throughput & Benchmarks

* **Measured finalized throughput** (concurrency 200, shared VM, Dec 2026): ~**149 TPS** 3-validator native transfers, ~**106 TPS** 3-validator module ops, ~**471 TPS** single-node module ops. These are the only end-to-end (consensus + Postgres + finality) numbers measured so far; expect them to move with hardware and tuning, and re-measure before quoting.
* **In-memory pipeline micro-benchmark (`cargo run --release --bin tps_bench`):** ~**50,000 TPS** for `2,500`-tx Ed25519 batches and ~**21,200 TPS** for Hybrid PQ batches. This measures signature-verification/execution pipeline speed in memory only — it is **not** chain throughput and must never be quoted as production TPS.

---

## Documentation

* [`ROADMAP-IMPLEMENTASI-20DES.md`](ROADMAP-IMPLEMENTASI-20DES.md) — current honest state, remaining work, and publication gates. [`TOKENOMICS.md`](TOKENOMICS.md) — 19,000,000 ZRAX hard cap and design allocation (vesting/allocation pending decision). [`docs/WHITEPAPER.md`](docs/WHITEPAPER.md) is a superseded historical draft — do not quote it as current state.
* [`CHANGES-FOUNDATION.md`](CHANGES-FOUNDATION.md), [`CHANGES-PHASE2.md`](CHANGES-PHASE2.md), [`CHANGES-PHASE3.md`](CHANGES-PHASE3.md), [`CHANGES-PHASE4.md`](CHANGES-PHASE4.md), [`CHANGES-PHASE5.md`](CHANGES-PHASE5.md), [`CHANGES-PHASE6.md`](CHANGES-PHASE6.md) — phase-by-phase engineering records.
* [`validator-kit/README.md`](validator-kit/README.md) — external validator setup, sentry architecture, fast state-sync, and unjail guide.
* [`bridge-relayer/README.md`](bridge-relayer/README.md) — one-way committee-attested bridge relayer configuration and operation.
* [`wallet-app/README.md`](wallet-app/README.md) — CLI wallet usage, keyfile v2 encryption, Hybrid PQ signing, and BIP39 recovery.
* [`explorer-backend/README.md`](explorer-backend/README.md) — Go explorer API and endpoints.

## License

MIT — see [`LICENSE`](LICENSE).
