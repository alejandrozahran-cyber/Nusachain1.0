# Changelog

All notable changes to NUSA Chain. 

## [Unreleased]

### Batch 62 (22 Dec 2026) — see CHANGES-BATCH62-22DES.md
- Compose static verification (`scripts/verify_compose_static.py`, stdlib-only, new CI job `compose-static`): fixed mainnet stack never booting (compose dropped `NUSA_UPGRADE_ADMIN_PUBKEY`/`VALIDATORS`/snapshot-MAC/genesis/operator/oracle vars), VPS env template missing required `GO_EVENT_TOKEN`, unpinned Prometheus/Grafana/Alpine images, `.env` leak into l1-core/l3-ai images (no `.dockerignore`), root containers in sidecar/L3, trading-bot empty-default secrets, stale `EXPOSE 8546`, README `RPC_BIND` format that silently dead-ends the published port, and DOCKER_QUICKSTART drift. Live Docker build/up still unverified (no Docker on dev VM); remote CI for batch 61 observed in-progress via public Actions page, not claimed green

### Batch 61 (22 Dec 2026) — see CHANGES-BATCH61-22DES.md
- True websocket tip stream `GET /events/ws` for explorer live updates (minimal RFC 6455 in `src/rpc/websocket.rs`, upgrade intercepted in the hyper layer before body-collect; session/frame caps, ping/idle/write timeouts, API-key gate when `RPC_API_KEY` is configured, origin allowlist when `RPC_CORS_ORIGINS` is configured). Batch-46 long-poll `/events/poll` kept as fallback; explorer uses websocket first with bounded reconnect backoff

### Batches 22–46 (21–22 Dec 2026) — see CHANGES-BATCH*.md
- Consensus config hash binding env parameters (22), supply cap 19M fail-closed on all mint paths + KV per-record keys (27–28), Merkle state root/proofs consensus-committed with scheme/chain/genesis binding (34, snapshot v2), dirty-tracking KV persist, incremental Merkle root + proof cache, copy-on-write sharded in-memory state (35–39), fail-closed corrupt-vs-absent reads and checked height/sequence conversions (40–44), hard caps on security env parameters — peer limits, auth replay window, oracle staleness/deviation, active validators, round timeout (42–43)
- Governance anti-Sybil floors (30), paid marketplace royalties (31), DEX canonical pairs/deadlines/LP transfer (33) and exact integer price impact, quote = swap formula (45), explorer long-poll tip watcher `/events/poll` (46)
- Honest state unchanged: public testnet OFF, no external audit yet, gates 1–2 in-process only, measured finalized TPS ~149 (50k figure is an in-memory micro-benchmark only)

### Batches 10–21 (21 Dec 2026) — see CHANGES-BATCH*.md
- Gates: fraud-proof adversarial tests (batch 10), supply invariant + snapshot MAC + contract registry persistence (11), gates 1–2 in-process harness (12), hard cap decided 19,000,000 NUSA and enforced on all native mint paths, ERC-20-like approve/allowance/transferFrom (14), ERC-721-like NFT approvals (15), WASM host storage (16), collateral-backed stablecoin rebalance (17), WAT contract auditor NUSA101-113 (18), WASM deploy/execute as replicated module ops (19), stake-weighted epoch execution + governance determinism in-process (20), honest-claims + dead-code sweep (21)
- Explorer real indexer + web wallet Add Network (batch 10); public testnet remains OFF, no external audit yet, multi-machine gates unproven

### Phase 6 (12 Dec 2026) — see CHANGES-PHASE6.md
- Single-Postgres-transaction atomic block apply (crash-mid-apply proven), zkVM v2 branch/loop/memory (winterfell STARK) + local proving CLI
- Fixed-denomination shielded pool (commitments/nullifiers, unlinkability only, demo-grade hash), stake-weighted BFT quorum + unsuspend
- Oracle v2 multi-asset + deviation slashing, committee-attested bridge (not a trustless light client; one-way EVM→Nusa, seeds on one relayer host), NUSD real TokenRegistry token, lootbox price charged
- BIP39 mnemonic wallet (private derivation path); PQ wallet not done (FIPS 204 vs pre-standard Dilithium2 incompatibility documented)

### Phase 5 (12 Dec 2026) — see CHANGES-PHASE5.md
- Verified post-execution state commitments voted in BFT; atomic/snapshot-rollback block apply; persisted pending module ops + receipts
- Operator/oracle roles, signed median price oracle, bridge threshold co-signatures, non-native DEX/lending token legs
- Validator staking/rotation/slashing (minimal, equal-weight)
- Real minimal custom zkVM (winterfell STARK, straight-line accumulator ISA, not RISC-V/EVM); privacy endpoints gated 501 (no ZK privacy)
- Encrypted wallet keyfile (scrypt + AES-256-GCM); explorer block tx/op list + address history

### Historical (pre-audit claims, superseded — see README.md; Multi-VM/IPFS/TurboBFT below never existed as claimed, incl. in 0.1.0)

### Added
- 41 revolutionary blockchain features
- Multi-VM support (EVM, WASM, Move, zkVM)
- Interplanetary Execution Layer (IPX)
- MEV protection
- Quantum-resistant cryptography
- Universal Basic Income (UBI)
- Complete DeFi ecosystem
- AI-powered security auditor
- Enterprise features

## [0.1.0] - 2024-12-07

### Added
- Initial release
- Core blockchain implementation
- TurboBFT consensus
