# Changelog

All notable changes to NUSA Chain. 

## [Unreleased]

### Batch 72 (22 Dec 2026) — see CHANGES-BATCH72-22DES.md
- Dynamic UBI equal daily split: amount fixed at first claim of UTC day as min(5, pool/verified) NUSA, floor 0.01, operator-manual verification default, scheme bound into config hash, restore invariants updated. EVM direction (Founder correction, not WASM-only): stage-1 bytecode interpreter core `src/vm/evm.rs` (256-bit stack, memory, storage trait, gas metering, jump validation) tested with hand-assembled bytecode, NOT yet wired into consensus/state/eth_call (honest errors remain); WASM keeps running. Min validator stake 1,000 NUSA recorded default/production floor. 801 passed / 0 failed / 15 ignored

### Batch 71 (22 Dec 2026) — see CHANGES-BATCH71-22DES.md
- BFT only: PoW miner disabled fail-closed by Founder decision (`MINING_MODE`/`MINING_POOL_ENABLED` refuse startup in every environment; miner/pool reward entry points refuse, crafted ops cannot mint; RPC mining mode hard-off; dev faucet forced off in production/mainnet/testnet; miner code retained as documented history). Emission retune option A: reward 5 NUSA, halving every 1,600,000 blocks, canonical 12s block time (production floor 12s); era 0 = 8M, schedule totals exactly 16,000,000 to the base unit (floored-cumulative era emission + 24-unit final sweep at height 100,800,000), cap never truncates a scheduled reward; 98/2 reward split and fee splits unchanged; emission scheme bound into config hash. TOKENOMICS/README/WHITEPAPER/MINING banners/.env/validator-kit/explorer synced. 787 passed / 0 failed / 15 ignored (miner tests 9 -> 6, refusal tests replace mining-works tests); explorer 12/12

### Batch 70 (22 Dec 2026) — see CHANGES-BATCH70-22DES.md
- Rollup restore escrow coverage (`restore_checked` on boot + rollback/state-sync: recorded deposits <= actual L1 escrow) and L2-balances == recorded-deposits equality; completes the escrow-vs-ledger restore sweep. 790 passed / 0 failed / 15 ignored

### Batch 69 (22 Dec 2026) — see CHANGES-BATCH69-22DES.md
- UBI state consistency invariants at load (proof binding to identity, known provider, exact claim totals) and WASM registry restore rejecting bytecode swapped under a content-addressed contract id (legacy counter ids still restore). 789 passed / 0 failed / 15 ignored

### Batch 68 (22 Dec 2026) — see CHANGES-BATCH68-22DES.md
- Shielded escrow-vs-ledger coverage at restore (unspent-note obligation <= `system:shielded-pool` balance on boot + rollback/state-sync paths; nullifiers>leaves and denomination>cap rejected), oracle restore invariants (asset alias collision, oracle key/timestamp validation, deviation evidence_id hash binding + dedupe, pending key/entry binding, size caps), private-contract blob/registry/nullifier caps. 785 passed / 0 failed / 15 ignored

### Batch 67 (22 Dec 2026) — see CHANGES-BATCH67-22DES.md
- GameFi escrow-vs-ledger coverage at restore (async restore, phantom rejected before live state touched): staking principal escrow >= total_staked == sum of stakers, active tournament escrow >= entry_fee × entrants, unclaimed lootbox pool >= sum price_paid, completed-tournament winner/rank/prize invariants, pending-lootbox key/commitment/reveal invariants, unsold listing seller-owns-NFT; reward-escrow pending_rewards and mint/upgrade/rewards sinks documented as non-derivable coverage. 782 passed / 0 failed / 15 ignored

### Batch 66 (22 Dec 2026) — see CHANGES-BATCH66-22DES.md
- Allocation LOCKED by Founder Zahran and implemented: cap 19,000,000 = dev fund 2,000,000 + Founder 1,000,000 + public emission 16,000,000 (dev 950k superseded); genesis buckets in `system:dev-fund`/`system:founder-vesting` counted in `total_minted`, 6-month cliff + 24 monthly vesting releases enforced, only spend path is multisig co-signed replicated `POST /vesting/release` (threshold distinct Ed25519, release_id replay guard, transfer not mint); signer sets/thresholds/Founder address from env only (no hardcoded personal address), production boot fails closed unconfigured, Founder payout only to `NUSA_FOUNDER_ADDRESS`, extra genesis allocations refused in production, allocation+schedule+multisig bound into config hash, pre-batch-66 tokenomics snapshots fail closed on load; reward schedule unchanged, cap truncates era 2 so emission ends height 520,000 (98/2 = 15,680,000/320,000); TOKENOMICS/README/explorer/compose/env templates synced. 781 passed / 0 failed / 15 ignored

### Batch 65 (22 Dec 2026) — see CHANGES-BATCH65-22DES.md
- DEX/marketplace escrow-vs-ledger coverage at restore (completing batches 59+64): pool reserves per leg must not exceed the `system:dex:{pool_id}` escrow balance (native or token; locked minimum liquidity and LP positions are claims on the reserves, exact check, no rounding tolerance), alias token pairs (`TOK` vs `0xTOKEN_TOK`) rejected, active auction highest bids must not exceed `system:marketplace:escrow` (listings escrow nothing; royalty/fee are carved out of the winning bid), zero-start active auctions rejected; phantom snapshots fail closed before live state is touched. README/CHANGELOG test counts synced (777 passed / 0 failed / 15 ignored); remote CI observed via public Actions page, not claimed green while in progress

### Batch 64 (22 Dec 2026) — see CHANGES-BATCH64-22DES.md
- Bridge/stablecoin/token/lending restore invariants incl. escrow-vs-ledger checks (phantom locked/minted/collateral/supply rejected at restore), token address/symbol binding and reserved-token allowance guards, stablecoin bad-debt persistence, explicit validity-proof size cap (512 KiB) on submit and stored-proof restore paths

### Batch 63 (22 Dec 2026) — see CHANGES-BATCH63-22DES.md
- Safe rollup history retention, default OFF, config-hash bound: only aged irreversible batch prefixes prune, anchors/pending kept, pruned ids answer 410, restore never prunes

### Batch 62 (22 Dec 2026) — see CHANGES-BATCH62-22DES.md
- Compose static verification (`scripts/verify_compose_static.py`, stdlib-only, new CI job `compose-static`): fixed mainnet stack never booting (compose dropped `NUSA_UPGRADE_ADMIN_PUBKEY`/`VALIDATORS`/snapshot-MAC/genesis/operator/oracle vars), VPS env template missing required `GO_EVENT_TOKEN`, unpinned Prometheus/Grafana/Alpine images, `.env` leak into l1-core/l3-ai images (no `.dockerignore`), root containers in sidecar/L3, trading-bot empty-default secrets, stale `EXPOSE 8546`, README `RPC_BIND` format that silently dead-ends the published port, and DOCKER_QUICKSTART drift. Live Docker build/up still unverified (no Docker on dev VM); remote CI for batch 61 observed in-progress via public Actions page, not claimed green

### Batch 61 (22 Dec 2026) — see CHANGES-BATCH61-22DES.md
- True websocket tip stream `GET /events/ws` for explorer live updates (minimal RFC 6455 in `src/rpc/websocket.rs`, upgrade intercepted in the hyper layer before body-collect; session/frame caps, ping/idle/write timeouts, API-key gate when `RPC_API_KEY` is configured, origin allowlist when `RPC_CORS_ORIGINS` is configured). Batch-46 long-poll `/events/poll` kept as fallback; explorer uses websocket first with bounded reconnect backoff

### Batches 47–60 (22 Dec 2026) — see CHANGES-BATCH*.md
- Hard caps on RPC resource and replicated env parameters bound into the config hash (47–48, 50), L3 dry-run unsigned/redacted + web/CLI wallet guards (49), bridge-relayer multi-header continuity and atomic restart state (51), rollup empty-batch/pending/data caps + withdraw_log fraud-revert replay (52), WASM caller_len/caller_read threaded signer and strict params decode (53), DEX slippage guards (min_shares/min_amounts), 256-bit LP transfer math and position merge (54), marketplace cancel listing/auction with escrow refund and auction duration bounds (55), GameFi restore key/id invariants (56), lending interest on chain time with deterministic accrual clock (57), explorer history pagination (58), DEX/marketplace restore invariants (59), Postgres Merkle root dirty-tracking SQL triggers with fail-closed full-scan fallback (60; live Postgres path not yet verified on a deployment host)
- Honest state unchanged: public testnet OFF, no external audit yet, gates 1–2 in-process only, measured finalized TPS ~149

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
