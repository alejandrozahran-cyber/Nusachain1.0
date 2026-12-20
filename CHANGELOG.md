# Changelog

All notable changes to NUSA Chain. 

## [Unreleased]

### Phase 6 (12 Dec 2026) — see CHANGES-PHASE6.md
- Single-Postgres-transaction atomic block apply (crash-mid-apply proven), zkVM v2 branch/loop/memory (winterfell STARK) + local proving CLI
- Fixed-denomination shielded pool (commitments/nullifiers, unlinkability only, demo-grade hash), stake-weighted BFT quorum + unsuspend
- Oracle v2 multi-asset + deviation slashing, bridge light client (test external chain, not Ethereum), NUSD real TokenRegistry token, lootbox price charged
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
