> **SUPERSEDED (20 Dec 2026, re-checked 21 Dec 2026):** The claims and roadmap dates below do not reflect the current code or schedule and must not be quoted as current state (including PoVC, anti-whale caps/taxes, L1-in-Go, 1 ZRAX = 1 vote, and the 2025 dates — none of that is the current system). Current honest state: pre-mainnet, public testnet OFF, no external audit; hard cap 19,000,000 ZRAX decided 21 Dec 2026 and enforced on all native mint paths; allocation locked batch 66 (dev 2M + Founder 1M + community airdrop 2M vesting/multisig + public emission 14M) and batch 71 disabled the PoW miner fail-closed (BFT validators only, emission 5 ZRAX halving every 1,400,000 blocks @12s, exact 14M total — see TOKENOMICS.md); measured finalized throughput ~149 TPS (3-validator, concurrency 200) — 50K is an in-memory micro-benchmark, not chain TPS; Dilithium2 PQ is off by default and covers tx v2 / signed module requests only; the bridge is committee-attested and one-way (EVM→Zarax), not trustless; publication gates 1–2 are proven in-process only (incl. stake-weighted epoch execution), multi-machine unproven. See `../README.md`, `../TOKENOMICS.md`, and the project roadmap (`../ROADMAP-IMPLEMENTASI-20DES.md`). Kept for history only.

# Zarax Whitepaper v1.0

## Abstract

Zarax adalah blockchain Layer-1 yang dirancang untuk mencegah monopoli ekonomi melalui mekanisme Proof-of-Value-Creation (PoVC) dan sistem anti-whale terintegrasi.

## 1.  Masalah yang Diselesaikan

### 1.1 Monopoli di Blockchain Tradisional
- **Proof-of-Work**: Didominasi mining pools besar
- **Proof-of-Stake**: "Rich get richer"
- **DeFi**: Whale manipulation, unfair distribution

### 1.2 Ketimpangan Ekonomi Digital
- 1% holder menguasai 90%+ supply
- Reward sistem menguntungkan modal besar
- Barrier to entry tinggi

## 2. Solusi: Zarax

### 2.1 Proof-of-Value-Creation (PoVC)

PVC Score = Economic + Knowledge + Community + Innovation

### 2.2 Anti-Whale Mechanisms

- Soft Cap: 100,000 ZRAX per wallet
- Progressive Transaction Tax
- Dynamic Reward Decay

### 2.3 Three-Layer Architecture

- **L1 (Go)**: Core blockchain
- **L2 (Rust)**: Smart contract VM
- **L3 (Python)**: AI scoring

## 3. Tokenomics

- **Total**: 19,000,000 ZRAX (fixed hard cap, decided 21 Dec 2026; enforced in code as `MAX_SUPPLY = 19_000_000 * 10^12` base units on every native mint path)
- **Distribution note**: percentages below are an early draft and do not yet match `TOKENOMICS.md`; final allocation/vesting are still pending decision.
- **Distribution**:
  - 50% Public (PoVC Rewards)
  - 25% Community Development
  - 15% Network Reserve
  - 10% Core Team (4-year vesting)

## 4. Governance

On-chain DAO with 1 ZRAX = 1 vote (capped at 10K votes per wallet)

## 5.  Roadmap

- Q1 2025: Testnet
- Q2 2025: Mainnet Beta
- Q3 2025: Full Launch
- Q4 2025: Cross-chain Bridges

---

**ZRAX 2030: Ekonomi untuk Semua**
