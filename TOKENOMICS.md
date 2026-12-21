# 💰 NUSA CHAIN - TOKENOMICS

> **Status note (21 Dec 2026):** The figures below are design constants, not a live network. The hard cap is **decided: 19,000,000 NUSA** (Zahran, 21 Dec 2026; the floated 5,000,000 cap and 1,000,000 Satoshi-wallet burn were not adopted), enforced in code as `MAX_SUPPLY = 19_000_000 * 10^12` base units on every native mint path (genesis, BFT block reward, PoW miner, faucet) via the gate-4 supply invariant `total_minted <= MAX_SUPPLY`. Allocation/vesting below remain design figures pending final decisions. The dev-fund address below is a placeholder, there is **no 3-of-5 multisig** and no enforced vesting lock yet, and UBI identity verification via WorldID/Gitcoin Passport is **not integrated** and the provider choice is **pending Zahran's decision** (batch 23: operator verification is required by default — `UBI_REQUIRE_OPERATOR_VERIFY` defaults true and a self-supplied `proof_id` never self-verifies; sybil resistance depends on the operator registry until a provider is integrated). See `README.md` and the project roadmap (`ROADMAP-IMPLEMENTASI-20DES.md`) for current state.

## 📊 Token Supply Overview

### Maximum Supply
- **Total Max Supply:** 19,000,000 NUSA
- **Pre-mine (Development Fund):** 950,000 NUSA (5%)
- **Mineable Supply:** 18,050,000 NUSA (95%)
  - **Direct Mining Rewards:** 17,688,100 NUSA (98% to miners)
  - **UBI Pool Funding:** 361,900 NUSA (2% mining tax, accumulated over 30 years)

### Sustainable UBI Model
- **No UBI Pre-allocation:** 0 NUSA (funded dynamically!)
- **UBI Funding Sources:**
  - 2% of all mining rewards
  - 30% of transaction fees
  - Smart contract deployment fees (1%)
- **UBI Distribution:** 5 NUSA/verified person/day
- **Verification:** WorldID or Gitcoin Passport (**planned, not integrated yet**, provider decision pending — currently operator verification required by default, batch 23)

---

## 🎯 Token Distribution

| Allocation | Amount | Percentage | Notes |
|------------|--------|------------|-------|
| **Mining Rewards (Direct)** | 17,688,100 NUSA | 93.1% | Goes directly to miners |
| **UBI Pool (Mining Tax)** | 361,900 NUSA | 1.9% | 2% of mining rewards, accumulated over time |
| **Development Fund** | 950,000 NUSA | 5.0% | Pre-allocated for core development |
| **Total** | 19,000,000 NUSA | 100% | |

### 🌍 Sustainable UBI System

**Revolutionary Design:** UBI without pre-allocation!

#### Funding Sources (Income to UBI Pool)
1. **Mining Tax:** 2% of every block reward
   - Example: 50 NUSA block → 1 NUSA to UBI pool, 49 NUSA to miner
   
2. **Transaction Fees:** 30% of gas fees
   - Example: 0.01 NUSA tx fee → 0.003 NUSA to UBI pool
   
3. **Smart Contract Tax:** 1% of deployment fees
   - Example: 10 NUSA deploy fee → 0.1 NUSA to UBI pool
   
4. **Future:** Staking yields, DeFi protocol revenue

#### Distribution (Expense from UBI Pool)
- **Amount:** 5 NUSA per verified person per day
- **Verification:** WorldID or Gitcoin Passport (**planned, not integrated yet**)
- **Frequency:** Daily claims
- **Limit:** One claim per 24 hours
- **Sybil Protection:** Planned biometric verification (not integrated); today operator verification is required by default (batch 23) and an invented `proof_id` cannot self-verify

#### Economic Sustainability

**Phase 1: Accumulation (Year 1-5)**
```
Daily Income:
- Mining tax: 720 blocks × 50 NUSA × 2% = 720 NUSA/day
- Transaction fees (estimated): 30 NUSA/day
- Total: ~750 NUSA/day

Daily Expense:
- 100 verified users × 5 NUSA = 500 NUSA/day

Net: +250 NUSA/day surplus → Pool grows to 456,250 NUSA in 5 years
```

**Phase 2: Growth (Year 5-10)**
```
Daily Income:
- Mining tax decreases (halving effect): ~500 NUSA/day
- Transaction fees increase (adoption): ~200 NUSA/day
- Total: ~700 NUSA/day

Daily Expense:
- 500 verified users × 5 NUSA = 2,500 NUSA/day

Net: -1,800 NUSA/day deficit → Covered by accumulated reserves
```

**Phase 3: Equilibrium (Year 10+)**
```
Daily Income:
- Mining tax: ~200 NUSA/day (multiple halvings)
- Transaction fees: ~3,000 NUSA/day (mass adoption)
- DeFi revenue: ~500 NUSA/day
- Total: ~3,700 NUSA/day

Daily Expense:
- 10,000 verified users × 5 NUSA = 50,000 NUSA/day

Net: Variable - balanced by governance adjustments
```

**Key Insight:** UBI pool is self-sustaining! As mining rewards decrease, transaction fee revenue increases with adoption.

---

## 💎 Development Fund (5% = 950K NUSA)

### Purpose
The 950K NUSA development fund ensures sustainable growth and enables key initiatives:

### Breakdown
- **Core Development:** 40% (380K NUSA)
  - Protocol improvements
  - Security audits
  - Bug bounties
  
- **Marketing & Community:** 30% (285K NUSA)
  - Social media campaigns
  - Influencer partnerships
  - Community rewards
  
- **Exchange Listings:** 20% (190K NUSA)
  - CEX listing fees (Binance, Coinbase, etc.)
  - Liquidity provision
  
- **Partnerships:** 10% (95K NUSA)
  - Strategic collaborations
  - Integration incentives

### Vesting Schedule (planned — no lock enforced in code yet)
- **Unlock:** 10% immediately (95K NUSA)
- **Monthly:** 5% per month over 18 months
- **Transparency:** All transactions publicly visible on-chain once a network is live; the `system:dev-fund` balance is accounting only today, with no transfer lock enforcing this schedule

### Dev Fund Address (placeholder — not a real, controlled address)
```
0xDEV_FUND_000000000000000000000000000000
```

**Balance Verification:**
```bash
curl http://localhost:8545/balance/0xDEV_FUND_000000000000000000000000000000
```

---

## ⛏️ Mining Rewards (95% = 18.05M NUSA)

### Block Rewards
- **Initial Reward:** 50 NUSA per block
- **Block Time:** 2 minutes
- **Blocks per Day:** 720
- **Daily Emission:** 36,000 NUSA initially

### Halving Schedule
| Block Range | Reward | Duration | Emission |
|-------------|--------|----------|----------|
| 1 - 190,000 | 50 NUSA | ~6.5 months | 9.5M NUSA |
| 190,001 - 380,000 | 25 NUSA | ~6.5 months | 4.75M NUSA |
| 380,001 - 570,000 | 12.5 NUSA | ~6.5 months | 2.375M NUSA |
| 570,001 - 760,000 | 6.25 NUSA | ~6.5 months | 1.1875M NUSA |
| ... | ... | ... | ... |
| Final | 0 NUSA | ~30 years | 18.05M NUSA |

### Mining Profitability Example
**Scenario:** You have 1% of network hashrate

- **Blocks/Day:** 720
- **Your Blocks:** ~7 blocks/day (1% of 720)
- **Daily Reward:** ~350 NUSA/day
- **Monthly Reward:** ~10,500 NUSA/month

**At Different Prices (purely hypothetical arithmetic — NUSA has no market, no price, and no listing; do not quote as earnings):**
| NUSA Price | Daily Earnings | Monthly Earnings | Annual Earnings |
|------------|----------------|------------------|-----------------|
| $0.10 | $35 | $1,050 | $12,600 |
| $1.00 | $350 | $10,500 | $126,000 |
| $10.00 | $3,500 | $105,000 | $1,260,000 |

---

## 🔥 Token Burn Mechanism (Future)

### Phase 2 - Deflationary Model
After 50% of supply is mined (~10M NUSA):

- **Transaction Fee Burn:** 50% of all transaction fees burned
- **Smart Contract Burns:** Optional burn in dApps
- **Buyback & Burn:** From protocol revenue

**Goal:** Reduce circulating supply over time, increasing scarcity

---

## 💱 Liquidity & Market Making

### Initial Liquidity (planned only — none exists)
- **Source:** Development fund allocation (design figure, pending decision)
- **Pairs:** NUSA/USDT, NUSA/ETH (aspirational; no pool exists on any DEX)
- **DEX:** Uniswap, PancakeSwap (cross-chain) — not deployed, no listing

### Market Making (planned only — none exists)
- **Reserved:** 100K NUSA from dev fund (design figure)
- **Purpose:** Maintain healthy order books, if/when a market exists
- **Duration:** First 12 months after any future launch

---

## 📈 Long-Term Sustainability

### After Mining Ends (~30 years)
When all 19M NUSA are mined:

- **Validator Rewards:** Transaction fees only
- **Fee Structure:** Dynamic based on network usage
- **Minimum Fee:** 0.001 NUSA per transaction
- **Expected Revenue:** Unknown. Measured finalized throughput is ~149 TPS (3-validator native transfers, concurrency 200, Dec 2026); the ~50,000 TPS figure is an in-memory pipeline micro-benchmark, not chain throughput (see `README.md`)

### Economic Security
- **High Value:** Scarcity drives price appreciation
- **Network Effects:** More users = more fees
- **Staking Rewards:** From transaction fee pool

---

## 🎯 Fair Launch Comparison

| Aspect | NUSA Chain | Bitcoin | Ethereum | Solana |
|--------|-----------|---------|----------|--------|
| **Pre-mine** | 5% (dev fund) | 0% | ~72% | ~48% |
| **Initial Distribution** | Mining (95%) | Mining (100%) | Presale | Presale |
| **Max Supply** | 19M fixed hard cap (decided 21 Dec 2026, enforced on all native mint paths) | 21M fixed | Unlimited | Inflationary |
| **Halving** | Every 190K blocks | Every 210K blocks | None | None |
| **Fair Launch (design intent, not live)** | 95% mineable by design; no launch has happened | ✅ 100% mineable | ❌ Presale | ❌ Presale |

**NUSA Chain = More fair than ETH/SOL, more reasonable than BTC (0% pre-mine is hard for solo dev)**

---

## 🔐 Transparency Commitments

### Public Accountability
1. **Dev Fund Transactions:** All visible on explorer
2. **Monthly Reports:** Published on GitHub
3. **Community Vote:** Major spending requires approval
4. **Multi-sig Wallet:** 3-of-5 signatures for dev fund (**planned, does not exist yet**)

### Real-Time Monitoring
```bash
# Check dev fund balance
curl http://localhost:8545/balance/0xDEV_FUND_000000000000000000000000000000

# Check total supply
curl http://localhost:8545/supply

# Check circulating supply (total - dev fund locked)
curl http://localhost:8545/circulating-supply
```

---

## 🚀 Roadmap Impact on Tokenomics

No launch dates are set. As of 21 Dec 2026: pre-mainnet, public
testnet OFF, no external audit, no independent validators, no
market or listing. Any fair launch, halving schedule, listing, burn
mechanism, or yield program is gated on a public testnet, external
audit, and explicit decisions (allocation/vesting, miner PoW) — see
`ROADMAP-IMPLEMENTASI-20DES.md`. The dated quarterly plan previously
shown here did not happen and has been removed.

---

## 📞 Contact & Questions

No official Discord/Telegram/email/governance site is established in
this repository — earlier links listed here were placeholders and
have been removed. Use the GitHub repository issues until real
channels exist.

---

**NUSA Chain tokenomics: design constants, pre-mainnet, not live.**
