# 💰 NUSA CHAIN - TOKENOMICS

> **Status note (21 Dec 2026):** The figures below are design constants, not a live network. The hard cap is **decided: 19,000,000 NUSA** (Zahran, 21 Dec 2026; the floated 5,000,000 cap and 1,000,000 Satoshi-wallet burn were not adopted), enforced in code as `MAX_SUPPLY = 19_000_000 * 10^12` base units on every native mint path (genesis, BFT block reward, PoW miner, faucet) via the gate-4 supply invariant `total_minted <= MAX_SUPPLY`. Allocation/vesting below remain design figures pending final decisions. The dev fund is the internal `system:dev-fund` account (no external wallet), there is **no 3-of-5 multisig** and no enforced vesting lock yet, and UBI identity verification via WorldID/Gitcoin Passport is **not integrated** and the provider choice is **pending Zahran's decision** (batch 23: operator verification is required by default — `UBI_REQUIRE_OPERATOR_VERIFY` defaults true and a self-supplied `proof_id` never self-verifies; sybil resistance depends on the operator registry until a provider is integrated). Batch 26 corrected this file's arithmetic: 98/2 split is 17,689,000/361,000 (was off by 900), one era is ~264 days at the 120s design block time (~26.4 days at the 12s code default — final block time pending decision), emission ends at height 836,000 (~3.2 years @120s / ~116 days @12s, not ~30 years), and 5 NUSA/day UBI is deficit-bound beyond ~144 claimants/day in era 0 at 120s (see Economic Sustainability). See `README.md` and the project roadmap (`ROADMAP-IMPLEMENTASI-20DES.md`) for current state.

## 📊 Token Supply Overview

### Maximum Supply
- **Total Max Supply:** 19,000,000 NUSA
- **Pre-mine (Development Fund):** 950,000 NUSA (5%)
- **Mineable Supply:** 18,050,000 NUSA (95%)
  - **Direct Mining Rewards:** 17,689,000 NUSA (98% to miners)
  - **UBI Pool Funding:** 361,000 NUSA (2% mining tax, accumulated over the whole emission — see the corrected timeline below; it is NOT 30 years)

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
| **Mining Rewards (Direct)** | 17,689,000 NUSA | 93.1% | Goes directly to miners |
| **UBI Pool (Mining Tax)** | 361,000 NUSA | 1.9% | 2% of mining rewards, accumulated over time |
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

#### Economic Sustainability (corrected batch 26 — read this before quoting UBI)

The previous version of this section claimed a 5-year accumulation
phase and a self-balancing equilibrium. **That arithmetic was
wrong** (it held era-0 income flat for 5 years and called a
46,300 NUSA/day deficit "balanced by governance"). The honest
numbers, from the code constants (50 NUSA/block era 0, halving
every 190,000 blocks, 2% to `system:ubi-pool`, claim 5 NUSA/day):

**Mining-tax income per era** (the only UBI income that is
guaranteed by the emission schedule; fee income depends on real
usage that does not exist yet):

| Era | Reward | UBI tax/day @120s design (720 blk/day) | People/day it covers @5 NUSA | UBI tax/day @12s default min (7,200 blk/day) | People/day |
|-----|--------|----------------------------------------|------------------------------|----------------------------------------------|------------|
| 0 (1–190,000) | 50 | 720 | 144 | 7,200 | 1,440 |
| 1 | 25 | 360 | 72 | 3,600 | 720 |
| 2 | 12.5 | 180 | 36 | 1,800 | 360 |
| 3 | 6.25 | 90 | 18 | 900 | 180 |
| 4 (partial, cap) | 3.125 | 45 | 9 | 450 | 90 |

**Lifetime bound:** total mining-tax funding over the entire
emission is 2% of the 18,050,000 mineable supply = **361,000 NUSA
= 72,200 person-days at 5 NUSA/day** (e.g. 100 people for 722
days, 1,000 people for 72 days), before any fee income. After
the cap is reached (height 836,000 — see Mining Rewards) mining
tax income is **zero forever**; only the 30% tx-fee share and 1%
deploy-fee share remain, and both are transfers from users, not
new supply.

**Deficit honesty:** at the 120s design block time, era-0 mining
tax alone covers at most 144 claimants/day; 500 claimants
(2,500/day) is already a **−1,780/day deficit in era 0**, and
10,000 claimants (50,000/day) exceeds even era-0 income by
~49,280/day. Fee income would have to be enormous and sustained
to close that (at a hypothetical 0.01 NUSA average fee, covering
a 49,280/day gap from the 30% share needs ~16.4M tx/day ≈
190 TPS sustained — above the measured ~149 finalized TPS).
Governance lowering the claim amount or pausing claims is a
policy lever, not "equilibrium": **as parameterised, 5 NUSA/day
UBI is a small, time-limited distribution (hundreds of people,
funded mainly during emission), not a perpetual mass UBI.**
Sustainable claimant count = (daily pool income) / 5, and any
launch plan must state which lever (claim amount, claimant cap,
fee income, external funding) closes the gap. UBI amount/provider
remain pending Zahran decisions; claims also fail closed when
the pool cannot pay (never overdrawn).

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

### Vesting Schedule (reporting only — no transfer lock enforced)
- **Unlock:** 10% immediately (95,000 NUSA)
- **Monthly:** 5% per month (47,500 NUSA) over 18 months; 95,000 + 18 × 47,500 = 950,000 ✓
- **Transparency:** `dev_fund_vesting()` in `src/core/state.rs` only *reports*
  unlocked/locked amounts in `GET /supply`; there is no code path that
  spends from `system:dev-fund` and no lock enforcing this schedule on a
  transfer. Allocation/vesting enforcement is a pending decision.

### Dev Fund Account
The dev fund is the internal account `system:dev-fund`, credited
950,000 NUSA at genesis **inside** the 19M cap (it is counted in
`total_minted`, not minted on top). There is no external dev-fund
wallet address and no multisig yet.

**Balance Verification (local node):**
```bash
curl http://127.0.0.1:8545/supply   # dev_fund_balance / unlocked / locked
```

---

## ⛏️ Block Rewards / Mining (95% = 18.05M NUSA)

### Block Rewards
- **Initial Reward:** 50 NUSA per block, split 98% block producer
  (BFT proposer, or PoW miner in mining mode) / 2% `system:ubi-pool`
- **Halving era:** every **190,000 blocks** (heights 1–190,000 pay
  50; 190,001 pays 25; canonical `block_reward_for_height`, batch
  26 also fixed the PoW miner halving one block early)
- **Block time — design vs code (decision pending):** TOKENOMICS
  was designed around **120s/block**, but the consensus minimum
  block time in code defaults to **12s** (`NUSA_MIN_BLOCK_TIME_SECS`,
  production floor 6s, batch 22). Emission *per block* is identical;
  emission *per day* differs 10×. Final block time is Zahran's
  decision and must be set (config-hash bound) before genesis.

| | @120s design | @12s code default | @6s production floor |
|---|---|---|---|
| Blocks/day (max) | 720 | 7,200 | 14,400 |
| Era-0 emission/day | 36,000 NUSA | 360,000 NUSA | 720,000 NUSA |
| One era (190,000 blocks) | ~264 days (~8.7 months) | ~26.4 days | ~13.2 days |
| Whole emission (836,000 blocks) | ~1,161 days (~3.2 years) | ~116 days | ~58 days |

### Halving Schedule (cap truncates era 4)
The uncapped geometric series 50 × 190,000 × (1 + ½ + ¼ + …)
approaches 19,000,000 — but the 950,000 dev fund already sits
inside the cap, so block rewards can mint only 18,050,000 and
the cap cuts era 4 short. **Emission is not ~30 years** (the old
figure in this file); it ends at height **836,000** if dev
genesis + block rewards are the only mints (faucet/genesis
allocations, also cap-counted, end it sooner):

| Block Range | Reward | Era Emission | Cumulative Block Rewards |
|-------------|--------|--------------|--------------------------|
| 1 – 190,000 | 50 NUSA | 9,500,000 | 9,500,000 |
| 190,001 – 380,000 | 25 NUSA | 4,750,000 | 14,250,000 |
| 380,001 – 570,000 | 12.5 NUSA | 2,375,000 | 16,625,000 |
| 570,001 – 760,000 | 6.25 NUSA | 1,187,500 | 17,812,500 |
| 760,001 – 836,000 (76,000 blocks, then cap) | 3.125 NUSA | 237,500 | **18,050,000 = cap − dev fund** |
| 836,001 + | 0 (cap reached) | 0 | 18,050,000 |

### Producer Share Example (arithmetic only)
**Scenario:** you produce 1% of blocks in era 0 at the 120s design
rate — 7.2 blocks/day × 49 NUSA net (after 2% UBI tax) ≈
**353 NUSA/day** (~10,600/month). At the 12s code default the
same 1% is ~3,528 NUSA/day but emission ends 10× sooner; total
earnings over the whole emission are bounded by the same
17,689,000 NUSA producer share. NUSA has no market, price, or
listing — any fiat figure would be invented, so none is quoted.

---

## 🔥 Token Burn Mechanism (implemented fee split)

In code (`split_tx_fee`): before 9,500,000 NUSA minted, tx fees
split 70% producer / 30% UBI pool / 0% burn; at/after
9,500,000 minted (50% of cap — reached during era 1, since the
dev fund counts toward minted), fees split **20% producer / 30%
UBI pool / 50% burned**. Burned fees reduce circulating supply
but do not reopen minting headroom (`total_minted` never
decreases). No buyback-and-burn or dApp burn program exists.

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

### After Emission Ends (height 836,000 — ~3.2 years @120s, ~116 days @12s)
- **Producer Rewards:** transaction fees only (20% share after
  the 50%-minted threshold; 30% UBI pool, 50% burn)
- **Fee Structure:** fixed split above. There is **no dynamic /
  usage-based fee** (explicitly rejected, Dec 2026) and no
  minimum-fee figure is promised here — check the node config
  before quoting one.
- **Expected Revenue:** Unknown. Measured finalized throughput is ~149 TPS (3-validator native transfers, concurrency 200, Dec 2026); the ~50,000 TPS figure is an in-memory pipeline micro-benchmark, not chain throughput (see `README.md`)

### Economic Security
- Scarcity alone does not create value or security; both depend
  on real usage, independent validators, and audit — none of
  which exist yet (pre-mainnet).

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
1. **Dev Fund Transactions:** visible via `GET /supply` on a local node today; explorer visibility once a network/explorer is live
2. **Monthly Reports:** planned, none published yet
3. **Community Vote:** planned governance, not a current control
4. **Multi-sig Wallet:** 3-of-5 signatures for dev fund (**planned, does not exist yet**)

### Real-Time Monitoring
```bash
# Local node only (no public RPC is live):
# Supply summary incl. dev_fund_balance/unlocked/locked, ubi_pool_balance
curl http://127.0.0.1:8545/supply

# Circulating supply (minted - burned - dev locked - UBI pool)
curl http://127.0.0.1:8545/circulating-supply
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
