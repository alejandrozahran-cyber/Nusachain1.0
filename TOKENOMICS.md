# 💰 NUSA CHAIN - TOKENOMICS

> **Status note (22 Dec 2026, batch 66):** Allocation is **LOCKED by Founder Zahran**: cap **19,000,000 NUSA** = dev fund **2,000,000** + Founder **1,000,000** + public emission **16,000,000**, enforced in code (`MAX_SUPPLY`, gate-4 `total_minted <= MAX_SUPPLY` on every native mint path: genesis buckets, BFT block reward, PoW miner, dev faucet). Genesis buckets sit in `system:dev-fund` / `system:founder-vesting`, counted in `total_minted` from genesis, and vest with a **6-month cliff + 24 monthly releases** (fully vested month 30); releases happen only via multisig co-signed `POST /vesting/release` module ops. **No personal address is hardcoded**: signer sets/thresholds/Founder payout address come from env (`NUSA_DEV_FUND_MULTISIG_SIGNERS`, `NUSA_DEV_FUND_MULTISIG_THRESHOLD`, `NUSA_FOUNDER_MULTISIG_SIGNERS`, `NUSA_FOUNDER_MULTISIG_THRESHOLD`, `NUSA_FOUNDER_ADDRESS`; 3-of-5 recommended, production threshold floor 2) and production boot **fails closed** until configured; Founder releases can only pay `NUSA_FOUNDER_ADDRESS`. Extra `GENESIS_ALLOCATIONS` are refused in production (no fourth bucket). UBI provider remains pending Founder decision (operator verification required by default, batch 23). Emission: reward 50 halving every 190,000 blocks, cap truncates era 2, ends height **520,000** (~722 days @120s design / ~72 days @12s code default; final block time pending). 5 NUSA/day UBI remains deficit-bound beyond ~144 claimants/day in era 0 at 120s (see Economic Sustainability). See `README.md` for current state.

## 📊 Token Supply Overview

### Maximum Supply
- **Total Max Supply:** 19,000,000 NUSA
- **Genesis — Development Fund:** 2,000,000 NUSA (10.53%, multisig + vesting)
- **Genesis — Founder:** 1,000,000 NUSA (5.26%, multisig + vesting)
- **Public Emission (block rewards):** 16,000,000 NUSA (84.21%)
  - **Direct Producer Rewards:** 15,680,000 NUSA (98%)
  - **UBI Pool Funding:** 320,000 NUSA (2% mining tax over the whole emission)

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
| **Producer Rewards (Direct)** | 15,680,000 NUSA | 82.5% | BFT proposer / PoW miner |
| **UBI Pool (Mining Tax)** | 320,000 NUSA | 1.7% | 2% of block rewards, accumulated over time |
| **Development Fund** | 2,000,000 NUSA | 10.5% | Genesis, multisig + vesting |
| **Founder** | 1,000,000 NUSA | 5.3% | Genesis, multisig + vesting |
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
| 2 (partial, cap ends height 520,000) | 12.5 | 180 | 36 | 1,800 | 360 |

**Lifetime bound:** total mining-tax funding over the entire
emission is 2% of the 16,000,000 public emission = **320,000 NUSA
= 64,000 person-days at 5 NUSA/day** (e.g. 100 people for 640
days, 1,000 people for 64 days), before any fee income. After
the cap is reached (height 520,000 — see Mining Rewards) mining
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

## 💎 Genesis Buckets: Dev Fund 2M + Founder 1M (batch 66, locked)

### Accounts
- **Dev fund:** internal account `system:dev-fund`, 2,000,000 NUSA at
  genesis **inside** the cap (counted in `total_minted`, not on top).
- **Founder:** internal account `system:founder-vesting`, 1,000,000
  NUSA at genesis inside the cap. No personal wallet address exists
  in code; payout can only go to env-configured `NUSA_FOUNDER_ADDRESS`.
- Purpose split of the dev fund (development / marketing / listings /
  partnerships) is an operational decision for the multisig signers,
  not a code constant — earlier percentage breakdowns were design
  figures and are removed rather than quoted as commitments.

### Vesting (enforced, both buckets)
- **Cliff:** 6 months from genesis timestamp — nothing releasable.
- **Releases:** 24 equal monthly releases (months 7–30), cumulative
  vested = `allocation × releases_elapsed / 24`; fully vested at
  month 30. This is the recorded safe default; changing it before
  genesis is a Founder decision and a coordinated upgrade
  (`config_hash` binds allocation + schedule + multisig config).
- **Enforcement:** the only spend path is the replicated module op
  `POST /vesting/release` `{submitter, bucket, release_id, recipient,
  amount, signatures[]}`. It verifies threshold distinct Ed25519
  co-signatures from the bucket's configured signer set over a
  canonical message binding chain/bucket/release_id/recipient/amount,
  checks amount ≤ vested − already released, rejects spent
  `release_id`s (approval replay guard), and transfers already-counted
  units (never mints). Unconfigured multisig = release impossible
  (fail closed); production boot refuses unconfigured/insufficient
  multisig or missing `NUSA_FOUNDER_ADDRESS`. Threshold default 3
  (3-of-5 recommended), production floor 2.
- **Transparency:** `GET /supply` reports per-bucket allocation,
  balance, vested, released, unlocked (releasable), locked.

```bash
curl http://127.0.0.1:8545/supply   # dev_fund_* / founder_* fields
```

---

## ⛏️ Block Rewards / Public Emission (84.21% = 16M NUSA)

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
| Whole emission (520,000 blocks) | ~722 days (~2.0 years) | ~72 days | ~36 days |

### Halving Schedule (cap truncates era 2)
Reward schedule unchanged (50 NUSA, halving every 190,000 blocks);
with 3,000,000 genesis inside the cap, block rewards mint exactly
the 16,000,000 public-emission bucket and the cap cuts era 2 short.
Emission ends at height **520,000** if genesis buckets + block
rewards are the only mints (dev faucet/genesis allocations are
cap-counted too and refused/forced off in production):

| Block Range | Reward | Era Emission | Cumulative Block Rewards |
|-------------|--------|--------------|--------------------------|
| 1 – 190,000 | 50 NUSA | 9,500,000 | 9,500,000 |
| 190,001 – 380,000 | 25 NUSA | 4,750,000 | 14,250,000 |
| 380,001 – 520,000 (140,000 blocks, then cap) | 12.5 NUSA | 1,750,000 | **16,000,000 = public emission** |
| 520,001 + | 0 (cap reached) | 0 | 16,000,000 |

### Producer Share Example (arithmetic only)
**Scenario:** you produce 1% of blocks in era 0 at the 120s design
rate — 7.2 blocks/day × 49 NUSA net (after 2% UBI tax) ≈
**353 NUSA/day** (~10,600/month). At the 12s code default the
same 1% is ~3,528 NUSA/day but emission ends 10× sooner; total
earnings over the whole emission are bounded by the same
15,680,000 NUSA producer share. NUSA has no market, price, or
listing — any fiat figure would be invented, so none is quoted.

---

## 🔥 Token Burn Mechanism (implemented fee split)

In code (`split_tx_fee`): before 9,500,000 NUSA minted, tx fees
split 70% producer / 30% UBI pool / 0% burn; at/after
9,500,000 minted (50% of cap — reached during era 1, since the
genesis buckets count toward minted), fees split **20% producer / 30%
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

### After Emission Ends (height 520,000 — ~2.0 years @120s, ~72 days @12s)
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
| **Pre-mine** | 15.8% (dev 2M + Founder 1M, vesting+multisig) | 0% | ~72% | ~48% |
| **Initial Distribution** | Block rewards (84.2%) | Mining (100%) | Presale | Presale |
| **Max Supply** | 19M fixed hard cap (decided 21 Dec 2026, enforced on all native mint paths) | 21M fixed | Unlimited | Inflationary |
| **Halving** | Every 190K blocks | Every 210K blocks | None | None |
| **Fair Launch (design intent, not live)** | 84.2% public emission by design; no launch has happened | ✅ 100% mineable | ❌ Presale | ❌ Presale |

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
