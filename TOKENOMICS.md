# ZaraX — Tokenomics (ZRAX)

> **Status note (batch 66 allocation; community bucket added batch 79, 25 Dec 2026):** Allocation is **LOCKED by Founder Zahran**: cap **19,000,000 ZRAX** = dev fund **2,000,000** + Founder **1,000,000** + community airdrop **2,000,000** + public emission **14,000,000**, enforced in code (`MAX_SUPPLY`, gate-4 `total_minted <= MAX_SUPPLY` on every native mint path: genesis buckets, BFT validator block reward — the ONLY production emission path — and the dev-only faucet, forced off in production/mainnet/testnet). Genesis buckets sit in `system:dev-fund` / `system:founder-vesting` / `system:community-airdrop`, counted in `total_minted` from genesis, and vest with a **6-month cliff + 24 monthly releases** (fully vested month 30); releases happen only via multisig co-signed `POST /vesting/release` module ops. **No personal address is hardcoded**: signer sets/thresholds/Founder payout address come from env (`NUSA_DEV_FUND_MULTISIG_SIGNERS`, `NUSA_DEV_FUND_MULTISIG_THRESHOLD`, `NUSA_FOUNDER_MULTISIG_SIGNERS`, `NUSA_FOUNDER_MULTISIG_THRESHOLD`, `NUSA_COMMUNITY_MULTISIG_SIGNERS`, `NUSA_COMMUNITY_MULTISIG_THRESHOLD`, `NUSA_FOUNDER_ADDRESS`; 3-of-5 recommended, production threshold floor 2) and production boot **fails closed** until configured; Founder releases can only pay `NUSA_FOUNDER_ADDRESS`. Extra `GENESIS_ALLOCATIONS` are refused in production (no fourth bucket). UBI provider remains pending Founder decision (operator verification required by default, batch 23). **Batch 71 (22 Dec 2026): PoW miner DISABLED fail-closed by Founder decision — BFT validators only; `MINING_MODE`/`MINING_POOL_ENABLED` refuse startup in every environment. Emission retuned (option A): reward 5 ZRAX, halving every 1,400,000 blocks, canonical block time 12s (production floor 12s). Era 0 emits 7,000,000; the geometric schedule totals EXACTLY 14,000,000 (base-unit exact, see Block Rewards), so the cap never truncates a scheduled reward; meaningful emission is ~99.2% done after era 6 (~4.3 years @12s), with a dust tail to height 88,200,000.** **Batch 72: UBI is a dynamic equal daily split (cap 5, floor 0.01, operator-verified claimants; scheme bound into config hash). Min validator stake default 1,000 ZRAX recorded (production floor, batch 22). EVM is wired to replicated state alongside WASM (batches 73–77); KZG/BLS precompiles fail closed.** See `README.md` for current state.

## 📊 Token Supply Overview

### Maximum Supply
- **Total Max Supply:** 19,000,000 ZRAX
- **Genesis — Development Fund:** 2,000,000 ZRAX (10.53%, multisig + vesting)
- **Genesis — Founder:** 1,000,000 ZRAX (5.26%, multisig + vesting)
- **Genesis — Community Airdrop:** 2,000,000 ZRAX (10.53%, multisig + vesting)
- **Public Emission (block rewards):** 14,000,000 ZRAX (73.68%)
  - **Direct Producer Rewards:** 13,720,000 ZRAX (98%)
  - **UBI Pool Funding:** ~280,000 ZRAX (2% of block rewards over the whole emission; per-block floor leaves dust-era fractions in the validator share)

### Sustainable UBI Model
- **No UBI Pre-allocation:** 0 ZRAX (funded dynamically!)
- **UBI Funding Sources:**
  - 2% of all BFT block rewards
  - 30% of transaction fees
  - Smart contract deployment fees (1%)
- **UBI Distribution (batch 72, dynamic):** equal daily split of the pool across operator-verified claimants, capped at 5 ZRAX/person/day, floor 0.01 — more claimants, smaller share
- **Verification:** WorldID or Gitcoin Passport (**planned, not integrated yet**, provider decision pending — currently operator verification required by default, batch 23)

---

## 🎯 Token Distribution

| Allocation | Amount | Percentage | Notes |
|------------|--------|------------|-------|
| **Producer Rewards (Direct)** | ~13,720,000 ZRAX | 72.2% | BFT proposer only (PoW miner disabled, batch 71) |
| **UBI Pool (reward share)** | ~280,000 ZRAX | 1.5% | 2% of the 14M public emission, accumulated over time |
| **Development Fund** | 2,000,000 ZRAX | 10.5% | Genesis, multisig + vesting |
| **Founder** | 1,000,000 ZRAX | 5.3% | Genesis, multisig + vesting |
| **Community Airdrop** | 2,000,000 ZRAX | 10.5% | Genesis, multisig + vesting; eligibility undecided |
| **Total** | 19,000,000 ZRAX | 100% | 2M + 1M + 2M + 14M |

### 🌍 Sustainable UBI System

**Revolutionary Design:** UBI without pre-allocation!

#### Funding Sources (Income to UBI Pool)
1. **Block-reward share:** 2% of every BFT block reward
   - Example: 5 ZRAX block → 0.1 ZRAX to UBI pool, 4.9 ZRAX to validator proposer
   
2. **Transaction Fees:** 30% of gas fees
   - Example: 0.01 ZRAX tx fee → 0.003 ZRAX to UBI pool
   
3. **Smart Contract Tax:** 1% of deployment fees
   - Example: 10 ZRAX deploy fee → 0.1 ZRAX to UBI pool
   
4. **Future:** Staking yields, DeFi protocol revenue

#### Distribution (Expense from UBI Pool)
- **Amount (batch 72):** dynamic — fixed at the first claim of each UTC day as `min(5, pool_balance / verified_count)` ZRAX, identical for every claimant that day, refused below 0.01 ZRAX. Era-0 pool income 720/day therefore pays 5 each to 144 verified, 1 each to 720, 0.72 each to 1,000. Claims debit the pool escrow only; no minting, cap untouched.
- **Verification:** operator-manual registry by default (batch 23); WorldID or Gitcoin Passport (**planned, not integrated yet — provider remains a Founder decision**)
- **Frequency:** Daily claims
- **Limit:** One claim per 24 hours
- **Sybil Protection:** Planned biometric verification (not integrated); today operator verification is required by default (batch 23) and an invented `proof_id` cannot self-verify

#### Economic Sustainability (corrected batch 26 — read this before quoting UBI)

The previous version of this section claimed a 5-year accumulation
phase and a self-balancing equilibrium. **That arithmetic was
wrong** (it held era-0 income flat for 5 years and called a
46,300 ZRAX/day deficit "balanced by governance"). The honest
numbers, from the code constants (batch 71: 5 ZRAX/block era 0,
halving every 1,400,000 blocks, 12s block time = 7,200
blocks/day, 2% to `system:ubi-pool`, claim 5 ZRAX/day):

**Reward-share income per era** (the only UBI income that is
guaranteed by the emission schedule; fee income depends on real
usage that does not exist yet):

| Era | Reward | UBI share/day @12s (7,200 blk/day) | People/day it covers @5 ZRAX |
|-----|--------|--------------------------------------|------------------------------|
| 0 (1–1,400,000) | 5 | 720 | 144 |
| 1 | 2.5 | 360 | 72 |
| 2 | 1.25 | 180 | 36 |
| 3 | 0.625 | 90 | 18 |

**Lifetime bound:** total reward-share funding over the entire
emission is ~2% of the 14,000,000 public emission = **~280,000
ZRAX = ~56,000 person-days at 5 ZRAX/day** (e.g. 100 people for
560 days, 1,000 people for 56 days), before any fee income.
Reward-share income halves every era (~194 days) and is dust
after era ~13; only the 30% tx-fee share and 1%
deploy-fee share remain, and both are transfers from users, not
new supply.

**Deficit honesty:** at the canonical 12s block time, era-0
reward share alone covers at most 144 claimants/day; 500
claimants (2,500/day) is already a **−1,780/day deficit in
era 0**, and 10,000 claimants (50,000/day) exceeds even era-0
income by ~49,280/day. Fee income would have to be enormous
and sustained to close that (at a hypothetical 0.01 ZRAX
average fee, covering a 49,280/day gap from the 30% share
needs ~16.4M tx/day ≈ 190 TPS sustained — above the measured
34.48 finalized TPS at 600 tx/block, batch 80).
Governance lowering the claim amount or pausing claims is a
policy lever, not "equilibrium": **as parameterised, 5 ZRAX/day
UBI is a small, time-limited distribution (hundreds of people,
funded mainly during emission), not a perpetual mass UBI.**
Sustainable claimant count = (daily pool income) / 5, and any
launch plan must state which lever (claim amount, claimant cap,
fee income, external funding) closes the gap. Batch 72 made the amount dynamic (equal split, cap 5, floor
0.01), so the deficit now shows up as a smaller share rather
than refused claims; the lifetime bound above is unchanged.
UBI provider remains a pending Founder decision; claims also
fail closed when the pool cannot pay the day's amount (never
overdrawn).

---

## 💎 Genesis Buckets: Dev 2M + Founder 1M + Community 2M (locked)

### Accounts
- **Dev fund:** internal account `system:dev-fund`, 2,000,000 ZRAX at
  genesis **inside** the cap (counted in `total_minted`, not on top).
- **Founder:** internal account `system:founder-vesting`, 1,000,000
  ZRAX at genesis inside the cap. No personal wallet address exists
  in code; payout can only go to env-configured `NUSA_FOUNDER_ADDRESS`.
- Purpose split of the dev fund (development / marketing / listings /
  partnerships) is an operational decision for the multisig signers,
  not a code constant — earlier percentage breakdowns were design
  figures and are removed rather than quoted as commitments.

### Vesting (enforced, all three buckets)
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

## 🏭 Block Rewards / Public Emission (73.68% = 14M ZRAX)

### Block Rewards (batch 71, option A — Founder-locked)
- **Producer:** BFT validator proposer ONLY. The PoW miner is
  **disabled fail-closed** (batch 71): `MINING_MODE` /
  `MINING_POOL_ENABLED` refuse node startup in every
  environment, miner/pool reward entry points refuse, and
  the dev faucet is forced off in production/mainnet/testnet.
  Miner code is retained in `src/consensus/miner.rs` as
  documented history, unreachable for minting.
- **Initial Reward:** 5 ZRAX per block, split 98% BFT
  proposer (4.9) / 2% `system:ubi-pool` (0.1)
- **Halving era:** every **1,400,000 blocks** (heights
  1–1,400,000 pay 5; 1,400,001 pays 2.5; canonical
  `block_reward_for_height`)
- **Block time:** canonical **12s** (`NUSA_MIN_BLOCK_TIME_SECS`
  default 12, production floor 12 — env cannot lower it in
  production; config-hash bound). One era = 194.4 days
  (~0.53 years); era-0 emission 36,000 ZRAX/day max.
- **Exact total:** era 0 emits 5 × 1.4M = 7,000,000 and the
  geometric series sums to exactly 14,000,000. In base units
  a plain shift would strand units from era 13,
  so each block pays the difference of floored cumulative
  era emission (constant reward eras 0–12; ±1 base unit
  after), era totals are `floor(ideal)`, and the remaining
  26 base units are paid on the final emission block
  (height 88,200,000). Scheduled total ==
  `PUBLIC_EMISSION_ALLOCATION` to the base unit; with the
  5,000,000 genesis buckets, `total_minted` lands exactly on
  the 19,000,000 cap and the cap never truncates a scheduled
  reward. Emission scheme + splits + `pow_mining_enabled=false`
  are bound into the consensus `config_hash`, so pre-batch-71
  peers are rejected at handshake.

| Block Range | Reward | Era Emission | Cumulative Block Rewards |
|-------------|--------|--------------|--------------------------|
| 1 – 1,400,000 | 5 ZRAX | 7,000,000 | 7,000,000 |
| 1,400,001 – 2,800,000 | 2.5 ZRAX | 3,500,000 | 10,500,000 |
| 2,800,001 – 4,200,000 | 1.25 ZRAX | 1,750,000 | 12,250,000 |
| 4,200,001 – 5,600,000 | 0.625 ZRAX | 875,000 | 13,125,000 |
| 5,600,001 – 7,000,000 | 0.3125 ZRAX | 437,500 | 13,562,500 |
| 7,000,001 – 8,400,000 | 0.15625 ZRAX | 218,750 | 13,781,250 |
| 8,400,001 – 9,800,000 | 0.078125 ZRAX | 109,375 | 13,890,625 (99.2%) |
| eras 7–62 (dust tail) | halving | 109,375 total | **14,000,000 = public emission** |
| 88,200,001 + | 0 (schedule complete) | 0 | 14,000,000 |

### Producer Share Example (arithmetic only)
**Scenario:** you produce 1% of blocks in era 0 at 12s —
72 blocks/day × 4.9 ZRAX net (after 2% UBI share) ≈
**353 ZRAX/day** (~10,600/month), halving every ~194 days.
Total earnings over the whole emission are bounded by the
same ~13,720,000 ZRAX producer share. ZRAX has no market,
price, or listing — any fiat figure would be invented, so
none is quoted.

---

## 🔥 Token Burn Mechanism (implemented fee split)

In code (`split_tx_fee`): before 9,500,000 ZRAX minted, tx fees
split 70% producer / 30% UBI pool / 0% burn; at/after
9,500,000 minted (50% of cap — reached at height ~1,300,000
in era 0, since the genesis buckets count toward minted), fees split **20% producer / 30%
UBI pool / 50% burned**. Burned fees reduce circulating supply
but do not reopen minting headroom (`total_minted` never
decreases). No buyback-and-burn or dApp burn program exists.

---

## 💱 Liquidity & Market Making

### Initial Liquidity (planned only — none exists)
- **Source:** undecided — dev/community buckets are vesting-locked
  (6-month cliff), so a day-one pool needs a separate genesis
  liquidity reserve (Founder decision, changes the split) or waits
  until after the cliff. No pool is promised.
- **Pairs:** ZRAX/USDT, ZRAX/ETH (aspirational; no pool exists on any DEX)
- **DEX:** Uniswap, PancakeSwap (cross-chain) — not deployed, no listing

### Market Making (planned only — none exists)
- **Reserved:** 100K ZRAX from dev fund (design figure)
- **Purpose:** Maintain healthy order books, if/when a market exists
- **Duration:** First 12 months after any future launch

---

## 📈 Long-Term Sustainability

### After Emission Ends (99.2% by era 6, ~4.3 years @12s; dust tail to height 88,200,000)
- **Producer Rewards:** transaction fees only (20% share after
  the 50%-minted threshold; 30% UBI pool, 50% burn)
- **Fee Structure:** fixed split above. There is **no dynamic /
  usage-based fee** (explicitly rejected, Dec 2026) and no
  minimum-fee figure is promised here — check the node config
  before quoting one.
- **Expected Revenue:** Unknown. Measured finalized throughput is 15.73 / 24.84 / 34.48 TPS at 200 / 400 / 600 tx per block (3 validators, batch 80); older ~149 / ~50,000 TPS figures are different harnesses and must not be quoted (see `README.md`)

### Economic Security
- Scarcity alone does not create value or security; both depend
  on real usage, independent validators, and audit — none of
  which exist yet (pre-mainnet).

---

## 🎯 Fair Launch Comparison

| Aspect | ZaraX | Bitcoin | Ethereum | Solana |
|--------|-----------|---------|----------|--------|
| **Pre-mine** | 26.3% (dev 2M + Founder 1M + community airdrop 2M, vesting+multisig) | 0% | ~72% | ~48% |
| **Initial Distribution** | BFT block rewards (73.7%, no PoW mining) | Mining (100%) | Presale | Presale |
| **Max Supply** | 19M fixed hard cap (decided 21 Dec 2026, enforced on all native mint paths) | 21M fixed | Unlimited | Inflationary |
| **Halving** | Every 1.4M blocks @12s | Every 210K blocks | None | None |
| **Fair Launch (design intent, not live)** | 73.7% public emission by design; no launch has happened | ✅ 100% mineable | ❌ Presale | ❌ Presale |

**ZaraX design intent = fairer than ETH/SOL, more reasonable than BTC (0% pre-mine is hard for solo dev)**

---

## 🔐 Transparency Commitments

### Public Accountability
1. **Dev Fund Transactions:** visible via `GET /supply` on a local node today; explorer visibility once a network/explorer is live
2. **Monthly Reports:** planned, none published yet
3. **Community Vote:** planned governance, not a current control
4. **Multi-sig release:** implemented (`POST /vesting/release`, threshold
   co-signatures, 3-of-5 recommended) but signer sets are **not
   configured yet** — production boot fails closed until they are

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

No launch dates are set. As of 25 Dec 2026: pre-mainnet, public
testnet OFF, no external audit, no independent validators, no
market or listing. Any fair launch, halving schedule, listing, burn
mechanism, or yield program is gated on a public testnet, external
audit, and explicit Founder decisions (see `ROADMAP.md`) — see
`ROADMAP.md`. The dated quarterly plan previously
shown here did not happen and has been removed.

---

## 📞 Contact & Questions

No official Discord/Telegram/email/governance site is established in
this repository — earlier links listed here were placeholders and
have been removed. Use the GitHub repository issues until real
channels exist.

---

**ZaraX tokenomics: design constants, pre-mainnet, not live.**
