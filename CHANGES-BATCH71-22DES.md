# Batch 71 — BFT only: PoW miner disabled fail-closed, emission option A (22 Dec 2026)

Founder Zahran's decision, implemented: **BFT validators are the
only emission path; the PoW miner is off.** Allocation unchanged
(batch 66): cap 19,000,000 = dev fund 2,000,000 + Founder
1,000,000 (genesis, 6-month cliff + 24 monthly vesting releases,
multisig-only spend) + public emission 16,000,000.

## Miner disabled fail-closed (no hidden mint path)

- `MINING_MODE=true|1` or `MINING_POOL_ENABLED=true|1` refuse
  node startup in **every** environment (dev/testnet/mainnet),
  before state is opened (`consensus::miner::reject_mining_env`,
  wired in `main.rs`). A stale env file cannot resurrect mining.
- `Miner::start_mining` returns immediately; `mine_block` /
  `mine_block_inner` refuse before touching state;
  `Miner::reward_ops` always returns zero amounts;
  `Miner::credit_reward_ops` refuses even hand-crafted ops
  inside an ambient transaction.
- Mining pool: `MiningPool::from_env` always `None`;
  `distribute_reward` / `distribute_reward_in_tx` refuse and
  credit nothing (the standalone distribute path previously
  credited balances without supply accounting — now dead).
- RPC `mining_mode` is hard-coded `false` (env cannot enable
  mining-mode local execution fallback).
- Dev faucet forced OFF in production/mainnet/**testnet** and
  multi-validator mode (previously mainnet/validators only);
  extra `GENESIS_ALLOCATIONS` already refused in production.
  Local-dev faucet remains, cap-counted, documented dev-only.
- Miner/pool code is **retained as documented history**, not
  silently deleted; every entry point returns the canonical
  `POW_MINING_DISABLED_MSG`. Re-enabling requires a new Founder
  decision + coordinated upgrade (emission scheme is bound into
  the consensus `config_hash`, `pow_mining_enabled=false`).

## Emission retune — option A (exact 16M)

- Initial reward **5 NUSA** (was 50), halving every
  **1,600,000 blocks** (was 190,000), canonical block time
  **12s** (production floor raised 6s → 12s; env cannot lower
  it in production). Era = 222.2 days (~0.61 years); era-0
  emission ≤ 36,000 NUSA/day.
- Era 0 emits 5 × 1.6M = 8,000,000; geometric total is exactly
  the 16,000,000 public bucket, so the cap **never truncates**
  a scheduled reward (old schedule truncated era 2 at height
  520,000). 99.2% emitted after era 6 (~4.3 years @12s); dust
  tail to height 100,800,000, then 0.
- Base-unit exactness: a plain `5e12 >> era` shift strands
  22,400,000 base units from era 13. Each block instead pays
  the difference of floored cumulative era emission (constant
  reward eras 0–12; floor/ceil ±1 base unit after), era totals
  are `floor(ideal)`, and the remaining 24 base units are paid
  on the final emission block. Scheduled total ==
  `PUBLIC_EMISSION_ALLOCATION` to the base unit; genesis 3M +
  emission 16M lands exactly on `MAX_SUPPLY`.
- Splits unchanged and consistent: block reward 98% proposer /
  2% `system:ubi-pool` (era 0: 4.9 / 0.1; per-block floor,
  validator+UBI always == reward); tx fee 70/30/0 before
  9.5M minted, 20/30/50-burn at/after (threshold now reached
  ~height 1,300,000 in era 0). No dynamic anti-spam fee, no
  QRIS/payment (both previously rejected, not built).
- Consensus `config_hash` now binds the emission scheme
  (`bft-only-v1:reward-5-halving-1600000-blocktime-12s`),
  initial reward, halving interval, era count/final sweep,
  reward/fee splits, deflation threshold and
  `pow_mining_enabled=false`: pre-batch-71 peers are rejected
  at handshake instead of diverging supply. `GET /supply`
  reports the same fields.
- Docs synced: TOKENOMICS (schedule table, UBI sustainability
  recomputed: era-0 reward share 720 NUSA/day = 144 claimants
  @5 NUSA/day), README, WHITEPAPER banner, MINING/MINING_STRATEGY
  superseded banners (nothing there can be run), `.env.example`,
  validator-kit, explorer frontend halving schedule + tests.
  `src/lib.rs` gained the same `recursion_limit` as `main.rs`
  (supply-summary `json!` grew past the default).

## Tests

- State tokenomics test: halving boundaries
  (1,600,000/1,600,001, 3.2M, 4.8M), era-13 floor/ceil pattern
  + full era sum, final-block 24-unit sweep then 0, era totals
  sum to exactly 16M, cap never truncates, split conservation,
  economics end-to-end at 5 NUSA (4.9/0.1 + fee splits).
- Miner tests replaced: reward ops zero, env guard fail-closed,
  `mine_block`/`start_mining` refuse with no state/balance/
  supply change, crafted credit ops refused inside ambient tx,
  pool payout refused and credits nothing.
- P2P block-time test: production floor 12s.
- Batch-66 vesting/multisig tests unchanged and green.
- Full workspace: **787 passed / 0 failed / 15 ignored**
  (790 at batch 70; miner tests went 9 -> 6 because the old
  tests proving mining worked were replaced by refusal tests).
  Explorer frontend: 12/12 node tests.

## Not decided here (Founder decisions, safe defaults recorded)

Multisig signer sets/thresholds/Founder address (env-only,
production boot fails closed unconfigured), final min validator
stake (default 1,000 NUSA, production floor), UBI provider
(operator verification required by default), bridge withdraw,
GameFi direction, EVM vs WASM-only, public testnet (stays OFF),
external audit (not done). VPS/testnet untouched;
`zahran-2-chain` untouched.
