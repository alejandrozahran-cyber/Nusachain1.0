# Supply cap decision — 19,000,000 NUSA (21 Dec 2026)

Zahran decided the NUSA total supply cap stays **19,000,000** (not the
floated 5,000,000; the 1,000,000 Satoshi-wallet burn was not adopted
and is not implemented). Allocation/vesting remain decision-gated
and unchanged.

## Verified in code
- `MAX_SUPPLY = 19_000_000 * NUSA_UNIT`, `NUSA_UNIT = 10^12` base
  units (`src/core/state.rs`), i.e. exactly
  19,000,000,000,000,000,000 base units. Dev-fund genesis
  (950,000 NUSA) is counted inside the cap, not on top of it.
- Every native mint path is counted once in `total_minted` and
  capped/fail-closed at `MAX_SUPPLY` (gate 4, batch 11): dev-fund
  genesis, `GENESIS_ALLOCATIONS` (`apply_genesis_allocation`), BFT
  block rewards (`apply_block_economics`/`capped_block_reward`), PoW
  miner rewards incl. pool distribution (`Miner::credit_reward_ops`,
  only actually-credited units counted), dev faucet
  (`mint_with_cap`, strict reject over cap). UBI claims, bridge/
  rollup/gamefi/governance/shielded credits are escrow/pool debits
  (transfers of already-minted units) and do not touch
  `total_minted`. Fee burn (post-50%-supply) is the only burn;
  `total_supply = total_minted - total_burned`. Persisted
  tokenomics state violating the invariant is rejected on load.
- New test `hard_cap_decision_is_exactly_19m_nusa_in_base_units`
  pins the exact base-unit value and zero/partial reward at the cap,
  alongside the existing gate-4 adversarial tests.

## Docs corrected
- `TOKENOMICS.md`: status note + comparison table no longer say
  undecided/not enforced.
- `docs/WHITEPAPER.md`: total corrected 25,000,000 -> 19,000,000;
  distribution percentages flagged as early draft pending decision.
- `ROADMAP-IMPLEMENTASI-20DES.md`: item 2.2 + decision list + gate 4
  updated to decided/enforced.
- `README.md`: tokenomics hard-cap line added.
- `MINING.md` / `MINING_STRATEGY.md` already stated 19,000,000.

## Honest remainder
Allocation/vesting, PoW miner keep-or-disable, UBI verification,
bridge withdraw/vault, GameFi rules, EVM vs WASM-only, public
testnet/validators, shielded-pool epoch rotation: still
decision-gated. Gate 1-2 multi-machine proof still pending.
Testnet/watchdog/tunnel remain OFF.
