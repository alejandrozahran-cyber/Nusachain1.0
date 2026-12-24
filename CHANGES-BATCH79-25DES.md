# Batch 79 — community airdrop allocation + receipts per-tx rows (25 Dec 2026)

Founder decision (25 Dec 2026): cap stays **19,000,000 ZRAX**;
new **community airdrop genesis bucket 2,000,000**; public
emission reduced **16,000,000 → 14,000,000**; dev fund
2,000,000 and Founder 1,000,000 unchanged.
19M = 2M dev + 1M Founder + 2M community + 14M public.

## Tokenomics

- `COMMUNITY_AIRDROP_ACCOUNT = system:community-airdrop`,
  `COMMUNITY_AIRDROP_ALLOCATION = 2,000,000`, genesis total
  5,000,000 counted in `total_minted` from genesis (gate 4
  unchanged: `total_minted <= MAX_SUPPLY` on every mint path).
- Community bucket follows the same pattern as dev/Founder:
  6-month cliff + 24 monthly releases, releasable only via
  multisig co-signed `POST /vesting/release` with
  `bucket: "community"`, signers/threshold from
  `NUSA_COMMUNITY_MULTISIG_SIGNERS` /
  `NUSA_COMMUNITY_MULTISIG_THRESHOLD` (production floor 2,
  production boot fails closed unconfigured, config-hash
  bound). Release is a transfer of already-counted genesis
  units, replay-guarded by `release_id`, never a mint.
  `community_released` persisted and fail-closed validated
  against the allocation; supply summary reports community
  allocation/balance/vested/released/unlocked/locked and
  circulating supply excludes locked community units.
- Emission retune to total exactly 14M: reward stays
  5 ZRAX, halving interval 1,600,000 → **1,400,000 blocks**
  (era 0 emits 7,000,000; geometric series = 14,000,000;
  final sweep 26 base units; last emission height
  88,200,000; era = 194.4 days @12s). Scheme id bumped to
  `bft-only-v2:...community-2m-public-14m`, bound into
  `config_hash` — pre-79 nodes are rejected at handshake.
  98/2 split of 14M = 13,720,000 producer / 280,000 UBI
  (nominal). UBI era-0 daily pool unchanged (720/day:
  reward and block time unchanged).
- Docs synced: TOKENOMICS.md, README.md, .env.example,
  explorer frontend, whitepaper superseded banner.

## Receipts per-tx rows

- EVM receipts move from one combined row
  (`evm-receipts-v2`, rewritten on every EVM tx) to one row
  per receipt (`evm-receipt-v3:<hash>`) plus a small order
  row (`evm-receipt-order-v3`, hashes only, pruned to
  10,000; pruned receipt rows are deleted). Recording a
  receipt now writes O(1) receipt row + order row.
- Batch-78 combined row and batch-73..77 legacy blob both
  migrate deterministically on the first EVM save;
  `MODULE_STATE_FORMAT` bumped to v3 (config-hash bound).
- Non-EVM modules still persist one canonical JSON value
  each (generic module-state blobs); splitting those is a
  separate coordinated upgrade per module and was not done
  blind in this batch — stated plainly, not claimed.

## Capacity above 200/block

- `scripts/benchmark_tps.py`: sender pool is now
  `TPS_SENDER_POOL` (default 200) so >200 admitted txs per
  block can be measured.
- Measured (release build, 3 BFT validators, separate
  Postgres DBs, 12s block time, native transfers):
  pool 200 / conc 200 = 200 submitted / 200 finalized /
  0 rejected, 1 block, 200 ops/block, 12.59s, 15.88
  finalized TPS, converged. Pool 400 / conc 400 and
  pool 600 / conc 600: all admitted and a 400-tx block was
  proposed, but 0 finalized in the harness window
  (module-state divergence rejections observed in validator
  logs); capacity above 200/block is therefore still NOT
  proven and must not be quoted. Debug-profile runs also
  showed divergence under load. This is a measured limit
  to fix in a later batch, not a capacity claim.

## Not touched

VPS/testnet/watchdog/tunnel, zahran-2-chain, QRIS, dynamic
anti-spam fee, docs tidy. KZG/BLS remain fail-closed.
