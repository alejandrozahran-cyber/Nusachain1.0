# Batch 72 — Dynamic UBI equal split + EVM foundation stage 1 (22 Dec 2026)

Founder Zahran's direction, implemented: UBI becomes a
dynamic equal split; **EVM compatibility is the direction
(not WASM-only — corrected by Founder 22 Dec)** with the
WASM VM kept running alongside; min validator stake
1,000 NUSA recorded as the standing default/production
floor. Allocation/emission unchanged (cap 19M = dev 2M +
Founder 1M + public 16M, BFT-only, reward 5 / halving
1.6M / 12s).

## Dynamic UBI (pool escrow only, no minting)

- Daily amount fixed at the first successful claim of each
  UTC day from replicated state only:
  `min(5, pool_balance / verified_count)` NUSA, floored;
  every claimant that day is paid identically. More
  verified claimants => smaller share (era-0 pool income
  720/day pays 5 each to 144 verified, 1 each to 720,
  0.72 each to 1,000).
- Floor 0.01 NUSA: a below-floor day is refused and stores
  nothing, so a later pool top-up can still open the day.
  Mid-day top-ups do not change today's amount.
- Operator-manual verification remains the default
  admission path (batch 23); provider (World ID/Gitcoin)
  remains a Founder decision.
- `UBI_SCHEME` bound into the consensus config hash;
  pre-72 nodes (fixed 5) are rejected at handshake.
- Restore invariants updated: per-record totals in
  `[count*0.01, count*5]` (legacy fixed-5 history inside
  range), stored daily amount/epoch/claims validated.
- Pool/account-status RPC report daily amount, epoch,
  estimated next amount, cap/floor, scheme.

## EVM foundation stage 1 (tested core, NOT yet wired)

- New `src/vm/evm.rs`: deterministic bytecode interpreter
  core — 256-bit words, stack (1024 cap), byte memory
  (1 MiB cap, expansion cost), storage behind a trait,
  simplified documented gas schedule (not mainnet parity),
  push-data-aware jump-destination validation, calldata,
  logs, RETURN/REVERT, SHA3 (keccak), EIP-170 code cap.
- Honest stage boundary: CREATE/CALL family, precompiles,
  signed arithmetic, ADDMOD/MULMOD and code/balance/
  blockhash family return `UnsupportedOpcode`; `eth_call`
  still returns an honest error. Integration stage next:
  replicated contract account/code/storage, CREATE/CALL,
  gas-schedule parity, precompiles, revert rollback —
  not claimed until wired and tested.
- WASM contracts unchanged and keep running.
- README/TOKENOMICS/ROADMAP corrected: WASM-only claim
  withdrawn, EVM direction recorded.

## Not touched / still Founder decisions

Anti-spam fee and QRIS/payment not built. VPS/testnet
untouched (public testnet OFF), zahran-2-chain untouched.
Signer multisig addresses/threshold, UBI provider,
bridge withdraw, GameFi rules, public testnet, external
audit remain Founder decisions.
