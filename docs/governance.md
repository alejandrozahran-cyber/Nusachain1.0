# On-Chain Governance

Pre-mainnet: no live network, public testnet OFF, no external audit
yet (see `../README.md`).

## Features
- ✅ Proposal creation with escrow, cancel with refund
- ✅ Voting (1 account = 1 vote) and proposal execution/payout
- ✅ Deterministic replicated execution: the same signed op sequence
  produces identical receipts/state hash across replicas, proven
  in-process (batch 20, in-memory store with Postgres-identical
  semantics; Postgres path covered by CI integration tests)
- ❌ Stake-weighted voting / snapshot weighting — not implemented;
  quorum parameters for real value are pending decision (roadmap
  2.19). Default quorum is 1, suitable only for local testing.

## Workflow
1. Create proposal (escrow locked)
2. Community voting (1 account = 1 vote)
3. Execution/payout if passed, or cancel with escrow refund

Status: **implemented and unit-tested, pre-mainnet** — not a live
network, and not stake-weighted.
