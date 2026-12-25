# Token Standards

ERC-20-like / ERC-721-like interfaces on the replicated token
registry (native registry interfaces; EVM contracts also exist via eth_sendRawTransaction, WASM contracts via the WASM VM).
Pre-mainnet: no live network, public testnet OFF, no external audit
yet (see `../README.md`).

## ERC-20-like
- ✅ Create (fixed supply at creation), balance tracking, transfer
- ✅ `approve` / `allowance` / `transferFrom` (batch 14, actor-bound,
  persisted in snapshots; reserved protocol symbols and
  `system:*`/zero delegators rejected on the allowance path)
- ❌ Mint/burn after creation — creator authority is not persisted,
  policy pending decision

## ERC-721-like (NFT)
- ✅ Unique token IDs, ownership tracking, mint (creator-only when a
  creator is recorded), transfer
- ✅ Per-token `approve`, `setApprovalForAll` operators,
  `transferFrom` by approved spender/operator (batch 15; per-token
  approval cleared on transfer)

Status: **implemented and unit-tested, pre-mainnet** — not a live
network.
