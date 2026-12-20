# Wallet compatibility (MetaMask / Trust / Rabby) — local build

Status: built and tested locally only. NOT pushed, NOT published.
Testnet / watchdog / tunnel / notifications remain OFF (owner order
15 Dec 2026). No public RPC exists yet, so no wallet can connect
until the owner publishes one and decides hosting.

Architecture is unchanged: consensus, validators, Postgres schema,
block format, executor and state sequence/balance rules are
untouched. Everything below is additive.

## What was added

1. **Tx version 3 (secp256k1)** in `src/core/nusa_tx.rs`
   - `VERSION_SECP256K1 = 3` beside v1 Ed25519 and v2 PQ.
   - ecrecover via `k256`; keccak256 via `sha3` (already in
     Cargo.lock transitively). High-s (malleable) signatures rejected.
   - The Ethereum unsigned payload is recomputed from tx fields on
     every verify, so a signature cannot be transplanted onto a
     different amount/to/sequence/chain.
   - Tx hash = keccak256(signed Ethereum RLP), so wallet receipt
     lookup works. Native gossip serialization (`encode_signed` /
     `decode_raw`) round-trips v3 deterministically.
   - **PQ exemption (explicit):** v3 is exempt from
     `NUSA_REQUIRE_PQ` because general EVM wallets cannot produce
     Dilithium signatures. v1 is still blocked when PQ is required;
     v2 unchanged.
   - Shared account namespace invariant: the same 20 bytes are the
     `0x...` and `nusa1...` address. Funds in account X can only be
     spent by a key mapping to X (secp256k1 keccak path or
     Ed25519/PQ blake3 path); tested both directions.

2. **RLP decoder** in `src/core/eth_tx.rs`
   - Legacy EIP-155 and EIP-1559 type-2 only; strict canonical RLP.
   - Rejected with clear errors: contract call data, contract
     deployment (empty `to`), non-empty access lists, other tx
     types (EIP-2930, blob, ...), pre-EIP-155 signatures without
     chain_id, wrong chain_id, trailing bytes, non-canonical
     encodings (reconstructed signed payload must byte-match input).
   - Verified against the EIP-155 spec worked example (independent
     of our encoder).

3. **Ethereum JSON-RPC adapter** in `src/rpc/eth.rs` + dispatch in
   `src/rpc/server.rs`
   - `eth_chainId`, `net_version`, `web3_clientVersion`,
     `net_listening`, `eth_syncing`, `eth_accounts`,
     `eth_blockNumber`, `eth_getBalance`, `eth_getTransactionCount`
     (incl. pending nonce from mempool), `eth_gasPrice`,
     `eth_maxPriorityFeePerGas`, `eth_estimateGas` (21000),
     `eth_sendRawTransaction`, `eth_getTransactionByHash`
     (pending + finalized), `eth_getTransactionReceipt`,
     `eth_getBlockByNumber`, `eth_getBlockByHash`, `eth_getCode`
     (`0x`, no contracts exist).
   - `eth_call` / `eth_getStorageAt` / `eth_createAccessList`
     return an honest "no EVM" error.
   - Admission is shared with native raw txs (`admit_tx`): chain
     id, signature, fee floor, exact sequence (replay protection),
     balance, mempool dedupe, gossip. Execution re-checks
     sequence/balance in `state.apply_nusa_tx`.
   - Chain id is configurable via `NUSA_CHAIN_ID` (default mainnet
     1313376900; testnet 1313376901 accepted; anything else refuses
     to start). Hex: mainnet `0x4e488a84`, testnet `0x4e488a85`.
   - Read-only additive `WorldState::get_block_by_hash`.

4. **Add Network package** in `wallet-app/add-network.html` +
   `wallet-app/ADD-NETWORK.md` (EIP-3085, placeholder RPC/explorer,
   submit blocked until owner publishes RPC, Trust manual fallback).

## Economics / scaling decisions (read before publishing)

- Native denomination stays **1 NUSA = 10^12 base units** as used
  across the codebase. The adapter scales native base units by
  **10^6** into the wei representation, so wallets displaying 18
  decimals show the same NUSA amount (1 NUSA = 10^18
  wei-equivalent). Incoming values must be exact multiples of
  1,000,000 wei; smaller precision is rejected, never truncated.
- **Fixed wallet fee: 1000 native base units** (the native wallet
  app's flat default). `eth_gasPrice` reports 47,620 wei so the
  wallet's 21,000-gas estimate covers it; headroom above the fixed
  fee is never charged, offers below it are rejected.
- Known pre-existing inconsistency, NOT changed here: faucet cap
  and several module docs assume 10^12 (consistent with the above),
  while the 15 Dec plan text said "1 NUSA = 10^18 base units".
  The scaling adapter resolves display consistency without
  redefining balances. Owner should confirm before any public
  release; wallet.zahran.live display must match this scaling.

## Honest limits

- Transfers only. No EVM, no Solidity, no ERC-20 display of native
  token modules in MetaMask.
- Finalized tx objects report transfer-default gas fields and zero
  signature parts (not stored); hash/from/to/value/nonce/block are
  exact. Pending tx objects carry the real v3 signature.
- Historical balance/nonce queries are rejected honestly instead
  of returning current values.
- New signature-verification surface = new attack surface. The
  plan's step 4 (re-audit ecrecover, address mapping, fee mapping,
  namespace invariant) is partially covered by tests here; an
  external audit is still required before mainnet value, per the
  owner's own rule, together with independent validators.

## Tests

New: v3 sign/verify/recover (legacy + EIP-1559), wrong-chain /
sequence / amount / fee tampering, namespace invariant, PQ
exemption, EIP-155 spec vector, RLP round-trips, scaling/address
helpers, and a local end-to-end RPC test (chainId, balance, nonce,
estimate, no-EVM error, sendRaw, replay rejection, pending lookup,
executor execution, receipt, block by number/hash, post-execution
sequence replay rejection). Full suite results are reported with
the delivery summary; baseline before this work was 152 passed /
0 failed / 3 ignored in the main test binary.
