# Batch 8 — Private contracts + upgrade wiring + flashloan WASM callback (21 Dec 2026)

Zahran approved 01:53 WIB: "Boleh bangun ajaa abis itu push yaaa".
Head before: `d709c85` (batch 7 orphans, Rust 446 passed / 0 failed /
7 ignored).

## 1. Private contracts (`src/rpc/private_contract.rs`, routes in server.rs)

New subsystem on the shielded-pool primitives, OFF by default behind
the same `NUSA_ENABLE_EXPERIMENTAL_ZK=true` gate as the shielded pool.
Replicated module `private-contracts` (signed module log, snapshot in
`module_state`, rollback restore hook, dirty-module persistence).

- Client-side only helpers: owner secret, viewing keys (owner +
  optional auditor), contract key generation. Code+state plaintext is
  encrypted locally with AES-256-GCM under a random contract key
  (AAD binds contract id); the contract key is wrapped for each
  viewing key. Plaintext and viewing keys never reach the node.
- Registry stores only ciphertext blob, wrapped keys, current
  commitment, program hash, version, and used nullifiers.
  Deterministic sha256 `state_root()` over sorted contracts +
  nullifiers; versioned JSON snapshot/restore with full validation.
- Algebraic commitment/nullifier (distinct constants from shielded):
  `commitment(secret, state_digest)`, `nullifier(secret,
  old_commitment)`, state digest = sha256(state) truncated to a
  Goldilocks field element.
- ZK transition proof: fixed 37-instruction zkVM v2 guest (Winterfell
  STARK), public inputs `[old_commitment, nullifier, new_commitment,
  contract_field]`, output binds all four. `apply_call` verifies the
  proof against the current commitment, rejects used nullifiers
  (replay), new == current commitment, and tampered proofs, then
  atomically swaps blob+commitment, records the nullifier, version++.
- Routes: `POST /private-contracts/deploy`, `POST
  /private-contracts/call` (both signed, replicated), `GET
  /private-contracts/stats` (public view only: ids, commitments, blob
  sizes, nullifier count, state root, enabled flag).

Honest limits (also in module docs): node/validators see contract id,
ciphertext + size, commitments, nullifiers, program hash, timing; no
anonymity set. Viewing keys are symmetric — sharing one is full,
unrevocable read of all versions; contract key is fixed for life (no
rotation/revocation). Algebraic hash is the same custom ~64-bit
construction as the shielded pool (birthday bound ~2^32, not
signature-grade, unaudited). The proof proves authorized commitment
continuity of the transition program, NOT arbitrary WASM execution
correctness, NOT blob/commitment/program-hash correspondence, NOT
that code is unchanged between versions. Repeated state digest
reuses the nullifier and bricks further transitions (state needs a
nonce). OFF by default; not production privacy for real value.

## 2. UpgradeManager wired into node startup (`src/core/upgrade.rs`, `src/main.rs`)

- `UpgradeConfig::from_env()`: `NUSA_UPGRADE_ADMIN_PUBKEY` (hex 32B,
  validated Ed25519 point), `NUSA_NODE_VERSION` (default Cargo
  version), `NUSA_STATE_SCHEMA_VERSION` (default 1),
  `NUSA_UPGRADE_STATE_FILE` (default `data/upgrade-state.json`).
- Production detection (`NUSA_NETWORK=mainnet`, non-empty
  `VALIDATORS`, or `NUSA_PRODUCTION=true`): missing/invalid admin
  pubkey fails closed — node refuses to start. Dev without pubkey:
  upgrades explicitly disabled, no files touched.
- Persisted `{version, schema_version, state_checksum}` JSON, atomic
  temp+fsync+rename save; corrupt present file is an error, never
  silently ignored.
- Startup guard runs right after `dotenv()` in `main.rs`: persisted
  version or schema newer than the binary refuses startup
  (downgrade protection); older constructs the manager awaiting a
  signed proposal; equal/fresh is ready. `execute_and_persist`
  writes the persisted file only after migration succeeds; failed
  migration leaves it byte-for-byte untouched.
- `.env.example` documents the variables, including that its default
  `NUSA_NETWORK=mainnet` now refuses startup until the admin pubkey
  is set — intentional fail-closed.

Caveats: no proposal RPC yet (manager retained at startup;
`execute_and_persist` is the in-process path). Fresh-node initial
checksum is over the empty state. Proposals must bump both version
and schema (batch 6 rule).

## 3. Flashloan external callback via WASM host imports (`src/vm/wasm.rs`, `src/rpc/lending.rs`)

- Borrower contracts export `on_flash_loan() -> i32` and may import
  only from `"nusa"` with exact signatures: `balance()`,
  `loan_amount()`, `fee_amount()`, `repay_amount()` (i64 capped),
  `transfer(ptr,len,amount) -> i32`, `callback_data_len()`,
  `callback_data(ptr)`, and `flash_loan(amount) -> i32` which always
  returns -1 (reentrancy guard observable across the boundary).
  Anything else is rejected at registration
  (`register_flash_loan_wasm_callback`), not mid-loan. Same fuel /
  memory / bytecode limits as the existing sandbox.
- Execution semantics: after disbursement the contract runs on a
  blocking thread against a borrower-balance snapshot; host
  transfers validate recipient (nonempty, not borrower, not pool
  escrow, not `system:`) and amount, deduct from the snapshot (so
  `balance()` reflects earlier legs) and journal legs. Legs apply
  for real only after the callback returns 0, before the unchanged
  repay invariant (`amount + fee`) is checked. Trap / nonzero
  return / under-repay reverts the whole loan atomically via the
  existing journal + snapshot + ambient-transaction path.
- Registering a WASM callback replaces an in-process one for the
  account and vice versa; registry remains in-memory (not
  replicated/persisted), no HTTP registration endpoint — same as the
  in-process registry. Amounts above `i64::MAX` are not
  representable across the boundary.

## Tests

See commit message / batch report for exact workspace counts
(baseline 446 passed / 0 failed / 7 ignored; new: private_contract
11, upgrade +9, flashloan WASM +6).
