# Batch 69 — 22 Dec 2026

UBI state invariants + WASM registry id binding.

## UBI state (`UbiState::from_json`)
Batch 39 made present-but-invalid fields fail closed; batch 69
adds consistency invariants so a tampered snapshot cannot mint
verified identities, reuse proofs, or rewrite claim history:
- Identity address non-empty, non-system; provider one of
  worldid/gitcoin_passport/registry; proof_id 1..=128 chars.
- The identity's `provider:proof_id` key must exist in
  `used_proof_ids` bound to the same address (Sybil binding);
  every used proof must belong to an existing identity.
  (Re-verification leaves older proof keys bound to the same
  address, so this is not a bijection check.)
- `total_claimed == claim_count * UBI_CLAIM_AMOUNT` per
  identity (each claim pays the constant 5 NUSA; changing that
  constant requires a state migration), claim timestamp only
  with claims, and global `total_distributed`/`total_claims`
  equal the per-identity sums.

## WASM registry restore
A content-addressed contract id (`wasm_<64 hex>`, batch 19)
must equal the hash of the stored bytecode; a tampered
snapshot can no longer install different code under a trusted
contract id. Legacy counter ids (`wasm_5`) keep restoring.
Commitment bytes stay opaque (legacy pre-batch-24 values kept
for snapshot compatibility; nothing verifies openings).

## Tests
`batch69_ubi_state_invariants_reject_tampered_snapshot`,
`batch69_registry_restore_rejects_code_under_trusted_id`.
Full workspace: 789 passed / 0 failed / 15 ignored.
