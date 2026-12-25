# Batch 6 area B — privacy legacy 501 + zkvm compress 501

Base: `0e5b782`. Architecture unchanged; shielded pool behavior/tests
untouched; testnet not touched.

## 1. Legacy privacy: removed, not remapped

The legacy `PrivacyService` surface (`POST /privacy/tx/create|verify`,
`/privacy/contract/deploy|call|state/read|state/write`,
`/privacy/keys/viewing`, `GET /privacy/stats`) was a stub: XOR
"encryption" with constant keys, placeholder proof `vec![1,2,3]`,
plaintext amounts/commitments, gated to 501 by default
(`ENABLE_EXPERIMENTAL_PRIVACY_ZKVM`).

It was **deleted** rather than wired to the shielded pool, because
its semantics cannot be soundly mapped onto that pool: arbitrary-
amount transfers to a named recipient and encrypted private
contracts with viewing keys have no equivalent in a
fixed-denomination deposit/withdraw pool, and faking the mapping
(e.g. accepting the request and doing a shielded deposit) would
silently change amounts/recipients and leak the secret to the node.
Implementing private contracts for real is a new subsystem, not a
stub fix.

Removed: `PrivacyService` + request/response types +
`experimental_enabled`/`NOT_IMPLEMENTED_ERROR`/`is_fake_proof`
(`src/rpc/privacy.rs` now contains only the shielded pool), the
`/privacy/*` routes and the 501 gate (`src/rpc/server.rs`), the
`privacy/` protected-path prefix and read-only exceptions
(`src/core/auth.rs`; `/privacy/*` is now simply unprotected and
404s), the privacy branches of the local-mutation/persist helpers,
and the env var from `.env.example`. The real privacy surface
remains `/shielded/*`, still gated OFF by default behind
`NUSA_ENABLE_EXPERIMENTAL_ZK=true` with its documented limits
(custom ~64-bit algebraic hash, anonymity set ≤1024).

Breaking change: clients of `/privacy/*` get 404. There were no
in-repo clients; `scripts/acceptance_phase5.py` now asserts 404.

## 2. zkVM compress: implemented as batch proof compression

`POST /zkvm/compress` no longer returns 501. It batch-proves
2–5 **v1** executions into ONE Winterfell STARK:

- Request: `{"items":[{program, initial_acc, public_inputs,
  initial_acc_public?, output?}, ...]}` (same witness shape as
  `/zkvm/prove` v1; claimed `output` is checked if given).
- Each item is translated into a combined v2 program: 6 memory
  cells per item (`[initial_acc, in0..in3, expected_output]`,
  private initial acc masked), register ops become memory ops,
  `ASSERT_EQR` and the per-item output check become
  `SUBM; JNZ trap; ADDM` (a false statement loops in the trap, so
  no valid proof can exist for it), and outputs are folded into
  cell 30 (`fold = output*1000003 + fold`). The aggregate proof is
  a single `prove_v2` STARK over that program.
- Response artifact: public `statements` (no witnesses) +
  `aggregate` (v2 verify-ready shape + `proof_hex`).
- `POST /zkvm/compress/verify` takes the artifact verbatim,
  reconstructs the combined program/public memory/mask/fold from
  the statements, rejects any deviation, and runs the Winterfell
  verifier. The compressor is not trusted; tampering with a
  statement output/input, the aggregate, or the proof is rejected
  (tested).
- Limits, stated in the API docs: v1 items only (v2 programs are
  proved individually), max 5 items (32-cell memory), combined
  program ≤255 instructions. This is **not** block compression
  and **not** recursive aggregation of pre-existing proof bytes —
  no recursion circuit exists in this codebase; the input is the
  executions to batch-prove, so private witnesses should be
  batch-proved locally, exactly as with `/zkvm/prove`.
- Auth: `/zkvm/compress` is a protected signed POST like
  `/zkvm/prove` (and takes the compute semaphore);
  `/zkvm/compress/verify` is unprotected like `/zkvm/verify`.
  `/zkvm/stats` gains compress counters + `compress_max_items`.

## Tests

- `rpc::zkvm::tests::compress_batch_proves_many_statements_with_one_proof`
  — 3 items (private/public witnesses, `ASSERT_EQR`, `MIXR`, `INV`),
  artifact verifies, aggregate proof smaller than the 3 individual
  proofs, tampered output/input/proof/fold rejected, stats counters.
- `rpc::zkvm::tests::compress_rejects_bad_batches` — 1/6 items, v2
  item, claimed-output mismatch, failing assertion.
- Existing shielded/zkvm/auth/server tests re-run (see patch
  report for evidence).
