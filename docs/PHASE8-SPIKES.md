# Phase 8 spikes (notes only — nothing here is implemented)

Written during Phase 7. Each item states what exists today, what a real
implementation requires, and the acceptance evidence that would prove it.
No claim in this file should be read as shipped functionality.

## 1. Poseidon / ZK-friendly hash for the shielded pool

Today (Phase 6): fixed-denomination shielded pool, commitment/nullifier
derived with a custom algebraic hash inside the winterfell zkVM circuit.
Hash not yet audited, ~2^32 birthday bound, pool <= 1024 leaves; the
Poseidon upgrade below is the planned path to production-grade privacy.

Real version requires:
- Replace the in-circuit hash with Poseidon (or Rescue) over the same
  field the zkVM AIR uses, with published round constants / MDS matrix
  for that field and width; constraints per permutation round added to
  the trace (expect trace width and proving time to grow measurably —
  measure, don't guess).
- Larger Merkle tree (depth >= 20) with incremental root updates and
  root history window so withdrawals against recent roots still verify.
- Nullifier derivation domain-separated from commitment derivation.
- Independent review of the circuit before any "private" marketing claim;
  anonymity set size and fixed denomination remain fundamental limits.

Acceptance evidence: known-answer tests against reference Poseidon
vectors for the chosen parameters; deposit/withdraw proof prove+verify
timings at depth 20; double-spend and wrong-secret rejection unchanged;
3-validator root/nullifier convergence.

## 2. Real Ethereum light client for the bridge

Today (Phase 6): test-external-chain header verification + Merkle
inclusion + threshold signatures from a configured checkpoint. This is
NOT an Ethereum light client and must not be described as one.

Real version requires:
- Sync-committee light client (Altair+): bootstrap from a trusted
  checkpoint, sync committee period updates with BLS aggregate signature
  verification (needs a BLS12-381 verify path in-node; ark-bls12-381 is
  already a dependency but unused for this), finality branch Merkle
  proofs against execution payload roots.
- Execution-layer receipt/state proofs (Merkle-Patricia) for the lock
  event, bound to chain id, contract address, and amount/recipient.
- Weak-subjectivity checkpoint policy and staleness limits documented;
  relayer is untrusted (anyone may submit updates/proofs).
- Unlock path gated by the same proof machinery (Phase 6 gap).

Acceptance evidence: verify a real mainnet/testnet finalized header
chain segment from a checkpoint fixture (recorded data, no live RPC
trust), reject tampered sync-committee signatures and stale checkpoints,
mint only against a proven lock receipt; replay rejected.

## 3. ML-DSA (FIPS 204) migration for PQ signatures

Today: node tx v2 uses pre-standard Dilithium2 via pqcrypto-dilithium;
wallet has no PQ signing. Phase 6 verified ML-DSA-44 signatures do NOT
verify under Dilithium2 verification (different padding/domain), so a
wallet-only change would produce signatures the node rejects.

Real version requires:
- Node: add ML-DSA-44 (FIPS 204) verification as tx v3 (or versioned
  pq_algorithm field), keep Dilithium2 verification for historical txs;
  address derivation must domain-separate algorithm versions.
- Wallet: ML-DSA keygen/sign via a maintained implementation
  (WASM or native helper), encrypted keyfile format version bump.
- Migration window: both algorithms accepted, then Dilithium2 signing
  deprecated by height; document key rotation for existing PQ accounts.

Acceptance evidence: FIPS 204 known-answer vectors pass in node and
wallet; cross-implementation sign (wallet) -> verify (node) and reverse;
old Dilithium2 tx still verifies; wrong-algorithm signature rejected.
