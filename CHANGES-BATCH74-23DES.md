# Batch 74 — EVM gap closure: BN254 pairing, Cancun gas, per-account state (23 Dec 2026)

Founder Zahran's direction (22 Dec checkpoint, confirmed
23 Dec): close the honest EVM gaps from batch 73. Tokenomics
unchanged (cap 19M = dev 2M + Founder 1M + public 16M,
BFT-only, reward 5 / halving 1.6M / 12s, dynamic UBI).
No QRIS/payments, no dynamic anti-spam fee, testnet/VPS
untouched, docs not reorganised.

## Pairing precompile 0x08 (EIP-197) — implemented

- Pure-Rust BN254 pairing, no new dependency: Fp2/Fp6/Fp12
  tower (xi = 9+i, twist y^2 = x^3 + 3/xi), Tate Miller loop
  over the group order with Jacobian line evaluation (line
  scaling factors and vertical denominators lie in Fp/Fp6
  and are killed by the final exponentiation), easy+hard
  final exponentiation (conjugation/inverse, p^2-Frobenius,
  ^((p^4-p^2+1)/r)).
- Validation per EIP-197: input length multiple of 192,
  coordinates < p, G1 on-curve (cofactor 1), G2 on-twist
  **and** in the prime-order subgroup (r*Q = infinity).
  Empty input returns 1; infinity pairs contribute 1;
  invalid input fails the call.
- Montgomery field multiplication replaces the generic
  double-and-add `mul_mod` on the BN254 path (ecAdd/ecMul
  benefit too); equivalence with the generic path is tested.
- Tested against the EIP-197 generator points, bilinearity
  identities (e(3G1,G2)·e(-G1,3G2) = 1), non-subgroup and
  off-curve rejection, and through `eth_call` simulation
  with exact gas (45,000 + 34,000/pair).

## BLAKE2f dispatch bug found and fixed

Batch 73 implemented BLAKE2f (0x09) but never routed the
precompile address to it, so calls failed. Now wired, with
the existing EIP-152 vector exercising the dispatch path
via the precompile entry point in the basics test.

## KZG 0x0a and BLS12-381 0x0b..=0x11 — fail-closed, honestly

- KZG point evaluation is **not** implemented: it needs a
  BLS12-381 pairing (different curve) plus the Ethereum
  trusted-setup ceremony point [s]G2. Vendoring that
  constant without a verified provenance chain against the
  official ceremony transcript risks silently wrong proof
  verification — worse than an honest call failure. Revisit
  only with ceremony parameters verified out-of-band and a
  tested BLS12-381 tower.
- BLS12-381 precompile addresses are now recognised so
  calls fail honestly (charged the EIP-2537 base cost)
  instead of succeeding as empty-account calls.

## Gas schedule — Cancun-era mainnet costs

- Opcode base costs corrected to Cancun values (STOP/
  RETURN/REVERT 0, env opcodes 2, PUSH0 2, BLOCKHASH 20,
  EXTCODECOPY 100 warm, …).
- Quadratic memory expansion C(a) = 3a + a^2/512 with
  word-aligned MSIZE (was linear, unaligned).
- SSTORE: EIP-2200 state pricing (20,000 set / 2,900 reset /
  100 dirty-or-noop) with the 2,300-gas sentry, EIP-3529
  refunds (4,800 clear, 19,900/2,800 restore), refund capped
  at gas_used/5, frame-rollback of the refund counter.
- New-account charges: value CALL to a dead account and
  SELFDESTRUCT to a dead beneficiary (+25,000).
- CREATE/CREATE2 initcode word cost 2/word (EIP-3860),
  CREATE2 hash words 6/word.
- Modexp gas is the exact EIP-2565 formula (was a
  simplified approximation).
- Exceptional halts consume all frame gas (INVALID
  included), matching Ethereum.
- Remaining deviations, stated plainly: no warm/cold access
  lists (warm price 100 charged for every access), no
  intrinsic transaction gas (fee remains the fixed wallet
  fee; `eth_estimateGas` adds 21,000 on top, receipt
  gas_used is execution gas), memory cap 1 MiB, call depth
  256, modexp operand cap 256 bytes, EIP-7883 (Fusaka)
  modexp repricing not adopted.

## EVM state performance — per-account, root-identical

- Stored format unchanged (one JSON value, version 1), so
  the Merkle leaf and state root for the same logical state
  are byte-identical to batch 73 — proven by test
  (incremental save == independently written full rebuild,
  and equal `module_state_hash` from both).
- Accounts parse on demand: the interpreter world is seeded
  with only loaded accounts and aborts with NeedAccount for
  untouched contract state (code/storage/existence), the
  bridge loads exactly that account and retries — same
  contract as balance loading since batch 73. Call-frame
  snapshot clones now cover touched accounts only.
- Saving mutates only changed account entries plus the new
  receipt in the stored JSON; untouched accounts/receipts
  are neither parsed nor re-serialised. `eth_getCode` /
  `eth_getStorageAt` / receipt lookup parse only the entry
  asked for; `batch_may_touch_evm` checks code presence
  without parsing storage.
- Remaining O(state) terms live in the generic module-state
  layer (value clone on load, dirty-leaf canonicalisation,
  KV flush). Per-account module-state rows would remove
  them but change the Merkle leaf set/root format — a
  coordinated-upgrade decision for the Founder, not taken
  unilaterally here.

## Consensus identity

- `EVM_SCHEME` bound into the consensus `config_hash`
  (pattern of batches 71/72): pre-batch-74 nodes compute
  different receipts/state for EVM transactions and are
  rejected at handshake instead of diverging. This also
  separates pre-73 nodes, whose EVM was never bound.

## Honest remaining gaps

- KZG 0x0a and BLS12-381 suite: fail-closed (above).
- Gas deviations listed above (warm/cold, intrinsic gas,
  caps). No blob transactions (BLOBHASH/BLOBBASEFEE halt).
- COINBASE still zero address, PREVRANDAO still previous
  block hash (batch 73, unchanged).
- Gates 1–2 (10 validators identical roots; safety with
  offline/equivocating validators) remain proven in-process
  only; measured finalized TPS remains ~149. Mainnet still
  requires gates, stable public testnet, external audit,
  independent validators.
- Founder decisions untouched: multisig signer addresses +
  threshold and Founder wallet, UBI provider, bridge
  withdraw, GameFi, public testnet, external audit, final
  min stake.
