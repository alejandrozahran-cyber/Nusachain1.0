# Experimental STARK and ZK rollup maturity boundary

The custom zkVM uses the Winterfell 0.13 STARK prover and verifier
with Blake3 commitments and FRI. Its v1 accumulator arithmetic and
bounded v2 program, loop and memory model are not a general-purpose
RISC-V/EVM/WASM proof VM. Existing tests exercise valid and malformed
proofs, changed programs/inputs, bounded memory and control flow.
Batch compression covers two to five v1 executions in one v2 proof;
it is not recursive proof aggregation or block compression.

## Experimental L2 proof

The current `zk_batch_transition_program` computes a four-field
public arithmetic statement over previous/new root field
representations, batch ID and transaction count. It has no
transaction execution witness, and the root representations are not
full-width roots. Proof verification binds these public fields to
that program, **not** the full state-transition function (STF).
A genuine STARK is therefore not evidence of validity-rollup security.

For non-optimistic batches, the node separately executes the
transactions through the rollup VM and rejects a mismatched claimed
root. That execution and the L1 consensus remain the trust boundary;
the STARK does not replace either. The test
`zk_rollup_verifies_real_stark_validity_proof` exercises this boundary
with disposable in-memory balances. No mainnet, independent
validator or production-audit claim follows from local tests.

Keep experimental ZK rollups disabled by default. Before any
activation, require independently reviewed STF constraints and
canonical commitments to the full predecessor and resulting state,
ordered transactions, VM/version, chain and rollup identity, plus
data availability and independently verified L1 finality. Establish
soundness, explicit privacy properties, bounded malformed proof
handling, adversarial execution and recovery, and an independent
multi-host testnet and external cryptographic/security audit.
No new protocol or activation is proposed by these tests.

### Offline CLI artifact intake

The experimental local `zkvm_prove` command rejects missing, duplicate and
unsupported options, explicit versions other than 1/2 (without narrowing
casts), conflicting private input sources and memory options in v1. Program
files are limited to 512 KiB, initial-memory/path JSON to 64 KiB and private
input files to 128 bytes. Known links and special files are refused; use a
trusted, stable directory because portable descriptor checks are not a
filesystem sandbox against a hostile directory owner. JSON files reject duplicate decoded members at every object boundary. Parse errors do not
echo raw private witness text. These checks affect local CLI admission only,
not the proof system, on-chain verifier, privacy economics or activation.
