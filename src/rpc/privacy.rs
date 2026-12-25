// ZRAX privacy module: the shielded pool only.
//
// The legacy `PrivacyService` surface (`/privacy/tx/*`,
// `/privacy/contract/*`, `/privacy/keys/viewing`, `/privacy/stats`)
// was REMOVED (batch 6, area B): it had no ZK, no real encryption
// (XOR with constant keys), and placeholder proofs, and its
// semantics (arbitrary-amount private transfers, encrypted private
// contracts with viewing keys) cannot be soundly mapped onto the
// fixed-denomination shielded pool below. Rather than keep a 501
// stub claiming a feature, those routes/types are gone; requests
// to them 404. The real privacy surface is the shielded pool
// (`/shielded/*`, gated OFF by default behind
// `NUSA_ENABLE_EXPERIMENTAL_ZK=true`; see its section docs for
// construction and honest limits). Route/module-op wiring and
// balance debit/credit are in server.rs.

/// Whether experimental ZK features (ShieldedPool and ZkRollup, whose
/// arithmetization/Poseidon2 circuits remain partial) are enabled. Default OFF.
pub fn resolve_experimental_zk(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let norm = v.trim().to_ascii_lowercase();
        norm == "1" || norm == "true" || norm == "yes"
    })
    .unwrap_or(false)
}
pub fn experimental_zk_enabled() -> bool {
    resolve_experimental_zk(std::env::var("NUSA_ENABLE_EXPERIMENTAL_ZK").ok().as_deref())
}

// ===== Phase 6: shielded pool (real, fixed denomination) =====
//
// A Tornado-style fixed-denomination pool proved with the zkVM v2
// STARK. This is pure state logic: balance debit/credit and route /
// module-op wiring are the coordinator's (server.rs). Suggested
// escrow account: `system:shielded-pool` (deposit debits the sender
// `denomination` base units into escrow; withdraw credits the
// recipient `denomination` from escrow, atomically with
// `apply_withdraw`).
//
// ## Construction (batch 24, v2 binding)
//
// Field: Goldilocks p = 2^64 - 2^32 + 1 (zkvm_real). Secret is two
// field elements (s0, s1), generated locally and never sent to the
// node. The zkVM guest can only evaluate field arithmetic, so the
// Merkle leaf/nullifier inside the proof remain algebraic:
//
//   H(a, b)      = ((a + C1)^2 + b)^2 + C2        (Merkle node hash)
//   leaf         = ((s0 + DC1)^2 + s1)^2 + DC2
//   nullifier    = ((s0 + DN1)^2 + s1)^2 + DN2
//
// ALONE that leaf is NOT binding (audit batch 21): one equation,
// two unknowns — an attacker picks s0 and solves s1 to match any
// victim leaf, and the algebraic proof verifies. Batch 24 therefore
// does NOT rely on it for authorization. Every deposit record also
// stores, bound in the same replicated deposit op:
//
//   hash_commitment = BLAKE3-derive-key(
//       "nusa shielded hash commitment v2 2026",
//       secret_bytes || denomination_le || auth_pubkey)   (32 bytes)
//   auth_pubkey     = Ed25519 public key of the signing key derived
//       from the secret + denomination under a separate BLAKE3
//       derive-key context (see `auth_signing_key`).
//
// Withdraw must (a) present a valid guest proof whose public inputs
// bind [root, nullifier, recipient_field, leaf_index] — the guest
// asserts the Merkle direction bits encode exactly `leaf_index`, so
// a proof for one leaf cannot be presented as another leaf — and
// (b) present an Ed25519 signature by the record's `auth_pubkey`
// over (denomination, root, nullifier, recipient, leaf_index).
// Solving s1 gives the attacker neither the victim's signing key
// nor a signature the registry accepts, so the forgery fails at
// `verify_withdraw` before the nullifier is consumed (adversarial
// test `forged_algebraic_secret_cannot_withdraw`).
//
// Merkle tree depth 10 (capacity 1024 deposits), empty leaves are 0.
// Double-spend is rejected via the used-nullifier set. Historical
// roots are accepted.
//
// ## Migration / versioning
//
// Snapshot format is v2 (leaves + hash commitments + auth pubkeys).
// v1 snapshots (algebraic-only commitments) are REJECTED on
// restore: old commitments are invalid under v2 and cannot be
// withdrawn; any v1 escrow needs a fresh v2 deposit / manual
// operator recovery. There is no silent upgrade path, by design.
//
// ## Honest limits
//
// * OFF by default behind `NUSA_ENABLE_EXPERIMENTAL_ZK=true`;
//   production must keep it OFF (fail-closed) until an external
//   audit and a real unlinkable construction (audited Poseidon2 /
//   hash-in-circuit) exist. Enabling is a local-testing decision.
// * The v2 signature check makes withdraw LINKABLE to its deposit
//   record (leaf_index + auth_pubkey are public): this pool does
//   NOT provide Tornado-style unlinkability/anonymity in v2. It is
//   an authorization-binding fix, not a privacy proof. Do not
//   market it as private.
// * The algebraic leaf/nullifier/Merkle hash is a custom 2-round
//   squaring construction, NOT an audited hash; single Goldilocks
//   outputs (~64 bits) bound collision resistance near 2^32. The
//   BLAKE3 hash commitment + Ed25519 signature are the binding
//   authorization layer; the algebraic layer only ties the proof
//   to a leaf position.
// * Secret entropy is capped at ~126 bits (two field elements);
//   losing the secret loses the deposit; anyone with the secret can
//   withdraw to any recipient.
// * Pool fills at 1024 deposits; epoch/pool rotation is future work.
// * Proving must happen locally (CLI `zkvm_prove shielded-withdraw`);
//   sending the secret to a node to prove would destroy what
//   confidentiality remains.

use crate::rpc::zkvm_real::{self, Instruction};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const SHIELDED_TREE_DEPTH: usize = 10;
pub const SHIELDED_CAPACITY: usize = 1 << SHIELDED_TREE_DEPTH; // 1024
/// 1 ZRAX in base units (1 ZRAX = 1_000_000_000_000 units, the
/// chain-wide convention).
pub const DEFAULT_SHIELDED_DENOMINATION: u128 = 1_000_000_000_000;
pub const SHIELDED_ESCROW_ACCOUNT: &str = "system:shielded-pool";

const H_C1: u64 = 11_400_714_819_323_198_485;
const H_C2: u64 = 14_029_467_366_897_019_727;
const DC1: u64 = 7_919_390_753_102_475_331;
const DC2: u64 = 10_172_463_891_556_784_209;
const DN1: u64 = 13_501_238_774_609_182_557;
const DN2: u64 = 5_634_129_087_345_610_923;
const OUTPUT_K: u64 = 2_654_435_761;
const OUTPUT_K_INDEX: u64 = 1_000_003;

/// Denomination from env `SHIELDED_DENOMINATION_BASE_UNITS`
/// (positive integer base units), default 1 ZRAX. Must be identical
/// on all validators.
pub fn resolve_denomination(raw: Option<&str>) -> u128 {
    raw.and_then(|v| v.trim().parse::<u128>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(19_000_000_000_000_000_000))
        .unwrap_or(DEFAULT_SHIELDED_DENOMINATION)
}
pub fn denomination_from_env() -> u128 {
    resolve_denomination(
        std::env::var("SHIELDED_DENOMINATION_BASE_UNITS")
            .ok()
            .as_deref(),
    )
}

/// Merkle node hash H(a,b) = ((a+C1)^2 + b)^2 + C2 (mod p).
pub fn hash_pair(a: u64, b: u64) -> u64 {
    let t = zkvm_real::fe_add(zkvm_real::fe_square(zkvm_real::fe_add(a, H_C1)), b);
    zkvm_real::fe_add(zkvm_real::fe_square(t), H_C2)
}

fn hash_secret(secret: [u64; 2], d1: u64, d2: u64) -> u64 {
    let t = zkvm_real::fe_add(
        zkvm_real::fe_square(zkvm_real::fe_add(secret[0], d1)),
        secret[1],
    );
    zkvm_real::fe_add(zkvm_real::fe_square(t), d2)
}

/// Algebraic Merkle leaf for a secret. NOT binding on its own
/// (one equation, two unknowns — see module docs); authorization
/// comes from the hash commitment + Ed25519 auth signature stored
/// with the deposit record. Keep the secret private.
pub fn algebraic_leaf(secret: [u64; 2]) -> u64 {
    hash_secret(secret, DC1, DC2)
}

fn secret_bytes(secret: [u64; 2]) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&secret[0].to_le_bytes());
    bytes[8..].copy_from_slice(&secret[1].to_le_bytes());
    bytes
}

/// Ed25519 signing key derived from the shielded secret +
/// denomination (BLAKE3 derive-key, domain-separated). Local only;
/// the node only ever sees `auth_pubkey` and signatures.
pub fn auth_signing_key(secret: [u64; 2], denomination: u128) -> SigningKey {
    let mut material = Vec::with_capacity(16 + 16);
    material.extend_from_slice(&secret_bytes(secret));
    material.extend_from_slice(&denomination.to_le_bytes());
    let seed = blake3::derive_key("nusa shielded auth signing key v2 2026", &material);
    SigningKey::from_bytes(&seed)
}

/// Public auth key stored in the deposit record.
pub fn auth_pubkey(secret: [u64; 2], denomination: u128) -> [u8; 32] {
    auth_signing_key(secret, denomination)
        .verifying_key()
        .to_bytes()
}

/// Standard hash commitment binding secret + amount (denomination)
/// + auth pubkey: BLAKE3 derive-key, 32 bytes. Stored in the
/// deposit record next to the algebraic leaf; a forged algebraic
/// secret (solved s1) does not reproduce it.
pub fn hash_commitment(secret: [u64; 2], denomination: u128) -> [u8; 32] {
    let mut material = Vec::with_capacity(16 + 16 + 32);
    material.extend_from_slice(&secret_bytes(secret));
    material.extend_from_slice(&denomination.to_le_bytes());
    material.extend_from_slice(&auth_pubkey(secret, denomination));
    blake3::derive_key("nusa shielded hash commitment v2 2026", &material)
}

/// Canonical message the auth key signs for a withdraw. Binds
/// denomination, root, nullifier, recipient, and leaf index, so a
/// signature cannot be replayed for another recipient/leaf/root.
pub fn withdraw_auth_message(
    denomination: u128,
    root: u64,
    nullifier: u64,
    recipient: &str,
    leaf_index: usize,
) -> Vec<u8> {
    let mut msg = b"nusa-shielded-withdraw-auth:v2".to_vec();
    msg.extend_from_slice(&denomination.to_le_bytes());
    msg.extend_from_slice(&root.to_le_bytes());
    msg.extend_from_slice(&nullifier.to_le_bytes());
    msg.extend_from_slice(&(recipient.len() as u64).to_le_bytes());
    msg.extend_from_slice(recipient.as_bytes());
    msg.extend_from_slice(&(leaf_index as u64).to_le_bytes());
    msg
}

/// Sign a withdraw locally with the secret-derived auth key.
pub fn sign_withdraw_auth(
    secret: [u64; 2],
    denomination: u128,
    root: u64,
    nullifier: u64,
    recipient: &str,
    leaf_index: usize,
) -> [u8; 64] {
    auth_signing_key(secret, denomination)
        .sign(&withdraw_auth_message(
            denomination,
            root,
            nullifier,
            recipient,
            leaf_index,
        ))
        .to_bytes()
}

/// Nullifier revealed at withdraw; unlinkable to the commitment
/// without the secret (subject to the hash limits above).
pub fn nullifier(secret: [u64; 2]) -> u64 {
    hash_secret(secret, DN1, DN2)
}

/// Derive a secret from arbitrary bytes (e.g. a wallet seed):
/// sha256 domain-separated, two u64 chunks reduced mod p. Entropy is
/// capped by the input and by ~126 bits of field space.
pub fn derive_secret(seed: &[u8]) -> [u64; 2] {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-shielded-secret:v1");
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = [0u64; 2];
    for i in 0..2 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&digest[i * 8..i * 8 + 8]);
        out[i] = u64::from_le_bytes(buf) % zkvm_real::MODULUS;
    }
    out
}

/// Generate a fresh secret from the OS CSPRNG (/dev/urandom).
pub fn generate_secret() -> Result<[u64; 2], String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("cannot read /dev/urandom: {}", e))?;
    Ok(derive_secret(&bytes))
}

/// Secret as 32 hex chars (s0 || s1, little-endian). This is a
/// bearer credential: store like a private key.
pub fn secret_to_hex(secret: [u64; 2]) -> String {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&secret[0].to_le_bytes());
    bytes[8..].copy_from_slice(&secret[1].to_le_bytes());
    hex::encode(bytes)
}

pub fn secret_from_hex(s: &str) -> Result<[u64; 2], String> {
    let bytes = hex::decode(s.trim().trim_start_matches("0x"))
        .map_err(|_| "secret is not valid hex".to_string())?;
    if bytes.len() != 16 {
        return Err(format!(
            "secret must be 16 bytes (32 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u64; 2];
    for i in 0..2 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
        out[i] = u64::from_le_bytes(buf);
        if out[i] >= zkvm_real::MODULUS {
            return Err("secret element is not a field element".to_string());
        }
    }
    Ok(out)
}

/// Field element binding a recipient address into the proof:
/// sha256("nusa-shielded-recipient:v1" || address), first 8 bytes
/// little-endian mod p.
pub fn recipient_field(recipient: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-shielded-recipient:v1");
    hasher.update(recipient.as_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(buf) % zkvm_real::MODULUS
}

/// Public inputs for the withdraw guest: [root, nullifier,
/// recipient_field, leaf_index]. The guest asserts the Merkle
/// direction bits encode exactly `leaf_index` (batch 24), tying
/// the proof to one deposit record.
pub fn withdraw_public_inputs(
    root: u64,
    nullifier: u64,
    recipient: &str,
    leaf_index: usize,
) -> [u64; 4] {
    [
        root,
        nullifier,
        recipient_field(recipient),
        leaf_index as u64,
    ]
}

/// Expected guest output:
/// nullifier*K + recipient_field + root + leaf_index*K_INDEX.
pub fn withdraw_output(root: u64, nullifier: u64, recipient: &str, leaf_index: usize) -> u64 {
    zkvm_real::fe_add(
        zkvm_real::fe_add(
            zkvm_real::fe_add(
                zkvm_real::fe_mul(nullifier, OUTPUT_K),
                recipient_field(recipient),
            ),
            root,
        ),
        zkvm_real::fe_mul(leaf_index as u64, OUTPUT_K_INDEX),
    )
}

/// The fixed withdraw guest program (zkVM v2). Witness: initial
/// acc = s0 (private), mem[0] = s1 (private), mem[8..18] = Merkle
/// siblings (private), mem[18..28] = direction bits (private,
/// 1 = node is right child). Batch 24: the guest also accumulates
/// `index = sum(dir_i * 2^i)` in mem[28] (mem[29] = running power
/// of two) and asserts it equals public input 3 (`leaf_index`), so
/// the proof is tied to exactly one deposit record. All other
/// initial memory cells are public zero. See
/// `build_withdraw_witness`.
pub fn withdraw_program() -> Vec<Instruction> {
    use zkvm_real::*;
    let mut spec: Vec<(u8, u64)> = vec![
        (OP_STORE, 3),  // save s0
        (OP_ADDI, DC1), // algebraic leaf
        (OP_SQUARE, 0),
        (OP_ADDM, 0), // + s1
        (OP_SQUARE, 0),
        (OP_ADDI, DC2),
        (OP_STORE, 1), // node = leaf
        (OP_LOADI, 0),
        (OP_STORE, 2), // counter = 0
        (OP_LOADI, 0),
        (OP_STORE, 28), // index = 0
        (OP_LOADI, 1),
        (OP_STORE, 29), // pow2 = 1
    ];
    let loop_head = spec.len() as u64;
    spec.extend_from_slice(&[
        (OP_LOAD, 2), // loop head
        (OP_ADDI, MODULUS - 10),
        (OP_JZ, 0), // done after 10 levels (patched)
    ]);
    let jz_pos = spec.len() - 1;
    spec.extend_from_slice(&[
        (OP_LOAD, 2), // sibling = mem[8+counter]
        (OP_ADDI, 8),
        (OP_SETADDR, 0),
        (OP_LOADIND, 0),
        (OP_STORE, 6),
        (OP_LOAD, 2), // dir = mem[18+counter]
        (OP_ADDI, 18),
        (OP_SETADDR, 0),
        (OP_LOADIND, 0),
        (OP_STORE, 7),
        (OP_LOAD, 7), // index += dir * pow2
        (OP_MULM, 29),
        (OP_ADDM, 28),
        (OP_STORE, 28),
        (OP_LOAD, 29), // pow2 *= 2
        (OP_ADDM, 29),
        (OP_STORE, 29),
        (OP_LOAD, 6), // left = node + dir*(sib-node)
        (OP_SUBM, 1),
        (OP_MULM, 7),
        (OP_ADDM, 1),
        (OP_STORE, 4),
        (OP_LOAD, 6), // right = sib + node - left
        (OP_ADDM, 1),
        (OP_SUBM, 4),
        (OP_STORE, 5),
        (OP_LOAD, 4), // node = H(left, right)
        (OP_ADDI, H_C1),
        (OP_SQUARE, 0),
        (OP_ADDM, 5),
        (OP_SQUARE, 0),
        (OP_ADDI, H_C2),
        (OP_STORE, 1),
        (OP_LOAD, 2), // counter++
        (OP_ADDI, 1),
        (OP_STORE, 2),
        (OP_JMP, loop_head),
    ]);
    let done = spec.len() as u64;
    spec[jz_pos].1 = done;
    spec.extend_from_slice(&[
        (OP_LOAD, 1),       // computed root
        (OP_ASSERT_EQR, 0), // == public root
        (OP_LOAD, 28),      // accumulated index
        (OP_ASSERT_EQR, 3), // == public leaf_index
        (OP_LOAD, 3),       // nullifier from s0, s1
        (OP_ADDI, DN1),
        (OP_SQUARE, 0),
        (OP_ADDM, 0),
        (OP_SQUARE, 0),
        (OP_ADDI, DN2),
        (OP_ASSERT_EQR, 1),  // == public nullifier
        (OP_MULI, OUTPUT_K), // output binding
        (OP_ADDR, 2),        // + recipient_field
        (OP_ADDR, 0),        // + root
        (OP_STORE, 30),
        (OP_MOVR, 3), // + leaf_index * K_INDEX
        (OP_MULI, OUTPUT_K_INDEX),
        (OP_ADDM, 30),
        (OP_HALT, 0),
    ]);
    spec.iter()
        .map(|(opcode, operand)| Instruction {
            opcode: *opcode,
            operand: *operand,
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePath {
    pub leaf_index: usize,
    pub siblings: [u64; SHIELDED_TREE_DEPTH],
    /// 1 = node is the right child at that level.
    pub dirs: [u64; SHIELDED_TREE_DEPTH],
    pub root: u64,
}

/// Build the private witness for a withdraw proof:
/// (initial_acc = s0, initial_mem, public_mem_mask).
pub fn build_withdraw_witness(
    secret: [u64; 2],
    path: &MerklePath,
) -> (
    u64,
    [u64; zkvm_real::MEM_CELLS],
    [bool; zkvm_real::MEM_CELLS],
) {
    let mut mem = [0u64; zkvm_real::MEM_CELLS];
    let mut mask = [true; zkvm_real::MEM_CELLS];
    mem[0] = secret[1];
    mask[0] = false;
    for i in 0..SHIELDED_TREE_DEPTH {
        mem[8 + i] = path.siblings[i];
        mask[8 + i] = false;
        mem[18 + i] = path.dirs[i];
        mask[18 + i] = false;
    }
    (secret[0], mem, mask)
}

#[derive(Debug, Clone)]
pub struct WithdrawProof {
    pub root: u64,
    pub nullifier: u64,
    pub recipient: String,
    pub leaf_index: usize,
    /// Ed25519 auth signature (hex on the wire) by the deposit
    /// record's auth key; see module docs.
    pub auth_signature: [u8; 64],
    pub proof_bytes: Vec<u8>,
    pub program_id: String,
    pub output: u64,
    pub prove_time_ms: u128,
}

/// Prove a withdraw locally. The secret and path never leave this
/// process; only the returned proof + public values go to the node.
pub fn prove_withdraw(
    secret: [u64; 2],
    path: &MerklePath,
    recipient: &str,
    denomination: u128,
) -> Result<WithdrawProof, String> {
    if recipient.trim().is_empty() {
        return Err("recipient must not be empty".to_string());
    }
    let program = withdraw_program();
    let null = nullifier(secret);
    let inputs = withdraw_public_inputs(path.root, null, recipient, path.leaf_index);
    let (initial_acc, mem, mask) = build_withdraw_witness(secret, path);
    let outcome = zkvm_real::prove_v2(&program, initial_acc, false, inputs, mem, mask)
        .map_err(|e| format!("withdraw proving failed (wrong secret/path?): {}", e))?;
    let expected_output = withdraw_output(path.root, null, recipient, path.leaf_index);
    if outcome.output != expected_output {
        return Err("internal error: guest output mismatch".to_string());
    }
    Ok(WithdrawProof {
        root: path.root,
        nullifier: null,
        recipient: recipient.to_string(),
        leaf_index: path.leaf_index,
        auth_signature: sign_withdraw_auth(
            secret,
            denomination,
            path.root,
            null,
            recipient,
            path.leaf_index,
        ),
        proof_bytes: outcome.proof_bytes,
        program_id: outcome.program_id,
        output: outcome.output,
        prove_time_ms: outcome.prove_time_ms,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositReceipt {
    pub leaf_index: usize,
    pub commitment: u64,
    pub hash_commitment: [u8; 32],
    pub root: u64,
    pub denomination: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawReceipt {
    pub nullifier: u64,
    pub root: u64,
    pub recipient: String,
    pub denomination: u128,
    pub verify_time_ms: u128,
}

/// Fixed-denomination shielded pool state. Serializable via
/// `snapshot`/`restore` for the module_state snapshot; `state_hash`
/// is deterministic over (denomination, leaves, used nullifiers).
#[derive(Debug, Clone)]
pub struct ShieldedPool {
    denomination: u128,
    leaves: Vec<u64>,
    /// v2 binding records, parallel to `leaves`.
    hash_commitments: Vec<[u8; 32]>,
    auth_pubkeys: Vec<[u8; 32]>,
    roots: Vec<u64>, // roots[i] = root after deposit i
    nullifiers: BTreeSet<u64>,
    experimental_zk: bool,
}

impl ShieldedPool {
    pub fn new(denomination: u128) -> Self {
        assert!(denomination > 0, "denomination must be positive");
        ShieldedPool {
            denomination,
            leaves: Vec::new(),
            hash_commitments: Vec::new(),
            auth_pubkeys: Vec::new(),
            roots: Vec::new(),
            nullifiers: BTreeSet::new(),
            experimental_zk: experimental_zk_enabled(),
        }
    }

    pub fn from_env() -> Self {
        Self::new(denomination_from_env())
    }

    pub fn is_experimental_zk_enabled(&self) -> bool {
        self.experimental_zk
    }

    #[cfg(test)]
    pub fn with_experimental_zk(mut self, enabled: bool) -> Self {
        self.experimental_zk = enabled;
        self
    }

    #[cfg(test)]
    pub fn set_experimental_zk(&mut self, enabled: bool) {
        self.experimental_zk = enabled;
    }

    pub fn denomination(&self) -> u128 {
        self.denomination
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    pub fn used_nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }

    pub fn is_nullifier_used(&self, nullifier: u64) -> bool {
        self.nullifiers.contains(&nullifier)
    }

    /// Current root (empty-tree root when no deposits).
    pub fn root(&self) -> u64 {
        self.roots
            .last()
            .copied()
            .unwrap_or_else(|| Self::compute_root(&[]))
    }

    fn compute_root(leaves: &[u64]) -> u64 {
        let mut level = vec![0u64; SHIELDED_CAPACITY];
        level[..leaves.len()].copy_from_slice(leaves);
        for _ in 0..SHIELDED_TREE_DEPTH {
            level = level
                .chunks(2)
                .map(|pair| hash_pair(pair[0], pair[1]))
                .collect();
        }
        level[0]
    }

    /// Add a deposit record: algebraic leaf + BLAKE3 hash
    /// commitment (secret+denomination+auth pubkey) + Ed25519 auth
    /// pubkey, bound together in this one record (batch 24).
    /// Coordinator must debit the sender `denomination` into escrow
    /// in the same atomic step. Rejects zero/non-field/duplicate
    /// leaves, zero/duplicate hash commitments, invalid/duplicate
    /// auth pubkeys, and a full pool.
    pub fn deposit(
        &mut self,
        commitment: u64,
        hash_commitment: [u8; 32],
        auth_pubkey: [u8; 32],
    ) -> Result<DepositReceipt, String> {
        if !self.experimental_zk {
            return Err(
                "Shielded pool is disabled by default (experimental, not unlinkable in v2; set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing only)"
                    .to_string(),
            );
        }
        if commitment == 0 || commitment >= zkvm_real::MODULUS {
            return Err("commitment must be a nonzero field element".to_string());
        }
        if hash_commitment == [0u8; 32] {
            return Err("hash_commitment must be a nonzero 32-byte BLAKE3 commitment".to_string());
        }
        VerifyingKey::from_bytes(&auth_pubkey)
            .map_err(|_| "auth_pubkey is not a valid Ed25519 public key".to_string())?;
        if self.leaves.len() >= SHIELDED_CAPACITY {
            return Err(format!(
                "shielded pool full ({} deposits); epoch rotation not implemented",
                SHIELDED_CAPACITY
            ));
        }
        if self.leaves.contains(&commitment)
            || self.hash_commitments.contains(&hash_commitment)
            || self.auth_pubkeys.contains(&auth_pubkey)
        {
            return Err(
                "duplicate deposit record (same secret deposited twice would lock funds)"
                    .to_string(),
            );
        }
        let leaf_index = self.leaves.len();
        self.leaves.push(commitment);
        self.hash_commitments.push(hash_commitment);
        self.auth_pubkeys.push(auth_pubkey);
        let root = Self::compute_root(&self.leaves);
        self.roots.push(root);
        Ok(DepositReceipt {
            leaf_index,
            commitment,
            hash_commitment,
            root,
            denomination: self.denomination,
        })
    }

    /// Convenience deposit deriving the v2 record from a secret
    /// (client-side helper; the node route takes the three public
    /// values, never the secret).
    pub fn deposit_secret(&mut self, secret: [u64; 2]) -> Result<DepositReceipt, String> {
        let denomination = self.denomination;
        self.deposit(
            algebraic_leaf(secret),
            hash_commitment(secret, denomination),
            auth_pubkey(secret, denomination),
        )
    }

    /// Merkle path for a leaf, for local withdraw proving. The node
    /// may serve this publicly: siblings/dirs reveal only the leaf
    /// index, which the depositor already knows.
    pub fn merkle_path(&self, leaf_index: usize) -> Result<MerklePath, String> {
        if leaf_index >= self.leaves.len() {
            return Err(format!(
                "leaf index {} out of range ({} leaves)",
                leaf_index,
                self.leaves.len()
            ));
        }
        let mut level = vec![0u64; SHIELDED_CAPACITY];
        level[..self.leaves.len()].copy_from_slice(&self.leaves);
        let mut siblings = [0u64; SHIELDED_TREE_DEPTH];
        let mut dirs = [0u64; SHIELDED_TREE_DEPTH];
        let mut idx = leaf_index;
        for depth in 0..SHIELDED_TREE_DEPTH {
            siblings[depth] = level[idx ^ 1];
            dirs[depth] = (idx & 1) as u64;
            level = level
                .chunks(2)
                .map(|pair| hash_pair(pair[0], pair[1]))
                .collect();
            idx /= 2;
        }
        Ok(MerklePath {
            leaf_index,
            siblings,
            dirs,
            root: level[0],
        })
    }

    /// Verify a withdraw against pool state without mutating it.
    /// Checks, in order: experimental gate, recipient, nullifier
    /// field/unused, known historical root, leaf_index in range,
    /// Ed25519 auth signature by that record's auth pubkey over
    /// (denomination, root, nullifier, recipient, leaf_index) —
    /// this is the binding check a forged algebraic secret fails —
    /// then the STARK proof for the fixed guest with public inputs
    /// [root, nullifier, recipient_field, leaf_index].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_withdraw(
        &self,
        proof_bytes: &[u8],
        root: u64,
        nullifier: u64,
        recipient: &str,
        leaf_index: usize,
        auth_signature: &[u8; 64],
    ) -> Result<u128, String> {
        // Batch 64: explicit proof size cap at submit entry,
        // before any state/signature/STARK work.
        if proof_bytes.len() > zkvm_real::MAX_STARK_PROOF_BYTES {
            return Err(format!(
                "proof exceeds maximum {} bytes",
                zkvm_real::MAX_STARK_PROOF_BYTES
            ));
        }
        if !self.experimental_zk {
            return Err(
                "Shielded withdraw is disabled by default (experimental, not unlinkable in v2; set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing only)"
                    .to_string(),
            );
        }
        if recipient.trim().is_empty() {
            return Err("recipient must not be empty".to_string());
        }
        if nullifier >= zkvm_real::MODULUS {
            return Err("nullifier is not a field element".to_string());
        }
        if !self.roots.contains(&root) {
            return Err("unknown root (not a historical pool root)".to_string());
        }
        if self.nullifiers.contains(&nullifier) {
            return Err("nullifier already used (double-spend)".to_string());
        }
        let record_pubkey = self.auth_pubkeys.get(leaf_index).ok_or_else(|| {
            format!(
                "leaf index {} out of range ({} deposits)",
                leaf_index,
                self.leaves.len()
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(record_pubkey)
            .map_err(|_| "stored auth_pubkey is invalid".to_string())?;
        verifying_key
            .verify(
                &withdraw_auth_message(
                    self.denomination,
                    root,
                    nullifier,
                    recipient,
                    leaf_index,
                ),
                &Signature::from_bytes(auth_signature),
            )
            .map_err(|_| {
                "withdraw auth signature does not match the deposit record                  (hash-commitment binding check failed)"
                    .to_string()
            })?;
        let program = withdraw_program();
        let inputs = withdraw_public_inputs(root, nullifier, recipient, leaf_index);
        let output = withdraw_output(root, nullifier, recipient, leaf_index);
        let (_, mem, mask) = build_withdraw_witness(
            [0, 0],
            &MerklePath {
                leaf_index,
                siblings: [0; SHIELDED_TREE_DEPTH],
                dirs: [0; SHIELDED_TREE_DEPTH],
                root,
            },
        );
        // Private cells are masked out; mem values there are ignored.
        zkvm_real::verify_proof_v2(&program, None, None, inputs, output, mem, mask, proof_bytes)
    }

    /// Verify + mark nullifier used, atomically from the pool's
    /// perspective. Coordinator credits `denomination` from escrow
    /// to the recipient in the same step; if crediting can fail,
    /// check that first (this call consumes the nullifier).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_withdraw(
        &mut self,
        proof_bytes: &[u8],
        root: u64,
        nullifier: u64,
        recipient: &str,
        leaf_index: usize,
        auth_signature: &[u8; 64],
    ) -> Result<WithdrawReceipt, String> {
        let verify_time_ms = self.verify_withdraw(
            proof_bytes,
            root,
            nullifier,
            recipient,
            leaf_index,
            auth_signature,
        )?;
        self.nullifiers.insert(nullifier);
        Ok(WithdrawReceipt {
            nullifier,
            root,
            recipient: recipient.to_string(),
            denomination: self.denomination,
            verify_time_ms,
        })
    }

    /// Deterministic state hash (hex sha256) over denomination,
    /// leaves in order, current root, and used nullifiers sorted.
    pub fn state_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"nusa-shielded-pool:v2");
        hasher.update(self.denomination.to_le_bytes());
        hasher.update((self.leaves.len() as u64).to_le_bytes());
        for (i, leaf) in self.leaves.iter().enumerate() {
            hasher.update(leaf.to_le_bytes());
            hasher.update(self.hash_commitments[i]);
            hasher.update(self.auth_pubkeys[i]);
        }
        hasher.update(self.root().to_le_bytes());
        hasher.update((self.nullifiers.len() as u64).to_le_bytes());
        for null in &self.nullifiers {
            hasher.update(null.to_le_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Versioned JSON snapshot (v2) for module_state persistence.
    /// Field elements/denomination are decimal strings; hash
    /// commitments/auth pubkeys are hex. v1 snapshots are rejected
    /// on restore (old algebraic-only commitments invalid).
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "v": 2,
            "denomination": self.denomination.to_string(),
            "leaves": self.leaves.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "hash_commitments": self.hash_commitments.iter().map(hex::encode).collect::<Vec<_>>(),
            "auth_pubkeys": self.auth_pubkeys.iter().map(hex::encode).collect::<Vec<_>>(),
            "roots": self.roots.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "nullifiers": self.nullifiers.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        })
    }

    /// Escrow obligation of the current pool state: every
    /// unspent note (leaf without a used nullifier) is backed
    /// by exactly `denomination` in `system:shielded-pool`
    /// (deposit debits before the leaf exists, withdraw pays
    /// from escrow atomically with the nullifier).
    pub fn escrow_obligation(&self) -> u128 {
        (self.leaves.len().saturating_sub(self.nullifiers.len()) as u128)
            .saturating_mul(self.denomination)
    }

    /// Restore a snapshot, fully replacing state. Validates field
    /// elements, uniqueness, capacity, and recomputes roots from
    /// leaves (stored roots must match the recomputed history).
    /// Ledger-unchecked variant for tests/local use; production
    /// restore paths must use `restore_with_escrow_balance`.
    pub fn restore(&mut self, v: serde_json::Value) -> Result<(), String> {
        self.restore_with_escrow_balance(v, u128::MAX)
    }

    /// Batch 68: restore with escrow-vs-ledger coverage — the
    /// snapshot's unspent-note obligation must not exceed the
    /// actual `system:shielded-pool` balance, checked before
    /// live state is touched (phantom leaves would otherwise
    /// withdraw other depositors' escrow). Also rejects
    /// nullifiers outnumbering leaves and denominations above
    /// the supply cap, neither of which a real pool can reach.
    pub fn restore_with_escrow_balance(
        &mut self,
        v: serde_json::Value,
        escrow_balance: u128,
    ) -> Result<(), String> {
        let parse_u64s = |key: &str| -> Result<Vec<u64>, String> {
            let arr = v
                .get(key)
                .and_then(|x| x.as_array())
                .ok_or_else(|| format!("shielded snapshot missing {}", key))?;
            arr.iter()
                .map(|x| {
                    x.as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .or_else(|| x.as_u64())
                        .ok_or_else(|| format!("shielded snapshot {} entry not a u64", key))
                })
                .collect()
        };
        if v.get("v").and_then(|x| x.as_u64()) != Some(2) {
            return Err(
                "unsupported shielded snapshot version: v1 algebraic-only commitments are invalid under batch 24 v2 binding (hash commitment + auth pubkey required); redeposit required"
                    .to_string(),
            );
        }
        let parse_hashes = |key: &str| -> Result<Vec<[u8; 32]>, String> {
            let arr = v
                .get(key)
                .and_then(|x| x.as_array())
                .ok_or_else(|| format!("shielded snapshot missing {}", key))?;
            arr.iter()
                .map(|x| {
                    let text = x
                        .as_str()
                        .ok_or_else(|| format!("shielded snapshot {} entry not hex", key))?;
                    let bytes = hex::decode(text.trim().trim_start_matches("0x"))
                        .map_err(|_| format!("shielded snapshot {} entry not hex", key))?;
                    <[u8; 32]>::try_from(bytes.as_slice())
                        .map_err(|_| format!("shielded snapshot {} entry not 32 bytes", key))
                })
                .collect()
        };
        let denomination: u128 = v
            .get("denomination")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok())
            .filter(|d: &u128| *d > 0)
            .ok_or_else(|| "shielded snapshot denomination invalid".to_string())?;
        let leaves = parse_u64s("leaves")?;
        let hash_commitments = parse_hashes("hash_commitments")?;
        let auth_pubkeys = parse_hashes("auth_pubkeys")?;
        let roots = parse_u64s("roots")?;
        let nullifiers = parse_u64s("nullifiers")?;
        if hash_commitments.len() != leaves.len() || auth_pubkeys.len() != leaves.len() {
            return Err("shielded snapshot binding-record length mismatch".to_string());
        }
        {
            let mut seen_hash = BTreeSet::new();
            let mut seen_key = BTreeSet::new();
            for (hash, key) in hash_commitments.iter().zip(auth_pubkeys.iter()) {
                if *hash == [0u8; 32] || !seen_hash.insert(*hash) {
                    return Err(
                        "shielded snapshot hash commitment invalid or duplicate".to_string()
                    );
                }
                if VerifyingKey::from_bytes(key).is_err() || !seen_key.insert(*key) {
                    return Err("shielded snapshot auth pubkey invalid or duplicate".to_string());
                }
            }
        }
        if leaves.len() > SHIELDED_CAPACITY {
            return Err("shielded snapshot exceeds pool capacity".to_string());
        }
        if roots.len() != leaves.len() {
            return Err("shielded snapshot roots/leaves length mismatch".to_string());
        }
        let mut seen = BTreeSet::new();
        for leaf in &leaves {
            if *leaf == 0 || *leaf >= zkvm_real::MODULUS || !seen.insert(*leaf) {
                return Err("shielded snapshot leaf invalid or duplicate".to_string());
            }
        }
        // Recompute root history and require it to match.
        let mut recomputed = Vec::with_capacity(leaves.len());
        for i in 0..leaves.len() {
            recomputed.push(Self::compute_root(&leaves[..=i]));
        }
        if recomputed != roots {
            return Err("shielded snapshot roots do not match leaves".to_string());
        }
        let mut null_set = BTreeSet::new();
        for null in nullifiers {
            if null >= zkvm_real::MODULUS || !null_set.insert(null) {
                return Err("shielded snapshot nullifier invalid or duplicate".to_string());
            }
        }
        if null_set.len() > leaves.len() {
            return Err(format!(
                "shielded snapshot nullifiers {} exceed leaves {}",
                null_set.len(),
                leaves.len()
            ));
        }
        // Literal MAX_SUPPLY (19M * 1e12): this file is also
        // compiled into the zkvm_prove bin crate without core.
        if denomination > 19_000_000_000_000_000_000u128 {
            return Err("shielded snapshot denomination exceeds MAX_SUPPLY".to_string());
        }
        let obligation = ((leaves.len() - null_set.len()) as u128)
            .checked_mul(denomination)
            .ok_or_else(|| "shielded snapshot obligation overflow".to_string())?;
        if obligation > escrow_balance {
            return Err(format!(
                "shielded snapshot unspent obligation {} exceeds escrow {} balance {} (phantom leaves)",
                obligation, SHIELDED_ESCROW_ACCOUNT, escrow_balance
            ));
        }
        self.denomination = denomination;
        self.leaves = leaves;
        self.hash_commitments = hash_commitments;
        self.auth_pubkeys = auth_pubkeys;
        self.roots = roots;
        self.nullifiers = null_set;
        Ok(())
    }
}

#[cfg(test)]
mod shielded_tests {
    use super::*;

    fn test_pool_with_secrets() -> (ShieldedPool, Vec<[u64; 2]>) {
        let mut pool = ShieldedPool::new(DEFAULT_SHIELDED_DENOMINATION).with_experimental_zk(true);
        let secrets: Vec<[u64; 2]> = (0..5)
            .map(|i| derive_secret(format!("test-secret-{}", i).as_bytes()))
            .collect();
        for secret in &secrets {
            pool.deposit_secret(*secret).unwrap();
        }
        (pool, secrets)
    }

    fn verify(pool: &ShieldedPool, proof: &WithdrawProof, recipient: &str) -> Result<u128, String> {
        pool.verify_withdraw(
            &proof.proof_bytes,
            proof.root,
            proof.nullifier,
            recipient,
            proof.leaf_index,
            &proof.auth_signature,
        )
    }

    fn apply(
        pool: &mut ShieldedPool,
        proof: &WithdrawProof,
        recipient: &str,
    ) -> Result<WithdrawReceipt, String> {
        pool.apply_withdraw(
            &proof.proof_bytes,
            proof.root,
            proof.nullifier,
            recipient,
            proof.leaf_index,
            &proof.auth_signature,
        )
    }

    #[test]
    fn c3_13_shielded_pool_disabled_by_default() {
        let mut pool = ShieldedPool {
            denomination: DEFAULT_SHIELDED_DENOMINATION,
            leaves: Vec::new(),
            hash_commitments: Vec::new(),
            auth_pubkeys: Vec::new(),
            roots: Vec::new(),
            nullifiers: BTreeSet::new(),
            experimental_zk: false,
        };
        let secret = derive_secret(b"disabled-default");
        assert!(pool.deposit_secret(secret).is_err());
        assert!(pool
            .verify_withdraw(&[], 1, 1, "nusa1alice", 0, &[0u8; 64])
            .unwrap_err()
            .contains("disabled"));
    }

    #[test]
    fn guest_program_matches_rust_mirror() {
        let (pool, secrets) = test_pool_with_secrets();
        let path = pool.merkle_path(2).unwrap();
        assert_eq!(path.root, pool.root());
        let program = withdraw_program();
        assert!(program.len() <= zkvm_real::MAX_V2_PROGRAM_LEN);
        zkvm_real::validate_program_v2(&program).unwrap();
        let inputs = withdraw_public_inputs(path.root, nullifier(secrets[2]), "nusa1recipient", 2);
        let (acc, mem, mask) = build_withdraw_witness(secrets[2], &path);
        let _ = mask;
        let exec = zkvm_real::execute_v2(&program, acc, inputs, mem).unwrap();
        assert_eq!(
            exec.output,
            withdraw_output(path.root, nullifier(secrets[2]), "nusa1recipient", 2)
        );
        // Wrong leaf_index public input: guest index assertion fails.
        let bad_inputs =
            withdraw_public_inputs(path.root, nullifier(secrets[2]), "nusa1recipient", 3);
        assert!(zkvm_real::execute_v2(&program, acc, bad_inputs, mem).is_err());
        println!(
            "shielded guest: {} instr, {} steps",
            program.len(),
            exec.steps
        );
    }

    #[test]
    fn deposit_withdraw_double_spend_and_binding() {
        let (mut pool, secrets) = test_pool_with_secrets();
        let denom = DEFAULT_SHIELDED_DENOMINATION;
        let path = pool.merkle_path(2).unwrap();
        let proof = prove_withdraw(secrets[2], &path, "nusa1alice", denom).unwrap();
        // Wrong recipient: signature + proof bound, verification fails.
        assert!(verify(&pool, &proof, "nusa1mallory").is_err());
        // Wrong root (unknown) and wrong nullifier rejected.
        assert!(pool
            .verify_withdraw(
                &proof.proof_bytes,
                proof.root + 1,
                proof.nullifier,
                "nusa1alice",
                proof.leaf_index,
                &proof.auth_signature
            )
            .is_err());
        assert!(pool
            .verify_withdraw(
                &proof.proof_bytes,
                proof.root,
                proof.nullifier + 1,
                "nusa1alice",
                proof.leaf_index,
                &proof.auth_signature
            )
            .is_err());
        // Tampered proof rejected (signature still valid).
        let mut tampered = proof.proof_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(pool
            .verify_withdraw(
                &tampered,
                proof.root,
                proof.nullifier,
                "nusa1alice",
                proof.leaf_index,
                &proof.auth_signature
            )
            .is_err());
        // Happy path + double-spend.
        let receipt = apply(&mut pool, &proof, "nusa1alice").unwrap();
        assert_eq!(receipt.denomination, denom);
        assert!(pool.is_nullifier_used(proof.nullifier));
        assert!(apply(&mut pool, &proof, "nusa1alice").is_err());
        // Historical root: proof made before a later deposit still verifies.
        let old_path = pool.merkle_path(0).unwrap();
        let proof0 = prove_withdraw(secrets[0], &old_path, "nusa1bob", denom).unwrap();
        pool.deposit_secret(derive_secret(b"later")).unwrap();
        assert_ne!(pool.root(), proof0.root);
        assert!(verify(&pool, &proof0, "nusa1bob").is_ok());
    }

    #[test]
    fn wrong_secret_cannot_prove() {
        let (pool, secrets) = test_pool_with_secrets();
        let denom = DEFAULT_SHIELDED_DENOMINATION;
        let path = pool.merkle_path(1).unwrap();
        assert!(prove_withdraw(secrets[3], &path, "nusa1alice", denom).is_err());
        assert!(prove_withdraw(derive_secret(b"nope"), &path, "nusa1alice", denom).is_err());
    }

    fn fe_pow(mut base: u64, mut exp: u64) -> u64 {
        let mut acc = 1u64;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = zkvm_real::fe_mul(acc, base);
            }
            base = zkvm_real::fe_square(base);
            exp >>= 1;
        }
        acc
    }

    /// Tonelli-Shanks sqrt mod Goldilocks (test-only attacker tool).
    fn fe_sqrt(n: u64) -> Option<u64> {
        if n == 0 {
            return Some(0);
        }
        let p = zkvm_real::MODULUS;
        if fe_pow(n, (p - 1) / 2) != 1 {
            return None;
        }
        // p - 1 = q * 2^s with q odd.
        let mut q = p - 1;
        let mut s = 0u32;
        while q.is_multiple_of(2) {
            q /= 2;
            s += 1;
        }
        let mut z = 2u64;
        while fe_pow(z, (p - 1) / 2) != p - 1 {
            z += 1;
        }
        let mut m = s;
        let mut c = fe_pow(z, q);
        let mut t = fe_pow(n, q);
        let mut r = fe_pow(n, q.div_ceil(2));
        loop {
            if t == 1 {
                return Some(r);
            }
            let mut i = 1u32;
            let mut t2 = zkvm_real::fe_square(t);
            while t2 != 1 {
                t2 = zkvm_real::fe_square(t2);
                i += 1;
                if i >= m {
                    return None;
                }
            }
            let b = fe_pow(c, 1u64 << (m - i - 1));
            m = i;
            c = zkvm_real::fe_square(b);
            t = zkvm_real::fe_mul(t, c);
            r = zkvm_real::fe_mul(r, b);
        }
    }

    #[test]
    fn forged_algebraic_secret_cannot_withdraw() {
        // Audit batch 21 attack: pick s0, solve s1 so the algebraic
        // leaf matches the victim's. The guest proof verifies, but
        // batch 24 registry binding (hash commitment + Ed25519 auth
        // signature for that record) must reject the withdraw.
        let (mut pool, secrets) = test_pool_with_secrets();
        let denom = DEFAULT_SHIELDED_DENOMINATION;
        let victim = secrets[2];
        let victim_leaf = algebraic_leaf(victim);
        let path = pool.merkle_path(2).unwrap();

        let attacker_s0 = 12_345u64;
        let inner = fe_sqrt(zkvm_real::fe_sub(victim_leaf, DC2))
            .expect("victim leaf - DC2 is a quadratic residue by construction");
        let attacker_s1 = zkvm_real::fe_sub(
            inner,
            zkvm_real::fe_square(zkvm_real::fe_add(attacker_s0, DC1)),
        );
        let forged = [attacker_s0, attacker_s1];
        assert_ne!(forged, victim);
        assert_eq!(
            algebraic_leaf(forged),
            victim_leaf,
            "algebraic forgery matches leaf"
        );
        // But the hash commitment / auth key do not match.
        assert_ne!(
            hash_commitment(forged, denom),
            hash_commitment(victim, denom)
        );
        assert_ne!(auth_pubkey(forged, denom), auth_pubkey(victim, denom));

        // Algebraic proof for the forged secret really does prove.
        let forged_proof = prove_withdraw(forged, &path, "nusa1mallory", denom).unwrap();
        // Registry rejects: signature is not by the victim record's key.
        let err = apply(&mut pool, &forged_proof, "nusa1mallory").unwrap_err();
        assert!(err.contains("auth signature"), "{}", err);
        assert!(!pool.is_nullifier_used(forged_proof.nullifier));

        // Attacker deposits their own record and presents the forged
        // proof as their own leaf_index with their own valid
        // signature: guest binds leaf_index, so this also fails.
        let attacker_secret = derive_secret(b"attacker-own");
        let own = pool.deposit_secret(attacker_secret).unwrap();
        let own_sig = sign_withdraw_auth(
            attacker_secret,
            denom,
            forged_proof.root,
            forged_proof.nullifier,
            "nusa1mallory",
            own.leaf_index,
        );
        assert!(pool
            .verify_withdraw(
                &forged_proof.proof_bytes,
                forged_proof.root,
                forged_proof.nullifier,
                "nusa1mallory",
                own.leaf_index,
                &own_sig,
            )
            .is_err());
        assert!(!pool.is_nullifier_used(forged_proof.nullifier));

        // Victim can still withdraw normally afterwards.
        let victim_proof = prove_withdraw(victim, &path, "nusa1victim", denom).unwrap();
        apply(&mut pool, &victim_proof, "nusa1victim").unwrap();
    }

    #[test]
    fn hash_commitment_binds_secret_and_amount() {
        let secret = derive_secret(b"bind-me");
        let base = hash_commitment(secret, DEFAULT_SHIELDED_DENOMINATION);
        assert_ne!(
            base,
            hash_commitment(secret, DEFAULT_SHIELDED_DENOMINATION * 2)
        );
        assert_ne!(
            base,
            hash_commitment(derive_secret(b"other"), DEFAULT_SHIELDED_DENOMINATION)
        );
        assert_eq!(base, hash_commitment(secret, DEFAULT_SHIELDED_DENOMINATION));
    }

    #[test]
    fn snapshot_restore_and_state_hash() {
        let (mut pool, secrets) = test_pool_with_secrets();
        let denom = DEFAULT_SHIELDED_DENOMINATION;
        let path = pool.merkle_path(4).unwrap();
        let proof = prove_withdraw(secrets[4], &path, "nusa1carol", denom).unwrap();
        apply(&mut pool, &proof, "nusa1carol").unwrap();
        let snap = pool.snapshot();
        assert_eq!(snap["v"], 2);
        let hash = pool.state_hash();
        let mut restored = ShieldedPool::new(1);
        restored.restore(snap.clone()).unwrap();
        assert_eq!(restored.state_hash(), hash);
        assert_eq!(restored.root(), pool.root());
        assert_eq!(restored.denomination(), pool.denomination());
        assert!(restored.is_nullifier_used(proof.nullifier));
        // Tampered snapshot rejected.
        let mut bad = snap.clone();
        bad["leaves"][0] = serde_json::json!("12345");
        assert!(ShieldedPool::new(1).restore(bad).is_err());
        // v1 algebraic-only snapshot rejected: old commitments invalid.
        let mut v1 = snap.clone();
        v1["v"] = serde_json::json!(1);
        let err = ShieldedPool::new(1).restore(v1).unwrap_err();
        assert!(err.contains("v1 algebraic-only"), "{}", err);
        // Deposit validation.
        assert!(pool
            .deposit(0, [1u8; 32], auth_pubkey(secrets[0], denom))
            .is_err());
        assert!(pool.deposit_secret(secrets[0]).is_err()); // duplicate record
        assert!(pool
            .deposit(
                zkvm_real::MODULUS,
                [1u8; 32],
                auth_pubkey(secrets[0], denom)
            )
            .is_err());
        assert!(pool
            .deposit(
                algebraic_leaf(derive_secret(b"fresh")),
                [0u8; 32],
                auth_pubkey(derive_secret(b"fresh"), denom)
            )
            .is_err()); // zero hash commitment
    }

    #[test]
    fn secret_hex_round_trip() {
        let secret = derive_secret(b"round-trip");
        assert_eq!(secret_from_hex(&secret_to_hex(secret)).unwrap(), secret);
        assert!(secret_from_hex("abcd").is_err());
    }

    #[test]
    fn batch68_restore_escrow_coverage_and_nullifier_bound() {
        let (pool, _secrets) = test_pool_with_secrets();
        let denom = DEFAULT_SHIELDED_DENOMINATION;
        // 5 leaves, 0 nullifiers: obligation 5 * denomination.
        assert_eq!(pool.escrow_obligation(), 5 * denom);
        let snap = pool.snapshot();
        // Escrow short by one denomination: phantom leaves rejected.
        assert!(ShieldedPool::new(1)
            .restore_with_escrow_balance(snap.clone(), 5 * denom - 1)
            .is_err());
        // Exact coverage restores.
        let mut restored = ShieldedPool::new(1);
        restored
            .restore_with_escrow_balance(snap.clone(), 5 * denom)
            .unwrap();
        assert_eq!(restored.escrow_obligation(), 5 * denom);
        // More nullifiers than leaves can never be a real pool.
        let mut bad = snap.clone();
        bad["nullifiers"] = serde_json::json!(["1", "2", "3", "4", "5", "6"]);
        assert!(ShieldedPool::new(1).restore(bad).is_err());
        // Denomination above supply cap rejected.
        let mut bad = snap;
        bad["denomination"] = serde_json::json!((19_000_000_000_000_000_000u128 + 1).to_string());
        assert!(ShieldedPool::new(1).restore(bad).is_err());
    }
}
