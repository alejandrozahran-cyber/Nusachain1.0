// NUSA privacy module: the shielded pool only.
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
pub fn experimental_zk_enabled() -> bool {
    std::env::var("NUSA_ENABLE_EXPERIMENTAL_ZK")
        .map(|v| {
            let norm = v.trim().to_ascii_lowercase();
            norm == "1" || norm == "true" || norm == "yes"
        })
        .unwrap_or(false)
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
// ## Construction
//
// Field: Goldilocks p = 2^64 - 2^32 + 1 (zkvm_real). Secret is two
// field elements (s0, s1), generated locally by the wallet/CLI and
// never sent to the node. Algebraic hash (the exact computation the
// guest program performs):
//
//   H(a, b)      = ((a + C1)^2 + b)^2 + C2        (Merkle node hash)
//   commitment   = ((s0 + DC1)^2 + s1)^2 + DC2    (leaf)
//   nullifier    = ((s0 + DN1)^2 + s1)^2 + DN2
//
// Merkle tree depth 10 (capacity 1024 deposits), empty leaves are 0,
// root computed deterministically from the leaf list. Deposit adds
// a commitment; withdraw proves in zkVM v2 (guest program:
// `withdraw_program()`, fixed for all withdraws) knowledge of
// (s0, s1) and a Merkle path such that the leaf is the commitment
// above, the path folds to the public root, and the public
// nullifier is derived as above. Public inputs bind
// [root, nullifier, recipient_field, 0] and the output binds
// nullifier*K + recipient_field + root, so a proof cannot be
// replayed for a different recipient/root/nullifier. Double-spend
// is rejected via the used-nullifier set. Historical roots are
// accepted (a proof made before later deposits still verifies).
//
// ## Honest limits
//
// * The algebraic hash is a custom 2-round squaring construction,
//   NOT an audited hash (not Poseidon/Rescue, no cryptanalysis).
//   Outputs are single Goldilocks elements (~64 bits), so collision
//   resistance is birthday-bounded around 2^32 and preimage
//   resistance around 2^64 at best, likely less for this simple
//   polynomial. Treat as demo/research grade, not production
//   privacy for real value.
// * Anonymity set = number of deposits in the pool (max 1024),
//   further reduced by timing/amount correlation (fixed denomination
//   helps only if many users deposit). With few deposits there is
//   effectively no anonymity.
// * Secret entropy is capped at ~126 bits (two field elements);
//   losing the secret loses the deposit; anyone with the secret can
//   withdraw to any recipient.
// * Pool fills at 1024 deposits; epoch/pool rotation is future work.
// * Proving must happen locally (CLI `zkvm_prove shielded-withdraw`);
//   sending the secret to a node to prove would destroy privacy.

use crate::rpc::zkvm_real::{self, Instruction};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const SHIELDED_TREE_DEPTH: usize = 10;
pub const SHIELDED_CAPACITY: usize = 1 << SHIELDED_TREE_DEPTH; // 1024
/// 1 NUSA in base units (1 NUSA = 1_000_000_000_000 units, the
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

/// Denomination from env `SHIELDED_DENOMINATION_BASE_UNITS`
/// (positive integer base units), default 1 NUSA. Must be identical
/// on all validators.
pub fn denomination_from_env() -> u128 {
    std::env::var("SHIELDED_DENOMINATION_BASE_UNITS")
        .ok()
        .and_then(|v| v.trim().parse::<u128>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_SHIELDED_DENOMINATION)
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

/// Leaf commitment for a secret. Publish this at deposit; keep the
/// secret private.
pub fn commitment(secret: [u64; 2]) -> u64 {
    hash_secret(secret, DC1, DC2)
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
/// recipient_field, 0].
pub fn withdraw_public_inputs(root: u64, nullifier: u64, recipient: &str) -> [u64; 4] {
    [root, nullifier, recipient_field(recipient), 0]
}

/// Expected guest output: nullifier*K + recipient_field + root.
pub fn withdraw_output(root: u64, nullifier: u64, recipient: &str) -> u64 {
    zkvm_real::fe_add(
        zkvm_real::fe_add(zkvm_real::fe_mul(nullifier, OUTPUT_K), recipient_field(recipient)),
        root,
    )
}

/// The fixed withdraw guest program (zkVM v2, 55 instructions).
/// Witness: initial acc = s0 (private), mem[0] = s1 (private),
/// mem[8..18] = Merkle siblings (private), mem[18..28] = direction
/// bits (private, 1 = node is right child). All other initial
/// memory cells are public zero. See `build_withdraw_witness`.
pub fn withdraw_program() -> Vec<Instruction> {
    use zkvm_real::*;
    let spec: &[(u8, u64)] = &[
        (OP_STORE, 3),              // 0: save s0
        (OP_ADDI, DC1),             // 1: commitment
        (OP_SQUARE, 0),             // 2
        (OP_ADDM, 0),               // 3: + s1
        (OP_SQUARE, 0),             // 4
        (OP_ADDI, DC2),             // 5
        (OP_STORE, 1),              // 6: node = commitment
        (OP_LOADI, 0),              // 7
        (OP_STORE, 2),              // 8: counter = 0
        (OP_LOAD, 2),               // 9: loop head
        (OP_ADDI, MODULUS - 10),    // 10
        (OP_JZ, 42),                // 11: done after 10 levels
        (OP_LOAD, 2),               // 12: sibling = mem[8+counter]
        (OP_ADDI, 8),               // 13
        (OP_SETADDR, 0),            // 14
        (OP_LOADIND, 0),            // 15
        (OP_STORE, 6),              // 16
        (OP_LOAD, 2),               // 17: dir = mem[18+counter]
        (OP_ADDI, 18),              // 18
        (OP_SETADDR, 0),            // 19
        (OP_LOADIND, 0),            // 20
        (OP_STORE, 7),              // 21
        (OP_LOAD, 6),               // 22: left = node + dir*(sib-node)
        (OP_SUBM, 1),               // 23
        (OP_MULM, 7),               // 24
        (OP_ADDM, 1),               // 25
        (OP_STORE, 4),              // 26
        (OP_LOAD, 6),               // 27: right = sib + node - left
        (OP_ADDM, 1),               // 28
        (OP_SUBM, 4),               // 29
        (OP_STORE, 5),              // 30
        (OP_LOAD, 4),               // 31: node = H(left, right)
        (OP_ADDI, H_C1),            // 32
        (OP_SQUARE, 0),             // 33
        (OP_ADDM, 5),               // 34
        (OP_SQUARE, 0),             // 35
        (OP_ADDI, H_C2),            // 36
        (OP_STORE, 1),              // 37
        (OP_LOAD, 2),               // 38: counter++
        (OP_ADDI, 1),               // 39
        (OP_STORE, 2),              // 40
        (OP_JMP, 9),                // 41
        (OP_LOAD, 1),               // 42: computed root
        (OP_ASSERT_EQR, 0),         // 43: == public root
        (OP_LOAD, 3),               // 44: nullifier from s0, s1
        (OP_ADDI, DN1),             // 45
        (OP_SQUARE, 0),             // 46
        (OP_ADDM, 0),               // 47
        (OP_SQUARE, 0),             // 48
        (OP_ADDI, DN2),             // 49
        (OP_ASSERT_EQR, 1),         // 50: == public nullifier
        (OP_MULI, OUTPUT_K),        // 51: output binding
        (OP_ADDR, 2),               // 52: + recipient_field
        (OP_ADDR, 0),               // 53: + root
        (OP_HALT, 0),               // 54
    ];
    spec.iter()
        .map(|(opcode, operand)| Instruction { opcode: *opcode, operand: *operand })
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
) -> (u64, [u64; zkvm_real::MEM_CELLS], [bool; zkvm_real::MEM_CELLS]) {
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
) -> Result<WithdrawProof, String> {
    if recipient.trim().is_empty() {
        return Err("recipient must not be empty".to_string());
    }
    let program = withdraw_program();
    let null = nullifier(secret);
    let inputs = withdraw_public_inputs(path.root, null, recipient);
    let (initial_acc, mem, mask) = build_withdraw_witness(secret, path);
    let outcome = zkvm_real::prove_v2(&program, initial_acc, false, inputs, mem, mask)
        .map_err(|e| format!("withdraw proving failed (wrong secret/path?): {}", e))?;
    let expected_output = withdraw_output(path.root, null, recipient);
    if outcome.output != expected_output {
        return Err("internal error: guest output mismatch".to_string());
    }
    Ok(WithdrawProof {
        root: path.root,
        nullifier: null,
        recipient: recipient.to_string(),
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
        self.roots.last().copied().unwrap_or_else(|| Self::compute_root(&[]))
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

    /// Add a commitment leaf. Coordinator must debit the sender
    /// `denomination` into escrow in the same atomic step.
    /// Rejects zero/non-field/duplicate commitments and a full pool.
    pub fn deposit(&mut self, commitment: u64) -> Result<DepositReceipt, String> {
        if !self.experimental_zk {
            return Err(
                "Shielded pool is disabled by default until full Poseidon2 STARK circuits are enabled (set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)"
                    .to_string(),
            );
        }
        if commitment == 0 || commitment >= zkvm_real::MODULUS {
            return Err("commitment must be a nonzero field element".to_string());
        }
        if self.leaves.len() >= SHIELDED_CAPACITY {
            return Err(format!(
                "shielded pool full ({} deposits); epoch rotation not implemented",
                SHIELDED_CAPACITY
            ));
        }
        if self.leaves.contains(&commitment) {
            return Err(
                "duplicate commitment (same secret deposited twice would lock funds)"
                    .to_string(),
            );
        }
        let leaf_index = self.leaves.len();
        self.leaves.push(commitment);
        let root = Self::compute_root(&self.leaves);
        self.roots.push(root);
        Ok(DepositReceipt {
            leaf_index,
            commitment,
            root,
            denomination: self.denomination,
        })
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

    /// Verify a withdraw proof against pool state without mutating
    /// it. Returns verify time ms. Checks: root is a known
    /// historical root, nullifier is a field element and unused,
    /// recipient nonempty, STARK proof valid for the fixed guest
    /// program with public inputs [root, nullifier,
    /// recipient_field, 0] and the bound output.
    pub fn verify_withdraw(
        &self,
        proof_bytes: &[u8],
        root: u64,
        nullifier: u64,
        recipient: &str,
    ) -> Result<u128, String> {
        if !self.experimental_zk {
            return Err(
                "Shielded withdraw is disabled by default until full Poseidon2 STARK circuits are enabled (set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)"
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
        let program = withdraw_program();
        let inputs = withdraw_public_inputs(root, nullifier, recipient);
        let output = withdraw_output(root, nullifier, recipient);
        let (_, mem, mask) = build_withdraw_witness([0, 0], &MerklePath {
            leaf_index: 0,
            siblings: [0; SHIELDED_TREE_DEPTH],
            dirs: [0; SHIELDED_TREE_DEPTH],
            root,
        });
        // Private cells are masked out; mem values there are ignored.
        zkvm_real::verify_proof_v2(
            &program,
            None,
            None,
            inputs,
            output,
            mem,
            mask,
            proof_bytes,
        )
    }

    /// Verify + mark nullifier used, atomically from the pool's
    /// perspective. Coordinator credits `denomination` from escrow
    /// to the recipient in the same step; if crediting can fail,
    /// check that first (this call consumes the nullifier).
    pub fn apply_withdraw(
        &mut self,
        proof_bytes: &[u8],
        root: u64,
        nullifier: u64,
        recipient: &str,
    ) -> Result<WithdrawReceipt, String> {
        let verify_time_ms = self.verify_withdraw(proof_bytes, root, nullifier, recipient)?;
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
        hasher.update(b"nusa-shielded-pool:v1");
        hasher.update(self.denomination.to_le_bytes());
        hasher.update((self.leaves.len() as u64).to_le_bytes());
        for leaf in &self.leaves {
            hasher.update(leaf.to_le_bytes());
        }
        hasher.update(self.root().to_le_bytes());
        hasher.update((self.nullifiers.len() as u64).to_le_bytes());
        for null in &self.nullifiers {
            hasher.update(null.to_le_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Versioned JSON snapshot for module_state persistence.
    /// Field elements and denomination are decimal strings.
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "v": 1,
            "denomination": self.denomination.to_string(),
            "leaves": self.leaves.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "roots": self.roots.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "nullifiers": self.nullifiers.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        })
    }

    /// Restore a snapshot, fully replacing state. Validates field
    /// elements, uniqueness, capacity, and recomputes roots from
    /// leaves (stored roots must match the recomputed history).
    pub fn restore(&mut self, v: serde_json::Value) -> Result<(), String> {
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
        if v.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported shielded snapshot version".to_string());
        }
        let denomination: u128 = v
            .get("denomination")
            .and_then(|x| x.as_str())
            .and_then(|s| s.parse().ok())
            .filter(|d: &u128| *d > 0)
            .ok_or_else(|| "shielded snapshot denomination invalid".to_string())?;
        let leaves = parse_u64s("leaves")?;
        let roots = parse_u64s("roots")?;
        let nullifiers = parse_u64s("nullifiers")?;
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
        self.denomination = denomination;
        self.leaves = leaves;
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
            pool.deposit(commitment(*secret)).unwrap();
        }
        (pool, secrets)
    }

    #[test]
    fn c3_13_shielded_pool_disabled_by_default() {
        let mut pool = ShieldedPool {
            denomination: DEFAULT_SHIELDED_DENOMINATION,
            leaves: Vec::new(),
            roots: Vec::new(),
            nullifiers: BTreeSet::new(),
            experimental_zk: false,
        };
        let secret = derive_secret(b"disabled-default");
        assert!(pool.deposit(commitment(secret)).is_err());
        assert!(pool
            .verify_withdraw(&[], 1, 1, "nusa1alice")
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
        let inputs = withdraw_public_inputs(path.root, nullifier(secrets[2]), "nusa1recipient");
        let (acc, mem, mask) = build_withdraw_witness(secrets[2], &path);
        let _ = mask;
        let exec = zkvm_real::execute_v2(&program, acc, inputs, mem).unwrap();
        assert_eq!(
            exec.output,
            withdraw_output(path.root, nullifier(secrets[2]), "nusa1recipient")
        );
        println!("shielded guest: {} instr, {} steps", program.len(), exec.steps);
    }

    #[test]
    fn deposit_withdraw_double_spend_and_binding() {
        let (mut pool, secrets) = test_pool_with_secrets();
        let path = pool.merkle_path(2).unwrap();
        let proof = prove_withdraw(secrets[2], &path, "nusa1alice").unwrap();
        println!(
            "shielded withdraw: proof={}B prove={}ms nullifier={}",
            proof.proof_bytes.len(),
            proof.prove_time_ms,
            proof.nullifier
        );
        // Wrong recipient: proof is bound, verification fails.
        assert!(pool
            .verify_withdraw(&proof.proof_bytes, proof.root, proof.nullifier, "nusa1mallory")
            .is_err());
        // Wrong root (unknown) and wrong nullifier rejected.
        assert!(pool
            .verify_withdraw(&proof.proof_bytes, proof.root + 1, proof.nullifier, "nusa1alice")
            .is_err());
        assert!(pool
            .verify_withdraw(&proof.proof_bytes, proof.root, proof.nullifier + 1, "nusa1alice")
            .is_err());
        // Tampered proof rejected.
        let mut tampered = proof.proof_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(pool
            .verify_withdraw(&tampered, proof.root, proof.nullifier, "nusa1alice")
            .is_err());
        // Happy path + double-spend.
        let receipt = pool
            .apply_withdraw(&proof.proof_bytes, proof.root, proof.nullifier, "nusa1alice")
            .unwrap();
        assert_eq!(receipt.denomination, DEFAULT_SHIELDED_DENOMINATION);
        assert!(pool.is_nullifier_used(proof.nullifier));
        assert!(pool
            .apply_withdraw(&proof.proof_bytes, proof.root, proof.nullifier, "nusa1alice")
            .is_err());
        // Historical root: deposit more, old proof for another leaf
        // against the old root still verifies.
        let old_path = pool.merkle_path(0).unwrap();
        // old_path.root is current root; make proof, then deposit.
        let proof0 = prove_withdraw(secrets[0], &old_path, "nusa1bob").unwrap();
        pool.deposit(commitment(derive_secret(b"later"))).unwrap();
        assert_ne!(pool.root(), proof0.root);
        assert!(pool
            .verify_withdraw(&proof0.proof_bytes, proof0.root, proof0.nullifier, "nusa1bob")
            .is_ok());
    }

    #[test]
    fn wrong_secret_cannot_prove() {
        let (pool, secrets) = test_pool_with_secrets();
        let path = pool.merkle_path(1).unwrap();
        // Secret of leaf 3 with path of leaf 1: commitment differs,
        // root assertion fails during proving.
        assert!(prove_withdraw(secrets[3], &path, "nusa1alice").is_err());
        // Random secret likewise.
        assert!(prove_withdraw(derive_secret(b"nope"), &path, "nusa1alice").is_err());
    }

    #[test]
    fn snapshot_restore_and_state_hash() {
        let (mut pool, secrets) = test_pool_with_secrets();
        let path = pool.merkle_path(4).unwrap();
        let proof = prove_withdraw(secrets[4], &path, "nusa1carol").unwrap();
        pool.apply_withdraw(&proof.proof_bytes, proof.root, proof.nullifier, "nusa1carol")
            .unwrap();
        let snap = pool.snapshot();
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
        // Deposit validation.
        assert!(pool.deposit(0).is_err());
        assert!(pool.deposit(commitment(secrets[0])).is_err()); // duplicate
        assert!(pool.deposit(zkvm_real::MODULUS).is_err());
    }

    #[test]
    fn secret_hex_round_trip() {
        let secret = derive_secret(b"round-trip");
        assert_eq!(secret_from_hex(&secret_to_hex(secret)).unwrap(), secret);
        assert!(secret_from_hex("abcd").is_err());
    }
}
