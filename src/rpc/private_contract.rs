//! Private contracts: encrypted code+state blobs with viewing keys
//! and ZK-authorized state transitions. Pure state logic only —
//! route/module-op wiring, fees, and persistence scheduling are the
//! coordinator's (server.rs). OFF by default behind the same
//! experimental ZK gate as the shielded pool
//! (`NUSA_ENABLE_EXPERIMENTAL_ZK=true`, see
//! [`crate::rpc::privacy::experimental_zk_enabled`]); `deploy` and
//! `apply_call` reject while disabled. Client-side helpers
//! (key generation, encryption, proving) are local operations and
//! are not gated: the owner secret, viewing keys, contract key, and
//! plaintext must never be sent to a node.
//!
//! ## Construction
//!
//! Each contract has three independent client-held secrets:
//!
//! * **Owner secret** — two Goldilocks field elements, generated /
//!   derived like the shielded-pool secret
//!   ([`crate::rpc::privacy::derive_secret`] style, different
//!   domain). Authorizes transitions via the ZK proof below. It
//!   does NOT decrypt anything by itself.
//! * **Viewing key(s)** — 32-byte symmetric secrets. The random
//!   per-contract key is wrapped (AES-256-GCM, key =
//!   sha256(domain || viewing key || contract id), AAD binds the
//!   contract id) separately for the owner viewing key and an
//!   optional auditor viewing key. Anyone holding a viewing key
//!   plus the public wrapped blob can unwrap the contract key and
//!   read the contract. Viewing alone does not authorize a
//!   transition (that needs the owner secret and the state bytes).
//! * **Contract key** — random 32 bytes. The code+state plaintext
//!   (`[code_len u32 LE][code][state]`) is encrypted with
//!   AES-256-GCM ([`crate::crypto::aes::AES256::from_key`]) with
//!   AAD binding the contract id, so a blob cannot be transplanted
//!   to another contract id. The contract key is fixed for the life
//!   of the contract: `apply_call` carries no re-wrapped keys, so
//!   every version is readable by the same viewing keys. There is
//!   no viewing-key revocation or rotation in this subsystem;
//!   rotating means deploying a new contract.
//!
//! State authorization (batch 24, v2 binding): the zkVM guest can
//! only evaluate field arithmetic, so the commitment inside the
//! proof remains algebraic (Goldilocks field, distinct constants):
//!
//! ```text
//! state_digest = sha256(state bytes)[0..8] LE mod p
//! algebraic_commitment(secret, digest) = ((s0 + PC1)^2 + s1 + digest)^2 + PC2
//! nullifier(secret, old_commit)        = ((s0 + PN1)^2 + s1 + old_commit)^2 + PN2
//! ```
//!
//! ALONE that commitment is NOT binding (audit batch 21): one
//! equation, unknowns s1+digest — an attacker picks s0 and an
//! arbitrary old-state digest and solves s1 to match the current
//! commitment, and the algebraic proof verifies. Batch 24 does not
//! rely on it for authorization. Every registry record also stores,
//! bound in the same replicated deploy/call op:
//!
//! ```text
//! hash_commitment = BLAKE3-derive-key(
//!     "nusa private contract hash commitment v2 2026",
//!     secret_bytes || contract_id || sha256(state) || program_hash)
//! auth_pubkey     = Ed25519 public key of the signing key derived
//!     from the owner secret + contract id under a separate BLAKE3
//!     derive-key context.
//! ```
//!
//! A call must present an Ed25519 signature by the record's
//! `auth_pubkey` over (contract_id, old_commitment, new_commitment,
//! nullifier, sha256(new blob), new_hash_commitment) in addition to
//! the guest proof. Solving s1 gives the attacker neither the
//! owner's signing key nor an accepted signature, so the forgery
//! fails at `apply_call` before the nullifier is consumed
//! (adversarial test `forged_algebraic_secret_cannot_call`).
//!
//! A call proves in zkVM v2 (fixed guest program,
//! [`transition_program`]) knowledge of the owner secret and the
//! old/new state digests such that the public inputs
//! `[old_commitment, nullifier, new_commitment, contract_field]`
//! hold, with the guest output binding all four. The registry
//! checks the proof + auth signature against the contract's
//! *current* commitment/record, rejects an already-used nullifier
//! (replay / double-transition), then atomically replaces blob +
//! algebraic commitment + hash commitment, records the nullifier,
//! and increments the version. Because the nullifier is derived
//! from the old commitment, a commitment value can be transitioned
//! away from only once: state bytes should include a monotonic
//! nonce/version so digests never repeat. A call whose new
//! commitment equals the current one is rejected outright.
//!
//! ## Migration / versioning
//!
//! Snapshot format is v2 (records carry hash commitment + auth
//! pubkey). v1 snapshots (algebraic-only commitments) are REJECTED
//! on restore: old commitments are invalid under v2; redeploy
//! required. No silent upgrade path, by design.
//!
//! ## What privacy this does and does not provide
//!
//! * The node/validators (and anyone reading chain state) see: the
//!   contract id, the ciphertext blob and its size (hence the
//!   approximate code+state size, and size changes per version),
//!   the wrapped keys, the current commitment, every revealed
//!   nullifier, the program hash, the version count, and timing.
//!   Transitions are linkable to the contract id — there is no
//!   anonymity set. The program hash can fingerprint known code.
//!   They do not see plaintext code/state, amounts, or parties
//!   inside the state, assuming AES-256-GCM and the viewing /
//!   contract keys stay secret.
//! * Viewing keys are symmetric bearer secrets: sharing one shares
//!   full read access to all past and future versions (the
//!   contract key never changes), with no per-version scoping and
//!   no way to un-share. An auditor viewing key reads exactly as
//!   much as the owner viewing key.
//! * The proof proves authorized commitment continuity: knowledge
//!   of a secret + digests opening the old commitment to the new
//!   commitment under the transition program, bound to this
//!   contract id. It does NOT prove that the new state resulted
//!   from correctly executing the contract code (no WASM execution
//!   correctness), that the new encrypted blob actually encrypts
//!   the state matching the new commitment (or code matching the
//!   program hash), or that the code is unchanged across versions.
//!   The node cannot check any of those against ciphertext; a
//!   dishonest owner can commit to one state and encrypt another,
//!   deceiving auditors and bricking future transitions. Deploy
//!   likewise does not prove the initial blob/commitment/program
//!   hash correspond.
//! * The algebraic commitment/nullifier hash is a custom 2-round
//!   squaring construction, NOT an audited hash, with single
//!   Goldilocks outputs (~64 bits). Since batch 24 authorization
//!   does not rely on it: the BLAKE3 hash commitment + Ed25519
//!   auth signature are the binding layer. The algebraic layer
//!   only ties the proof to the current commitment value.
//! * OFF by default and unaudited; production must keep it OFF
//!   (fail-closed) until external audit. Enabling is an explicit
//!   local-testing decision (`NUSA_ENABLE_EXPERIMENTAL_ZK=true`).

use crate::crypto::aes::AES256;
use crate::rpc::privacy::experimental_zk_enabled;
use crate::rpc::zkvm_real::{self, Instruction};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Owner secret: two field elements, like the shielded-pool secret.
/// Bearer credential for authorizing transitions.
pub type OwnerSecret = [u64; 2];
/// 32-byte symmetric viewing secret (owner or auditor).
pub type ViewingKey = [u8; 32];
/// Random per-contract AES-256 key, wrapped for each viewing key.
pub type ContractKey = [u8; 32];

const PC1: u64 = 0x243f_6a88_85a3_08d3;
const PC2: u64 = 0x1319_8a2e_0370_7344;
const PN1: u64 = 0xa409_3822_299f_31d0;
const PN2: u64 = 0x082e_fa98_ec4_e6c8;
const OUTPUT_K1: u64 = 2_654_435_761;
const OUTPUT_K2: u64 = 1_000_003;
const OUTPUT_K3: u64 = 999_999_937;

/// Minimum AES-256-GCM blob size from `crypto::aes` (30-byte header
/// + 16-byte tag). Registry-side sanity floor for blobs/wrapped
/// keys; real blobs are larger.
const MIN_BLOB_BYTES: usize = 46;
const MAX_CONTRACT_ID_LEN: usize = 128;
/// Batch 68: blob/wrapped-key size cap. Deploys arrive as
/// module ops (256 KiB body cap), so a larger stored blob can
/// only come from a tampered snapshot; cap restore/deploy at
/// the same bound. Registry/nullifier count caps bound
/// state-root computation on restore.
const MAX_BLOB_BYTES: usize = 256 * 1024;
const MAX_PRIVATE_CONTRACTS: usize = 10_000;
const MAX_PRIVATE_NULLIFIERS: usize = 1_000_000;

const DISABLED_MSG: &str = "Private contracts are disabled by default (experimental ZK; set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing)";

// ===== Client-side keys =====

fn read_urandom_32() -> Result<[u8; 32], String> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("cannot read /dev/urandom: {}", e))?;
    Ok(bytes)
}

/// Derive an owner secret from arbitrary bytes (e.g. a wallet
/// seed): sha256 domain-separated, two u64 chunks reduced mod p,
/// mirroring `privacy::derive_secret` under a different domain so
/// shielded and private-contract secrets never coincide. Entropy
/// is capped by the input and by ~126 bits of field space.
pub fn derive_owner_secret(seed: &[u8]) -> OwnerSecret {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-private-contract-secret:v1");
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

/// Generate a fresh owner secret from the OS CSPRNG (/dev/urandom).
pub fn generate_owner_secret() -> Result<OwnerSecret, String> {
    Ok(derive_owner_secret(&read_urandom_32()?))
}

/// Derive a 32-byte viewing key from arbitrary bytes (domain
/// separated). Prefer [`generate_viewing_key`] unless deriving
/// deterministically from a wallet seed.
pub fn derive_viewing_key(seed: &[u8]) -> ViewingKey {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-private-contract-viewing-key:v1");
    hasher.update(seed);
    hasher.finalize().into()
}

/// Generate a fresh 32-byte viewing key from the OS CSPRNG.
pub fn generate_viewing_key() -> Result<ViewingKey, String> {
    read_urandom_32()
}

/// Generate a fresh random contract key from the OS CSPRNG.
pub fn generate_contract_key() -> Result<ContractKey, String> {
    read_urandom_32()
}

pub fn viewing_key_to_hex(key: &ViewingKey) -> String {
    hex::encode(key)
}

pub fn viewing_key_from_hex(s: &str) -> Result<ViewingKey, String> {
    let bytes = hex::decode(s.trim().trim_start_matches("0x"))
        .map_err(|_| "viewing key is not valid hex".to_string())?;
    if bytes.len() != 32 {
        return Err(format!(
            "viewing key must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ===== Digests, commitments, nullifiers =====

/// Field element digest of state bytes: sha256(state), first 8
/// bytes little-endian mod p. Only ~64 bits of the hash survive;
/// see module docs for the resulting limits.
pub fn state_digest_field(state: &[u8]) -> u64 {
    let digest = Sha256::digest(state);
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(buf) % zkvm_real::MODULUS
}

/// Algebraic commitment to (owner secret, state digest). NOT
/// binding on its own (see module docs); authorization comes from
/// the hash commitment + Ed25519 auth signature in the record.
pub fn algebraic_commitment(secret: OwnerSecret, state_digest: u64) -> u64 {
    let t = zkvm_real::fe_add(
        zkvm_real::fe_add(
            zkvm_real::fe_square(zkvm_real::fe_add(secret[0], PC1)),
            secret[1],
        ),
        state_digest,
    );
    zkvm_real::fe_add(zkvm_real::fe_square(t), PC2)
}

/// Algebraic commitment for concrete state bytes.
pub fn algebraic_commitment_for_state(secret: OwnerSecret, state: &[u8]) -> u64 {
    algebraic_commitment(secret, state_digest_field(state))
}

fn secret_bytes(secret: OwnerSecret) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&secret[0].to_le_bytes());
    bytes[8..].copy_from_slice(&secret[1].to_le_bytes());
    bytes
}

/// Ed25519 signing key derived from the owner secret + contract id
/// (BLAKE3 derive-key, domain-separated). Local only.
pub fn auth_signing_key(secret: OwnerSecret, contract_id: &str) -> SigningKey {
    let mut material = Vec::with_capacity(16 + 8 + contract_id.len());
    material.extend_from_slice(&secret_bytes(secret));
    material.extend_from_slice(&(contract_id.len() as u64).to_le_bytes());
    material.extend_from_slice(contract_id.as_bytes());
    let seed = blake3::derive_key("nusa private contract auth signing key v2 2026", &material);
    SigningKey::from_bytes(&seed)
}

/// Public auth key stored in the registry record.
pub fn auth_pubkey(secret: OwnerSecret, contract_id: &str) -> [u8; 32] {
    auth_signing_key(secret, contract_id)
        .verifying_key()
        .to_bytes()
}

/// Standard hash commitment binding owner secret + contract data
/// (contract id, full sha256 of state bytes, program hash):
/// BLAKE3 derive-key, 32 bytes. Stored in the record next to the
/// algebraic commitment; a forged algebraic secret (solved s1)
/// does not reproduce it.
pub fn hash_commitment(
    secret: OwnerSecret,
    contract_id: &str,
    state: &[u8],
    program_hash_hex: &str,
) -> [u8; 32] {
    let mut material = Vec::new();
    material.extend_from_slice(&secret_bytes(secret));
    material.extend_from_slice(&(contract_id.len() as u64).to_le_bytes());
    material.extend_from_slice(contract_id.as_bytes());
    material.extend_from_slice(&Sha256::digest(state));
    material.extend_from_slice(program_hash_hex.as_bytes());
    blake3::derive_key("nusa private contract hash commitment v2 2026", &material)
}

/// Canonical message the auth key signs for a call. Binds contract
/// id, old/new algebraic commitments, nullifier, the new blob
/// (sha256), and the new hash commitment.
#[allow(clippy::too_many_arguments)]
pub fn call_auth_message(
    contract_id: &str,
    old_commitment: u64,
    new_commitment: u64,
    nullifier: u64,
    new_blob_bytes: &[u8],
    new_hash_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut msg = b"nusa-private-contract-call-auth:v2".to_vec();
    msg.extend_from_slice(&(contract_id.len() as u64).to_le_bytes());
    msg.extend_from_slice(contract_id.as_bytes());
    msg.extend_from_slice(&old_commitment.to_le_bytes());
    msg.extend_from_slice(&new_commitment.to_le_bytes());
    msg.extend_from_slice(&nullifier.to_le_bytes());
    msg.extend_from_slice(&Sha256::digest(new_blob_bytes));
    msg.extend_from_slice(new_hash_commitment);
    msg
}

/// Nullifier revealed when transitioning away from
/// `old_commitment`. One-time: the registry rejects reuse.
pub fn nullifier(secret: OwnerSecret, old_commitment: u64) -> u64 {
    let t = zkvm_real::fe_add(
        zkvm_real::fe_add(
            zkvm_real::fe_square(zkvm_real::fe_add(secret[0], PN1)),
            secret[1],
        ),
        old_commitment,
    );
    zkvm_real::fe_add(zkvm_real::fe_square(t), PN2)
}

/// Field element binding a contract id into the proof:
/// sha256(domain || contract id), first 8 bytes LE mod p.
pub fn contract_field(contract_id: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-private-contract-id:v1");
    hasher.update(contract_id.as_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(buf) % zkvm_real::MODULUS
}

/// Hex sha256 fingerprint of contract code, stored publicly at
/// deploy. Note it can fingerprint known code (see module docs).
pub fn program_hash(code: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-private-contract-program:v1");
    hasher.update(code);
    hex::encode(hasher.finalize())
}

// ===== Encryption: code+state blob and key wrapping =====

fn blob_aad(contract_id: &str) -> Vec<u8> {
    let mut aad = b"nusa-private-contract-blob:v1".to_vec();
    aad.push(0);
    aad.extend_from_slice(contract_id.as_bytes());
    aad
}

fn wrap_aad(contract_id: &str) -> Vec<u8> {
    let mut aad = b"nusa-private-contract-wrap-aad:v1".to_vec();
    aad.push(0);
    aad.extend_from_slice(contract_id.as_bytes());
    aad
}

/// AES-GCM wrapping key for a viewing key + contract id:
/// sha256(domain || viewing key || 0x00 || contract id).
fn wrap_key(contract_id: &str, viewing_key: &ViewingKey) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-private-contract-wrap:v1");
    hasher.update(viewing_key);
    hasher.update([0u8]);
    hasher.update(contract_id.as_bytes());
    hasher.finalize().into()
}

/// Encrypt code+state under the contract key, AAD-bound to the
/// contract id. Plaintext layout: `[code_len u32 LE][code][state]`.
pub fn encrypt_contract_blob(
    contract_id: &str,
    contract_key: &ContractKey,
    code: &[u8],
    state: &[u8],
) -> Result<Vec<u8>, String> {
    validate_contract_id(contract_id)?;
    if code.is_empty() {
        return Err("contract code must not be empty".to_string());
    }
    let code_len = u32::try_from(code.len()).map_err(|_| "contract code too large".to_string())?;
    let mut plaintext = Vec::with_capacity(4 + code.len() + state.len());
    plaintext.extend_from_slice(&code_len.to_le_bytes());
    plaintext.extend_from_slice(code);
    plaintext.extend_from_slice(state);
    AES256::from_key(*contract_key)
        .encrypt_with_aad(&plaintext, &blob_aad(contract_id))
        .map_err(|e| format!("contract blob encryption failed: {}", e))
}

/// Decrypt a code+state blob. Fails on wrong contract key, wrong
/// contract id (AAD), or any tampering.
pub fn decrypt_contract_blob(
    contract_id: &str,
    contract_key: &ContractKey,
    blob: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    validate_contract_id(contract_id)?;
    let plaintext = AES256::from_key(*contract_key)
        .decrypt_with_aad(blob, &blob_aad(contract_id))
        .map_err(|e| format!("contract blob decryption failed: {}", e))?;
    if plaintext.len() < 4 {
        return Err("contract blob plaintext malformed (missing code length)".to_string());
    }
    let code_len = u32::from_le_bytes(plaintext[..4].try_into().unwrap()) as usize;
    if code_len == 0 || 4 + code_len > plaintext.len() {
        return Err("contract blob plaintext malformed (bad code length)".to_string());
    }
    Ok((
        plaintext[4..4 + code_len].to_vec(),
        plaintext[4 + code_len..].to_vec(),
    ))
}

/// Wrap the contract key for one viewing key (owner or auditor).
pub fn wrap_contract_key(
    contract_id: &str,
    viewing_key: &ViewingKey,
    contract_key: &ContractKey,
) -> Result<Vec<u8>, String> {
    validate_contract_id(contract_id)?;
    AES256::from_key(wrap_key(contract_id, viewing_key))
        .encrypt_with_aad(contract_key, &wrap_aad(contract_id))
        .map_err(|e| format!("contract key wrapping failed: {}", e))
}

/// Unwrap the contract key with a viewing key. A wrong viewing
/// key (or wrong contract id) fails AES-GCM authentication.
pub fn unwrap_contract_key(
    contract_id: &str,
    viewing_key: &ViewingKey,
    wrapped: &[u8],
) -> Result<ContractKey, String> {
    validate_contract_id(contract_id)?;
    let bytes = AES256::from_key(wrap_key(contract_id, viewing_key))
        .decrypt_with_aad(wrapped, &wrap_aad(contract_id))
        .map_err(|e| format!("contract key unwrap failed (wrong viewing key?): {}", e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "wrapped contract key malformed: {} bytes, expected 32",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Read a contract as owner or auditor: unwrap with the viewing
/// key, then decrypt the blob. Inputs are the public hex strings
/// stored in the registry.
pub fn decrypt_with_viewing_key(
    contract_id: &str,
    viewing_key: &ViewingKey,
    encrypted_blob_hex: &str,
    wrapped_key_hex: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let wrapped = hex::decode(wrapped_key_hex.trim().trim_start_matches("0x"))
        .map_err(|_| "wrapped key is not valid hex".to_string())?;
    let blob = hex::decode(encrypted_blob_hex.trim().trim_start_matches("0x"))
        .map_err(|_| "encrypted blob is not valid hex".to_string())?;
    let contract_key = unwrap_contract_key(contract_id, viewing_key, &wrapped)?;
    decrypt_contract_blob(contract_id, &contract_key, &blob)
}

// ===== ZK transition proof =====

/// Public inputs for the transition guest:
/// [old_commitment, nullifier, new_commitment, contract_field].
pub fn transition_public_inputs(
    contract_id: &str,
    old_commitment: u64,
    nullifier: u64,
    new_commitment: u64,
) -> [u64; 4] {
    [
        old_commitment,
        nullifier,
        new_commitment,
        contract_field(contract_id),
    ]
}

/// Expected guest output binding all four public inputs:
/// old*K1 + nullifier*K2 + new*K3 + contract_field.
pub fn transition_output(
    contract_id: &str,
    old_commitment: u64,
    nullifier: u64,
    new_commitment: u64,
) -> u64 {
    zkvm_real::fe_add(
        zkvm_real::fe_add(
            zkvm_real::fe_mul(old_commitment, OUTPUT_K1),
            zkvm_real::fe_mul(nullifier, OUTPUT_K2),
        ),
        zkvm_real::fe_add(
            zkvm_real::fe_mul(new_commitment, OUTPUT_K3),
            contract_field(contract_id),
        ),
    )
}

/// The fixed transition guest program (zkVM v2, 37 instructions).
/// Witness: initial acc = s0 (private), mem[0] = s1 (private),
/// mem[1] = old state digest (private), mem[2] = new state digest
/// (private). All other initial memory cells are public zero.
pub fn transition_program() -> Vec<Instruction> {
    use zkvm_real::*;
    let spec: &[(u8, u64)] = &[
        (OP_STORE, 3),        // 0: save s0
        (OP_LOADI, 0),        // 1: acc = 0 row (AIR degree stabilizer; see zkvm_real)
        (OP_LOAD, 3),         // 2: restore s0
        (OP_ADDI, PC1),       // 3: old commitment
        (OP_SQUARE, 0),       // 4
        (OP_ADDM, 0),         // 5: + s1
        (OP_ADDM, 1),         // 6: + old digest
        (OP_SQUARE, 0),       // 7
        (OP_ADDI, PC2),       // 8
        (OP_ASSERT_EQR, 0),   // 9: == old_commitment
        (OP_LOAD, 3),         // 10: nullifier from s0, s1, old_commitment
        (OP_ADDI, PN1),       // 11
        (OP_SQUARE, 0),       // 12
        (OP_ADDM, 0),         // 13: + s1
        (OP_ADDR, 0),         // 14: + old_commitment (public input 0)
        (OP_SQUARE, 0),       // 15
        (OP_ADDI, PN2),       // 16
        (OP_ASSERT_EQR, 1),   // 17: == nullifier
        (OP_LOAD, 3),         // 18: new commitment
        (OP_ADDI, PC1),       // 19
        (OP_SQUARE, 0),       // 20
        (OP_ADDM, 0),         // 21: + s1
        (OP_ADDM, 2),         // 22: + new digest
        (OP_SQUARE, 0),       // 23
        (OP_ADDI, PC2),       // 24
        (OP_ASSERT_EQR, 2),   // 25: == new_commitment
        (OP_MULI, OUTPUT_K3), // 26: output = new*K3
        (OP_STORE, 5),        // 27
        (OP_MOVR, 0),         // 28: + old*K1
        (OP_MULI, OUTPUT_K1), // 29
        (OP_ADDM, 5),         // 30
        (OP_STORE, 5),        // 31
        (OP_MOVR, 1),         // 32: + nullifier*K2
        (OP_MULI, OUTPUT_K2), // 33
        (OP_ADDM, 5),         // 34
        (OP_ADDR, 3),         // 35: + contract_field
        (OP_HALT, 0),         // 36
    ];
    spec.iter()
        .map(|(opcode, operand)| Instruction {
            opcode: *opcode,
            operand: *operand,
        })
        .collect()
}

/// Build the private witness for a transition proof:
/// (initial_acc = s0, initial_mem, public_mem_mask).
pub fn build_transition_witness(
    secret: OwnerSecret,
    old_state_digest: u64,
    new_state_digest: u64,
) -> (
    u64,
    [u64; zkvm_real::MEM_CELLS],
    [bool; zkvm_real::MEM_CELLS],
) {
    let mut mem = [0u64; zkvm_real::MEM_CELLS];
    let mut mask = [true; zkvm_real::MEM_CELLS];
    mem[0] = secret[1];
    mask[0] = false;
    mem[1] = old_state_digest;
    mask[1] = false;
    mem[2] = new_state_digest;
    mask[2] = false;
    (secret[0], mem, mask)
}

#[derive(Debug, Clone)]
pub struct TransitionProof {
    pub contract_id: String,
    pub old_commitment: u64,
    pub nullifier: u64,
    pub new_commitment: u64,
    pub proof_bytes: Vec<u8>,
    pub program_id: String,
    pub output: u64,
    pub prove_time_ms: u128,
}

/// Prove a state transition locally. The secret and state bytes
/// never leave this process; only the returned proof + public
/// values go to the node. Rejects a no-op transition (same digest
/// old and new), which the registry would reject and which would
/// burn the nullifier for that commitment.
pub fn prove_transition(
    secret: OwnerSecret,
    contract_id: &str,
    old_state: &[u8],
    new_state: &[u8],
) -> Result<TransitionProof, String> {
    validate_contract_id(contract_id)?;
    if secret[0] >= zkvm_real::MODULUS || secret[1] >= zkvm_real::MODULUS {
        return Err("owner secret element is not a field element".to_string());
    }
    let old_digest = state_digest_field(old_state);
    let new_digest = state_digest_field(new_state);
    if old_digest == new_digest {
        return Err(
            "new state digest equals old state digest (no-op transition; include a nonce/version in state)"
                .to_string(),
        );
    }
    let old_commitment = algebraic_commitment(secret, old_digest);
    let new_commitment = algebraic_commitment(secret, new_digest);
    if old_commitment == 0 || new_commitment == 0 {
        return Err("commitment is zero (degenerate secret/state; regenerate)".to_string());
    }
    let null = nullifier(secret, old_commitment);
    let program = transition_program();
    let inputs = transition_public_inputs(contract_id, old_commitment, null, new_commitment);
    let (initial_acc, mem, mask) = build_transition_witness(secret, old_digest, new_digest);
    let outcome = zkvm_real::prove_v2(&program, initial_acc, false, inputs, mem, mask)
        .map_err(|e| format!("transition proving failed: {}", e))?;
    let expected_output = transition_output(contract_id, old_commitment, null, new_commitment);
    if outcome.output != expected_output {
        return Err("internal error: guest output mismatch".to_string());
    }
    Ok(TransitionProof {
        contract_id: contract_id.to_string(),
        old_commitment,
        nullifier: null,
        new_commitment,
        proof_bytes: outcome.proof_bytes,
        program_id: outcome.program_id,
        output: outcome.output,
        prove_time_ms: outcome.prove_time_ms,
    })
}

// ===== Client-side deploy/call preparation =====

/// Everything needed for `PrivateContractRegistry::deploy`, plus
/// the contract key, which stays client-side. Debug redacts it.
pub struct PreparedDeploy {
    pub contract_id: String,
    pub encrypted_blob: String,
    pub wrapped_owner_key: String,
    pub wrapped_auditor_key: Option<String>,
    pub initial_commitment: u64,
    /// Hex BLAKE3 hash commitment (secret+contract data), v2 binding.
    pub hash_commitment: String,
    /// Hex Ed25519 auth pubkey, v2 binding.
    pub auth_pubkey: String,
    pub program_hash: String,
    pub contract_key: ContractKey,
}

impl std::fmt::Debug for PreparedDeploy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedDeploy")
            .field("contract_id", &self.contract_id)
            .field("initial_commitment", &self.initial_commitment)
            .field("program_hash", &self.program_hash)
            .field("contract_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Generate a contract key, encrypt code+initial state, wrap the
/// key for the owner (and optional auditor) viewing keys, and
/// compute the initial commitment + program hash. Local only.
pub fn prepare_deploy(
    contract_id: &str,
    owner_secret: OwnerSecret,
    owner_viewing_key: &ViewingKey,
    auditor_viewing_key: Option<&ViewingKey>,
    code: &[u8],
    initial_state: &[u8],
) -> Result<PreparedDeploy, String> {
    validate_contract_id(contract_id)?;
    if owner_secret[0] >= zkvm_real::MODULUS || owner_secret[1] >= zkvm_real::MODULUS {
        return Err("owner secret element is not a field element".to_string());
    }
    let initial_commitment = algebraic_commitment_for_state(owner_secret, initial_state);
    if initial_commitment == 0 {
        return Err("initial commitment is zero (degenerate secret/state; regenerate)".to_string());
    }
    let contract_key = generate_contract_key()?;
    let blob = encrypt_contract_blob(contract_id, &contract_key, code, initial_state)?;
    let wrapped_owner = wrap_contract_key(contract_id, owner_viewing_key, &contract_key)?;
    let wrapped_auditor = match auditor_viewing_key {
        Some(key) => Some(hex::encode(wrap_contract_key(
            contract_id,
            key,
            &contract_key,
        )?)),
        None => None,
    };
    let prog_hash = program_hash(code);
    Ok(PreparedDeploy {
        contract_id: contract_id.to_string(),
        encrypted_blob: hex::encode(blob),
        wrapped_owner_key: hex::encode(wrapped_owner),
        wrapped_auditor_key: wrapped_auditor,
        initial_commitment,
        hash_commitment: hex::encode(hash_commitment(
            owner_secret,
            contract_id,
            initial_state,
            &prog_hash,
        )),
        auth_pubkey: hex::encode(auth_pubkey(owner_secret, contract_id)),
        program_hash: prog_hash,
        contract_key,
    })
}

/// Everything needed for `PrivateContractRegistry::apply_call`.
#[derive(Debug, Clone)]
pub struct PreparedCall {
    pub contract_id: String,
    pub new_encrypted_blob: String,
    pub old_commitment: u64,
    pub new_commitment: u64,
    pub nullifier: u64,
    /// Hex BLAKE3 hash commitment for the new state, v2 binding.
    pub new_hash_commitment: String,
    /// Ed25519 auth signature by the record's auth key.
    pub auth_signature: [u8; 64],
    pub proof_bytes: Vec<u8>,
    pub program_id: String,
    pub prove_time_ms: u128,
}

/// Encrypt code+new state under the existing contract key (fresh
/// nonce; key unchanged so existing wrapped keys keep working)
/// and prove the transition from `old_state` to `new_state`.
/// Local only. `old_state` must be the state behind the
/// registry's current commitment or `apply_call` will reject.
pub fn prepare_call(
    contract_id: &str,
    owner_secret: OwnerSecret,
    contract_key: &ContractKey,
    code: &[u8],
    old_state: &[u8],
    new_state: &[u8],
) -> Result<PreparedCall, String> {
    let proof = prove_transition(owner_secret, contract_id, old_state, new_state)?;
    let blob = encrypt_contract_blob(contract_id, contract_key, code, new_state)?;
    let new_hash = hash_commitment(owner_secret, contract_id, new_state, &program_hash(code));
    let auth_signature = auth_signing_key(owner_secret, contract_id)
        .sign(&call_auth_message(
            contract_id,
            proof.old_commitment,
            proof.new_commitment,
            proof.nullifier,
            &blob,
            &new_hash,
        ))
        .to_bytes();
    Ok(PreparedCall {
        contract_id: contract_id.to_string(),
        new_encrypted_blob: hex::encode(blob),
        new_hash_commitment: hex::encode(new_hash),
        auth_signature,
        old_commitment: proof.old_commitment,
        new_commitment: proof.new_commitment,
        nullifier: proof.nullifier,
        proof_bytes: proof.proof_bytes,
        program_id: proof.program_id,
        prove_time_ms: proof.prove_time_ms,
    })
}

// ===== Registry state =====

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateContractRecord {
    /// Hex AES-256-GCM blob of code+state (see module docs).
    pub encrypted_blob: String,
    /// Hex contract key wrapped for the owner viewing key.
    pub wrapped_owner_key: String,
    /// Hex contract key wrapped for the auditor viewing key, if any.
    pub wrapped_auditor_key: Option<String>,
    pub current_commitment: u64,
    /// Hex BLAKE3 hash commitment (v2 binding record).
    pub hash_commitment: String,
    /// Hex Ed25519 auth pubkey (v2 binding record).
    pub auth_pubkey: String,
    pub program_hash: String,
    /// 0 at deploy, +1 per applied call.
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployReceipt {
    pub contract_id: String,
    pub commitment: u64,
    pub version: u64,
    pub state_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallReceipt {
    pub contract_id: String,
    pub old_commitment: u64,
    pub new_commitment: u64,
    pub nullifier: u64,
    pub version: u64,
    pub state_root: String,
    pub verify_time_ms: u128,
}

fn validate_contract_id(contract_id: &str) -> Result<(), String> {
    if contract_id.is_empty() || contract_id.trim() != contract_id {
        return Err("contract id must be nonempty without surrounding whitespace".to_string());
    }
    if contract_id.len() > MAX_CONTRACT_ID_LEN {
        return Err(format!(
            "contract id too long ({} bytes, max {})",
            contract_id.len(),
            MAX_CONTRACT_ID_LEN
        ));
    }
    if contract_id.chars().any(|c| c.is_control()) {
        return Err("contract id must not contain control characters".to_string());
    }
    Ok(())
}

/// Decode a hex field, enforce a minimum decoded length, and
/// return the canonical lowercase hex encoding for storage.
fn canonical_hex(field: &str, value: &str, min_bytes: usize) -> Result<String, String> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .map_err(|_| format!("{} is not valid hex", field))?;
    if bytes.len() < min_bytes {
        return Err(format!(
            "{} is {} bytes, minimum is {}",
            field,
            bytes.len(),
            min_bytes
        ));
    }
    if bytes.len() > MAX_BLOB_BYTES {
        return Err(format!(
            "{} is {} bytes, maximum is {}",
            field,
            bytes.len(),
            MAX_BLOB_BYTES
        ));
    }
    Ok(hex::encode(bytes))
}

#[allow(clippy::type_complexity)]
fn validate_record_fields(
    encrypted_blob: &str,
    wrapped_owner_key: &str,
    wrapped_auditor_key: Option<&str>,
    current_commitment: u64,
    hash_commitment_value: &str,
    auth_pubkey_value: &str,
    program_hash_value: &str,
) -> Result<(String, String, Option<String>, String, String, String), String> {
    let blob = canonical_hex("encrypted_blob", encrypted_blob, MIN_BLOB_BYTES)?;
    let wrapped_owner = canonical_hex("wrapped_owner_key", wrapped_owner_key, MIN_BLOB_BYTES)?;
    let wrapped_auditor = match wrapped_auditor_key {
        Some(v) => Some(canonical_hex("wrapped_auditor_key", v, MIN_BLOB_BYTES)?),
        None => None,
    };
    if current_commitment == 0 || current_commitment >= zkvm_real::MODULUS {
        return Err("commitment must be a nonzero field element".to_string());
    }
    let hash = canonical_hex("program_hash", program_hash_value, 32)?;
    if hash.len() != 64 {
        return Err("program_hash must be 32 bytes (64 hex chars)".to_string());
    }
    let hash_commit = canonical_hex("hash_commitment", hash_commitment_value, 32)?;
    if hash_commit.len() != 64 || hash_commit.chars().all(|c| c == '0') {
        return Err("hash_commitment must be a nonzero 32-byte BLAKE3 commitment".to_string());
    }
    let auth_key = canonical_hex("auth_pubkey", auth_pubkey_value, 32)?;
    if auth_key.len() != 64 {
        return Err("auth_pubkey must be 32 bytes (64 hex chars)".to_string());
    }
    let auth_key_bytes: [u8; 32] = hex::decode(&auth_key)
        .unwrap()
        .try_into()
        .map_err(|_| "auth_pubkey must be 32 bytes".to_string())?;
    VerifyingKey::from_bytes(&auth_key_bytes)
        .map_err(|_| "auth_pubkey is not a valid Ed25519 public key".to_string())?;
    Ok((
        blob,
        wrapped_owner,
        wrapped_auditor,
        hash_commit,
        auth_key,
        hash,
    ))
}

/// Private-contract registry: contracts by id plus the global
/// used-nullifier set. Serializable via `snapshot`/`restore`;
/// `state_root` is a deterministic sha256 over sorted contracts
/// and nullifiers. Mutations (`deploy`, `apply_call`) are gated
/// OFF by default behind the experimental ZK gate; `restore` is
/// not gated (persistence loading, mirroring the shielded pool).
#[derive(Debug, Clone)]
pub struct PrivateContractRegistry {
    contracts: BTreeMap<String, PrivateContractRecord>,
    nullifiers: BTreeSet<u64>,
    experimental_zk: bool,
}

impl Default for PrivateContractRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivateContractRegistry {
    pub fn new() -> Self {
        PrivateContractRegistry {
            contracts: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            experimental_zk: experimental_zk_enabled(),
        }
    }

    pub fn is_experimental_zk_enabled(&self) -> bool {
        self.experimental_zk
    }

    #[cfg(test)]
    pub fn with_experimental_zk(mut self, enabled: bool) -> Self {
        self.experimental_zk = enabled;
        self
    }

    pub fn contract_count(&self) -> usize {
        self.contracts.len()
    }

    pub fn used_nullifier_count(&self) -> usize {
        self.nullifiers.len()
    }

    pub fn is_nullifier_used(&self, nullifier: u64) -> bool {
        self.nullifiers.contains(&nullifier)
    }

    pub fn get(&self, contract_id: &str) -> Option<&PrivateContractRecord> {
        self.contracts.get(contract_id)
    }

    /// Register a new private contract at version 0. Rejects while
    /// disabled, duplicate ids, empty/malformed blobs or wrapped
    /// keys, a zero/non-field commitment, and a malformed program
    /// hash. The registry cannot (and does not) verify that the
    /// blob, commitment, and program hash correspond — see module
    /// docs.
    #[allow(clippy::too_many_arguments)]
    pub fn deploy(
        &mut self,
        contract_id: &str,
        encrypted_blob: &str,
        wrapped_owner_key: &str,
        wrapped_auditor_key: Option<&str>,
        initial_commitment: u64,
        hash_commitment_value: &str,
        auth_pubkey_value: &str,
        program_hash_value: &str,
    ) -> Result<DeployReceipt, String> {
        if !self.experimental_zk {
            return Err(DISABLED_MSG.to_string());
        }
        validate_contract_id(contract_id)?;
        if self.contracts.contains_key(contract_id) {
            return Err(format!("contract id already exists: {}", contract_id));
        }
        let (blob, wrapped_owner, wrapped_auditor, hash_commit, auth_key, hash) =
            validate_record_fields(
                encrypted_blob,
                wrapped_owner_key,
                wrapped_auditor_key,
                initial_commitment,
                hash_commitment_value,
                auth_pubkey_value,
                program_hash_value,
            )?;
        self.contracts.insert(
            contract_id.to_string(),
            PrivateContractRecord {
                encrypted_blob: blob,
                wrapped_owner_key: wrapped_owner,
                wrapped_auditor_key: wrapped_auditor,
                current_commitment: initial_commitment,
                hash_commitment: hash_commit,
                auth_pubkey: auth_key,
                program_hash: hash,
                version: 0,
            },
        );
        Ok(DeployReceipt {
            contract_id: contract_id.to_string(),
            commitment: initial_commitment,
            version: 0,
            state_root: self.state_root(),
        })
    }

    /// Verify a transition proof against the contract's current
    /// commitment and, only if every check passes, atomically
    /// replace the blob + commitment, record the nullifier, and
    /// increment the version. Any failure leaves state untouched
    /// (in particular the nullifier is not consumed). Rejects
    /// while disabled, unknown ids, malformed blobs, zero/non-field
    /// new commitments, a new commitment equal to the current one,
    /// an already-used nullifier (replay), and invalid/tampered
    /// proofs — including proofs made for a different old
    /// commitment or a different contract id.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_call(
        &mut self,
        contract_id: &str,
        new_encrypted_blob: &str,
        new_commitment: u64,
        nullifier: u64,
        new_hash_commitment_value: &str,
        auth_signature: &[u8; 64],
        proof_bytes: &[u8],
    ) -> Result<CallReceipt, String> {
        // Batch 64: explicit proof size cap at submit entry.
        if proof_bytes.len() > zkvm_real::MAX_STARK_PROOF_BYTES {
            return Err(format!(
                "proof exceeds maximum {} bytes",
                zkvm_real::MAX_STARK_PROOF_BYTES
            ));
        }
        if !self.experimental_zk {
            return Err(DISABLED_MSG.to_string());
        }
        validate_contract_id(contract_id)?;
        let record = self
            .contracts
            .get(contract_id)
            .ok_or_else(|| format!("unknown contract id: {}", contract_id))?;
        let old_commitment = record.current_commitment;
        let record_auth_pubkey = record.auth_pubkey.clone();
        let blob = canonical_hex("new_encrypted_blob", new_encrypted_blob, MIN_BLOB_BYTES)?;
        let new_hash_commit = canonical_hex("new_hash_commitment", new_hash_commitment_value, 32)?;
        if new_hash_commit.len() != 64 || new_hash_commit.chars().all(|c| c == '0') {
            return Err(
                "new_hash_commitment must be a nonzero 32-byte BLAKE3 commitment".to_string(),
            );
        }
        if new_commitment == 0 || new_commitment >= zkvm_real::MODULUS {
            return Err("new commitment must be a nonzero field element".to_string());
        }
        if nullifier >= zkvm_real::MODULUS {
            return Err("nullifier is not a field element".to_string());
        }
        if self.nullifiers.contains(&nullifier) {
            return Err("nullifier already used (replay / double-transition)".to_string());
        }
        if new_commitment == old_commitment {
            return Err(
                "new commitment equals current commitment (no-op transition would burn the nullifier)"
                    .to_string(),
            );
        }
        // Binding check (batch 24): Ed25519 signature by the
        // record's auth key. A forged algebraic secret fails here,
        // before the nullifier is consumed.
        {
            let pubkey_bytes: [u8; 32] = hex::decode(&record_auth_pubkey)
                .map_err(|_| "stored auth_pubkey is not hex".to_string())?
                .try_into()
                .map_err(|_| "stored auth_pubkey is not 32 bytes".to_string())?;
            let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
                .map_err(|_| "stored auth_pubkey is invalid".to_string())?;
            let blob_bytes = hex::decode(&blob).unwrap_or_default();
            let new_hash_bytes: [u8; 32] = hex::decode(&new_hash_commit)
                .unwrap()
                .try_into()
                .map_err(|_| "new_hash_commitment is not 32 bytes".to_string())?;
            verifying_key
                .verify(
                    &call_auth_message(
                        contract_id,
                        old_commitment,
                        new_commitment,
                        nullifier,
                        &blob_bytes,
                        &new_hash_bytes,
                    ),
                    &Signature::from_bytes(auth_signature),
                )
                .map_err(|_| {
                    "call auth signature does not match the contract record                      (hash-commitment binding check failed)"
                        .to_string()
                })?;
        }
        let program = transition_program();
        let inputs =
            transition_public_inputs(contract_id, old_commitment, nullifier, new_commitment);
        let output = transition_output(contract_id, old_commitment, nullifier, new_commitment);
        // Private witness cells are masked out; values there are
        // ignored by the verifier.
        let (_, mem, mask) = build_transition_witness([0, 0], 0, 0);
        let verify_time_ms = zkvm_real::verify_proof_v2(
            &program,
            None,
            None,
            inputs,
            output,
            mem,
            mask,
            proof_bytes,
        )?;
        let version = record
            .version
            .checked_add(1)
            .ok_or_else(|| "contract version overflow".to_string())?;
        // All checks passed: mutate atomically from here.
        let record = self
            .contracts
            .get_mut(contract_id)
            .expect("contract checked above");
        record.encrypted_blob = blob;
        record.current_commitment = new_commitment;
        record.hash_commitment = new_hash_commit;
        record.version = version;
        self.nullifiers.insert(nullifier);
        Ok(CallReceipt {
            contract_id: contract_id.to_string(),
            old_commitment,
            new_commitment,
            nullifier,
            version,
            state_root: self.state_root(),
            verify_time_ms,
        })
    }

    /// Deterministic state root (hex sha256) over contracts sorted
    /// by id (all stored fields, length-prefixed) and used
    /// nullifiers sorted.
    pub fn state_root(&self) -> String {
        fn hash_str(hasher: &mut Sha256, s: &str) {
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        let mut hasher = Sha256::new();
        hasher.update(b"nusa-private-contract-registry:v2");
        hasher.update((self.contracts.len() as u64).to_le_bytes());
        for (id, record) in &self.contracts {
            hash_str(&mut hasher, id);
            hash_str(&mut hasher, &record.encrypted_blob);
            hash_str(&mut hasher, &record.wrapped_owner_key);
            match &record.wrapped_auditor_key {
                Some(v) => {
                    hasher.update([1u8]);
                    hash_str(&mut hasher, v);
                }
                None => hasher.update([0u8]),
            }
            hasher.update(record.current_commitment.to_le_bytes());
            hash_str(&mut hasher, &record.hash_commitment);
            hash_str(&mut hasher, &record.auth_pubkey);
            hash_str(&mut hasher, &record.program_hash);
            hasher.update(record.version.to_le_bytes());
        }
        hasher.update((self.nullifiers.len() as u64).to_le_bytes());
        for null in &self.nullifiers {
            hasher.update(null.to_le_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Public view: ONLY contract ids, current commitments, blob
    /// sizes, the used-nullifier count, and the state root. No
    /// ciphertext, wrapped keys, program hashes, versions, or any
    /// plaintext/amounts/parties.
    pub fn public_view(&self) -> serde_json::Value {
        serde_json::json!({
            "contracts": self.contracts.iter().map(|(id, record)| {
                serde_json::json!({
                    "id": id,
                    "commitment": record.current_commitment.to_string(),
                    "hash_commitment": record.hash_commitment,
                    "blob_size": record.encrypted_blob.len() / 2,
                })
            }).collect::<Vec<_>>(),
            "nullifier_count": self.nullifiers.len(),
            "state_root": self.state_root(),
        })
    }

    /// Versioned JSON snapshot (v2) for module_state persistence.
    /// Contains only ciphertext/wrapped keys/commitments/auth
    /// pubkeys (no plaintext, no secrets). v1 snapshots are
    /// rejected on restore (old commitments invalid).
    pub fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "v": 2,
            "contracts": self.contracts.iter().map(|(id, record)| {
                serde_json::json!({
                    "id": id,
                    "encrypted_blob": record.encrypted_blob,
                    "wrapped_owner_key": record.wrapped_owner_key,
                    "wrapped_auditor_key": record.wrapped_auditor_key,
                    "current_commitment": record.current_commitment.to_string(),
                    "hash_commitment": record.hash_commitment,
                    "auth_pubkey": record.auth_pubkey,
                    "program_hash": record.program_hash,
                    "version": record.version,
                })
            }).collect::<Vec<_>>(),
            "nullifiers": self.nullifiers.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
        })
    }

    /// Restore a snapshot, fully replacing state only after every
    /// entry validates (ids unique and well-formed, blobs/wrapped
    /// keys hex with minimum size, commitments nonzero field
    /// elements, program hashes 32 bytes, nullifiers unique field
    /// elements). A rejected snapshot leaves current state
    /// untouched. Not gated by the experimental ZK flag.
    pub fn restore(&mut self, v: serde_json::Value) -> Result<(), String> {
        if v.get("v").and_then(|x| x.as_u64()) != Some(2) {
            return Err(
                "unsupported private-contract snapshot version: v1 algebraic-only commitments are invalid under batch 24 v2 binding (hash commitment + auth pubkey required); redeploy required"
                    .to_string(),
            );
        }
        let contract_entries = v
            .get("contracts")
            .and_then(|x| x.as_array())
            .ok_or_else(|| "private-contract snapshot missing contracts".to_string())?;
        if contract_entries.len() > MAX_PRIVATE_CONTRACTS {
            return Err("private-contract snapshot exceeds contract cap".to_string());
        }
        let mut contracts: BTreeMap<String, PrivateContractRecord> = BTreeMap::new();
        for entry in contract_entries {
            let get_str = |key: &str| -> Result<&str, String> {
                entry
                    .get(key)
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| format!("private-contract snapshot entry missing {}", key))
            };
            let id = get_str("id")?;
            validate_contract_id(id)?;
            if contracts.contains_key(id) {
                return Err(format!(
                    "private-contract snapshot duplicate contract id: {}",
                    id
                ));
            }
            let commitment_value: u64 = entry
                .get("current_commitment")
                .and_then(|x| {
                    x.as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .or_else(|| x.as_u64())
                })
                .ok_or_else(|| {
                    "private-contract snapshot current_commitment not a u64".to_string()
                })?;
            let wrapped_auditor = match entry.get("wrapped_auditor_key") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(
                        "private-contract snapshot wrapped_auditor_key not a string/null"
                            .to_string(),
                    )
                }
            };
            let version = entry
                .get("version")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| "private-contract snapshot version not a u64".to_string())?;
            let (blob, wrapped_owner, wrapped_auditor, hash_commit, auth_key, hash) =
                validate_record_fields(
                    get_str("encrypted_blob")?,
                    get_str("wrapped_owner_key")?,
                    wrapped_auditor,
                    commitment_value,
                    get_str("hash_commitment")?,
                    get_str("auth_pubkey")?,
                    get_str("program_hash")?,
                )?;
            contracts.insert(
                id.to_string(),
                PrivateContractRecord {
                    encrypted_blob: blob,
                    wrapped_owner_key: wrapped_owner,
                    wrapped_auditor_key: wrapped_auditor,
                    current_commitment: commitment_value,
                    hash_commitment: hash_commit,
                    auth_pubkey: auth_key,
                    program_hash: hash,
                    version,
                },
            );
        }
        let nullifier_entries = v
            .get("nullifiers")
            .and_then(|x| x.as_array())
            .ok_or_else(|| "private-contract snapshot missing nullifiers".to_string())?;
        if nullifier_entries.len() > MAX_PRIVATE_NULLIFIERS {
            return Err("private-contract snapshot exceeds nullifier cap".to_string());
        }
        let mut nullifiers = BTreeSet::new();
        for entry in nullifier_entries {
            let null: u64 = entry
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| entry.as_u64())
                .ok_or_else(|| "private-contract snapshot nullifier not a u64".to_string())?;
            if null >= zkvm_real::MODULUS || !nullifiers.insert(null) {
                return Err("private-contract snapshot nullifier invalid or duplicate".to_string());
            }
        }
        self.contracts = contracts;
        self.nullifiers = nullifiers;
        Ok(())
    }
}

#[cfg(test)]
mod private_contract_tests {
    use super::*;

    const CODE: &[u8] = b"SECRET_CODE_MARKER wasm-ish bytes";
    const STATE_V0: &[u8] = b"nonce=0 SECRET_STATE_MARKER balance=12345 party=alice";
    const STATE_V1: &[u8] = b"nonce=1 SECRET_STATE_MARKER balance=12000 party=alice";

    struct Fixture {
        registry: PrivateContractRegistry,
        secret: OwnerSecret,
        owner_viewing: ViewingKey,
        auditor_viewing: ViewingKey,
        prepared: PreparedDeploy,
    }

    fn fixture(contract_id: &str) -> Fixture {
        let secret = derive_owner_secret(b"private-contract-test-secret");
        let owner_viewing = derive_viewing_key(b"owner-viewing-seed");
        let auditor_viewing = derive_viewing_key(b"auditor-viewing-seed");
        let prepared = prepare_deploy(
            contract_id,
            secret,
            &owner_viewing,
            Some(&auditor_viewing),
            CODE,
            STATE_V0,
        )
        .unwrap();
        let mut registry = PrivateContractRegistry::new().with_experimental_zk(true);
        registry
            .deploy(
                &prepared.contract_id,
                &prepared.encrypted_blob,
                &prepared.wrapped_owner_key,
                prepared.wrapped_auditor_key.as_deref(),
                prepared.initial_commitment,
                &prepared.hash_commitment,
                &prepared.auth_pubkey,
                &prepared.program_hash,
            )
            .unwrap();
        Fixture {
            registry,
            secret,
            owner_viewing,
            auditor_viewing,
            prepared,
        }
    }

    #[test]
    fn guest_program_matches_rust_mirror() {
        let secret = derive_owner_secret(b"mirror");
        let old_digest = state_digest_field(STATE_V0);
        let new_digest = state_digest_field(STATE_V1);
        let old_c = algebraic_commitment(secret, old_digest);
        let new_c = algebraic_commitment(secret, new_digest);
        let null = nullifier(secret, old_c);
        let program = transition_program();
        assert!(program.len() <= zkvm_real::MAX_V2_PROGRAM_LEN);
        zkvm_real::validate_program_v2(&program).unwrap();
        let inputs = transition_public_inputs("contract-1", old_c, null, new_c);
        let (acc, mem, _mask) = build_transition_witness(secret, old_digest, new_digest);
        let exec = zkvm_real::execute_v2(&program, acc, inputs, mem).unwrap();
        assert_eq!(
            exec.output,
            transition_output("contract-1", old_c, null, new_c)
        );
        // Digest/commitment helpers are deterministic and state-bound.
        assert_eq!(algebraic_commitment_for_state(secret, STATE_V0), old_c);
        assert_ne!(old_c, new_c);
        assert_ne!(contract_field("contract-1"), contract_field("contract-2"));
    }

    #[test]
    fn deploy_and_call_happy_path() {
        let mut fx = fixture("vault-1");
        let root_before = fx.registry.state_root();
        // Owner reads the deployed contract.
        let record = fx.registry.get("vault-1").unwrap().clone();
        assert_eq!(record.version, 0);
        let (code, state) = decrypt_with_viewing_key(
            "vault-1",
            &fx.owner_viewing,
            &record.encrypted_blob,
            &record.wrapped_owner_key,
        )
        .unwrap();
        assert_eq!(code, CODE);
        assert_eq!(state, STATE_V0);

        let call = prepare_call(
            "vault-1",
            fx.secret,
            &fx.prepared.contract_key,
            CODE,
            STATE_V0,
            STATE_V1,
        )
        .unwrap();
        assert_eq!(call.old_commitment, fx.prepared.initial_commitment);
        let receipt = fx
            .registry
            .apply_call(
                "vault-1",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap();
        assert_eq!(receipt.version, 1);
        assert_eq!(receipt.old_commitment, fx.prepared.initial_commitment);
        assert_eq!(receipt.new_commitment, call.new_commitment);
        assert!(fx.registry.is_nullifier_used(call.nullifier));
        assert_ne!(fx.registry.state_root(), root_before);

        // Same wrapped owner key reads the new version (contract
        // key unchanged across calls).
        let record = fx.registry.get("vault-1").unwrap().clone();
        assert_eq!(record.current_commitment, call.new_commitment);
        let (code, state) = decrypt_with_viewing_key(
            "vault-1",
            &fx.owner_viewing,
            &record.encrypted_blob,
            &record.wrapped_owner_key,
        )
        .unwrap();
        assert_eq!(code, CODE);
        assert_eq!(state, STATE_V1);
    }

    #[test]
    fn wrong_viewing_key_fails_decrypt() {
        let fx = fixture("vault-wrong-key");
        let record = fx.registry.get("vault-wrong-key").unwrap().clone();
        let wrong = derive_viewing_key(b"not-the-owner");
        assert!(unwrap_contract_key(
            "vault-wrong-key",
            &wrong,
            &hex::decode(&record.wrapped_owner_key).unwrap(),
        )
        .is_err());
        assert!(decrypt_with_viewing_key(
            "vault-wrong-key",
            &wrong,
            &record.encrypted_blob,
            &record.wrapped_owner_key,
        )
        .is_err());
        // Right viewing key, wrong contract id: wrap key + AAD bind
        // the id, so this fails too.
        assert!(decrypt_with_viewing_key(
            "vault-other",
            &fx.owner_viewing,
            &record.encrypted_blob,
            &record.wrapped_owner_key,
        )
        .is_err());
        // Viewing-key hex helpers round-trip and validate length.
        assert_eq!(
            viewing_key_from_hex(&viewing_key_to_hex(&fx.owner_viewing)).unwrap(),
            fx.owner_viewing
        );
        assert!(viewing_key_from_hex("abcd").is_err());
    }

    #[test]
    fn auditor_can_read() {
        let fx = fixture("vault-auditor");
        let record = fx.registry.get("vault-auditor").unwrap().clone();
        let wrapped_auditor = record.wrapped_auditor_key.clone().unwrap();
        let (code, state) = decrypt_with_viewing_key(
            "vault-auditor",
            &fx.auditor_viewing,
            &record.encrypted_blob,
            &wrapped_auditor,
        )
        .unwrap();
        assert_eq!(code, CODE);
        assert_eq!(state, STATE_V0);
        // Auditor key does not unwrap the owner-wrapped key and
        // vice versa (different wrap keys).
        assert!(decrypt_with_viewing_key(
            "vault-auditor",
            &fx.auditor_viewing,
            &record.encrypted_blob,
            &record.wrapped_owner_key,
        )
        .is_err());
    }

    #[test]
    fn tampered_proof_rejected_and_state_unchanged() {
        let mut fx = fixture("vault-tamper");
        let call = prepare_call(
            "vault-tamper",
            fx.secret,
            &fx.prepared.contract_key,
            CODE,
            STATE_V0,
            STATE_V1,
        )
        .unwrap();
        let root_before = fx.registry.state_root();
        let mut tampered = call.proof_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(fx
            .registry
            .apply_call(
                "vault-tamper",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &tampered,
            )
            .is_err());
        // Nothing mutated, nullifier not consumed: the genuine
        // proof still applies afterwards.
        assert_eq!(fx.registry.state_root(), root_before);
        assert!(!fx.registry.is_nullifier_used(call.nullifier));
        assert_eq!(fx.registry.get("vault-tamper").unwrap().version, 0);
        fx.registry
            .apply_call(
                "vault-tamper",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap();
    }

    #[test]
    fn nullifier_reuse_rejected() {
        let mut fx = fixture("vault-replay");
        let call = prepare_call(
            "vault-replay",
            fx.secret,
            &fx.prepared.contract_key,
            CODE,
            STATE_V0,
            STATE_V1,
        )
        .unwrap();
        // No-op call (new == current commitment) rejected before
        // proof verification, so it cannot burn the nullifier.
        let err = fx
            .registry
            .apply_call(
                "vault-replay",
                &call.new_encrypted_blob,
                fx.prepared.initial_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap_err();
        assert!(err.contains("equals current commitment"), "{}", err);
        assert!(!fx.registry.is_nullifier_used(call.nullifier));

        fx.registry
            .apply_call(
                "vault-replay",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap();
        // Exact replay: same nullifier, rejected as reuse.
        let err = fx
            .registry
            .apply_call(
                "vault-replay",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap_err();
        assert!(err.contains("nullifier already used"), "{}", err);
        assert_eq!(fx.registry.get("vault-replay").unwrap().version, 1);
        assert_eq!(fx.registry.used_nullifier_count(), 1);
    }

    #[test]
    fn wrong_old_commitment_rejected() {
        let mut fx = fixture("vault-wrong-old");
        // Proof is valid for a transition out of some other state,
        // but that old commitment is not the registry's current
        // one, so verification against current state fails.
        let call = prepare_call(
            "vault-wrong-old",
            fx.secret,
            &fx.prepared.contract_key,
            CODE,
            b"nonce=99 some other state",
            STATE_V1,
        )
        .unwrap();
        assert_ne!(call.old_commitment, fx.prepared.initial_commitment);
        let root_before = fx.registry.state_root();
        assert!(fx
            .registry
            .apply_call(
                "vault-wrong-old",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .is_err());
        assert_eq!(fx.registry.state_root(), root_before);
        assert!(!fx.registry.is_nullifier_used(call.nullifier));
        // Unknown contract id and zero new commitment also reject.
        assert!(fx
            .registry
            .apply_call(
                "nope",
                &call.new_encrypted_blob,
                call.new_commitment,
                7,
                &call.new_hash_commitment,
                &call.auth_signature,
                &[]
            )
            .is_err());
        assert!(fx
            .registry
            .apply_call(
                "vault-wrong-old",
                &call.new_encrypted_blob,
                0,
                7,
                &call.new_hash_commitment,
                &call.auth_signature,
                &[]
            )
            .is_err());
    }

    #[test]
    fn disabled_by_default_rejected() {
        // Explicitly disabled, independent of the test environment.
        let mut registry = PrivateContractRegistry::new().with_experimental_zk(false);
        assert!(!registry.is_experimental_zk_enabled());
        let secret = derive_owner_secret(b"disabled");
        let viewing = derive_viewing_key(b"disabled-viewing");
        let prepared = prepare_deploy("vault-off", secret, &viewing, None, CODE, STATE_V0).unwrap();
        let err = registry
            .deploy(
                "vault-off",
                &prepared.encrypted_blob,
                &prepared.wrapped_owner_key,
                None,
                prepared.initial_commitment,
                &prepared.hash_commitment,
                &prepared.auth_pubkey,
                &prepared.program_hash,
            )
            .unwrap_err();
        assert!(err.contains("disabled"), "{}", err);
        let err = registry
            .apply_call(
                "vault-off",
                &prepared.encrypted_blob,
                123,
                456,
                &prepared.hash_commitment,
                &[0u8; 64],
                &[],
            )
            .unwrap_err();
        assert!(err.contains("disabled"), "{}", err);
        assert_eq!(registry.contract_count(), 0);
    }

    #[test]
    fn deploy_validation() {
        let mut fx = fixture("vault-validate");
        let p = &fx.prepared;
        // Duplicate id.
        assert!(fx
            .registry
            .deploy(
                "vault-validate",
                &p.encrypted_blob,
                &p.wrapped_owner_key,
                None,
                p.initial_commitment,
                &p.hash_commitment,
                &p.auth_pubkey,
                &p.program_hash,
            )
            .is_err());
        // Zero / non-field commitment.
        for bad_commitment in [0, zkvm_real::MODULUS] {
            assert!(fx
                .registry
                .deploy(
                    "vault-x",
                    &p.encrypted_blob,
                    &p.wrapped_owner_key,
                    None,
                    bad_commitment,
                    &p.hash_commitment,
                    &p.auth_pubkey,
                    &p.program_hash,
                )
                .is_err());
        }
        // Empty / non-hex / too-short blob, bad wrapped key, bad
        // program hash, bad id.
        for (id, blob, wrapped, hash) in [
            (
                "vault-x",
                "",
                p.wrapped_owner_key.as_str(),
                p.program_hash.as_str(),
            ),
            (
                "vault-x",
                "zzzz",
                p.wrapped_owner_key.as_str(),
                p.program_hash.as_str(),
            ),
            (
                "vault-x",
                "aabb",
                p.wrapped_owner_key.as_str(),
                p.program_hash.as_str(),
            ),
            (
                "vault-x",
                p.encrypted_blob.as_str(),
                "aabb",
                p.program_hash.as_str(),
            ),
            (
                "vault-x",
                p.encrypted_blob.as_str(),
                p.wrapped_owner_key.as_str(),
                "aabb",
            ),
            (
                "",
                p.encrypted_blob.as_str(),
                p.wrapped_owner_key.as_str(),
                p.program_hash.as_str(),
            ),
            (
                " padded ",
                p.encrypted_blob.as_str(),
                p.wrapped_owner_key.as_str(),
                p.program_hash.as_str(),
            ),
        ] {
            assert!(
                fx.registry
                    .deploy(
                        id,
                        blob,
                        wrapped,
                        None,
                        p.initial_commitment,
                        &p.hash_commitment,
                        &p.auth_pubkey,
                        hash
                    )
                    .is_err(),
                "deploy should reject id={:?} blob={:?}",
                id,
                blob
            );
        }
        assert_eq!(fx.registry.contract_count(), 1);
    }

    #[test]
    fn snapshot_restore_and_state_root() {
        let mut fx = fixture("vault-snap-a");
        // Second contract without an auditor.
        let secret2 = derive_owner_secret(b"second-secret");
        let viewing2 = derive_viewing_key(b"second-viewing");
        let prepared2 =
            prepare_deploy("vault-snap-b", secret2, &viewing2, None, CODE, STATE_V1).unwrap();
        fx.registry
            .deploy(
                "vault-snap-b",
                &prepared2.encrypted_blob,
                &prepared2.wrapped_owner_key,
                None,
                prepared2.initial_commitment,
                &prepared2.hash_commitment,
                &prepared2.auth_pubkey,
                &prepared2.program_hash,
            )
            .unwrap();

        let snap = fx.registry.snapshot();
        let root = fx.registry.state_root();
        let mut restored = PrivateContractRegistry::new().with_experimental_zk(true);
        restored.restore(snap.clone()).unwrap();
        assert_eq!(restored.state_root(), root);
        assert_eq!(restored.public_view(), fx.registry.public_view());
        assert_eq!(restored.contract_count(), 2);
        assert_eq!(
            restored.get("vault-snap-a").unwrap(),
            fx.registry.get("vault-snap-a").unwrap()
        );
        assert!(restored
            .get("vault-snap-b")
            .unwrap()
            .wrapped_auditor_key
            .is_none());

        // Tampered snapshots are rejected and leave state untouched.
        assert_eq!(snap["v"], 2);
        let mut bad = snap.clone();
        bad["v"] = serde_json::json!(1);
        let err = restored.restore(bad).unwrap_err();
        assert!(err.contains("v1 algebraic-only"), "{}", err);
        let mut bad = snap.clone();
        bad["contracts"][0]["current_commitment"] = serde_json::json!("0");
        assert!(restored.restore(bad).is_err());
        let mut bad = snap.clone();
        let dup = bad["contracts"][0].clone();
        bad["contracts"].as_array_mut().unwrap().push(dup);
        assert!(restored.restore(bad).is_err());
        let mut bad = snap.clone();
        bad["nullifiers"] = serde_json::json!(["7", "7"]);
        assert!(restored.restore(bad).is_err());
        assert_eq!(restored.state_root(), root);
    }

    #[test]
    fn public_view_contains_no_plaintext_or_secrets() {
        let fx = fixture("vault-public");
        let view = fx.registry.public_view();
        let serialized = serde_json::to_string(&view).unwrap();
        // Only the allowed fields are present.
        assert_eq!(view["contracts"].as_array().unwrap().len(), 1);
        assert_eq!(view["contracts"][0]["id"], "vault-public");
        assert_eq!(
            view["contracts"][0]["commitment"],
            fx.prepared.initial_commitment.to_string()
        );
        assert_eq!(
            view["contracts"][0]["blob_size"].as_u64().unwrap() as usize,
            fx.prepared.encrypted_blob.len() / 2
        );
        assert_eq!(view["nullifier_count"], 0);
        assert_eq!(view["state_root"], fx.registry.state_root());
        // No plaintext markers, amounts, parties, keys, ciphertext,
        // wrapped keys, or program hash anywhere in the view.
        for marker in [
            "SECRET_CODE_MARKER",
            "SECRET_STATE_MARKER",
            "12345",
            "alice",
            &viewing_key_to_hex(&fx.owner_viewing),
            &viewing_key_to_hex(&fx.auditor_viewing),
            &hex::encode(fx.prepared.contract_key),
            &fx.prepared.encrypted_blob,
            &fx.prepared.wrapped_owner_key,
            fx.prepared.wrapped_auditor_key.as_deref().unwrap(),
            &fx.prepared.program_hash,
        ] {
            assert!(
                !serialized.contains(marker),
                "public view leaked marker: {}",
                marker
            );
        }
        // Snapshot likewise carries no plaintext/secrets (only
        // ciphertext + wrapped keys + commitments).
        let snap_serialized = serde_json::to_string(&fx.registry.snapshot()).unwrap();
        for marker in [
            "SECRET_CODE_MARKER",
            "SECRET_STATE_MARKER",
            "alice",
            &viewing_key_to_hex(&fx.owner_viewing),
            &hex::encode(fx.prepared.contract_key),
        ] {
            assert!(
                !snap_serialized.contains(marker),
                "snapshot leaked marker: {}",
                marker
            );
        }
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

    fn fe_sqrt(n: u64) -> Option<u64> {
        if n == 0 {
            return Some(0);
        }
        let p = zkvm_real::MODULUS;
        if fe_pow(n, (p - 1) / 2) != 1 {
            return None;
        }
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
    fn forged_algebraic_secret_cannot_call() {
        // Audit batch 21 attack: attacker picks s0 and an arbitrary
        // old-state, solves s1 so the algebraic commitment matches
        // the registry's current commitment. The guest proof
        // verifies, but batch 24 binding (hash commitment + Ed25519
        // auth signature for the record) must reject the call.
        let mut fx = fixture("vault-forge");
        let current = fx.prepared.initial_commitment;
        let attacker_old_state = b"nonce=0 attacker invented state";
        let attacker_new_state = b"nonce=1 attacker takes over";
        let digest = state_digest_field(attacker_old_state);
        let attacker_s0 = 9_876u64;
        let inner = fe_sqrt(zkvm_real::fe_sub(current, PC2))
            .expect("current - PC2 is a quadratic residue by construction");
        let attacker_s1 = zkvm_real::fe_sub(
            zkvm_real::fe_sub(
                inner,
                zkvm_real::fe_square(zkvm_real::fe_add(attacker_s0, PC1)),
            ),
            digest,
        );
        let forged = [attacker_s0, attacker_s1];
        assert_ne!(forged, fx.secret);
        assert_eq!(algebraic_commitment(forged, digest), current);
        assert_ne!(
            hash_commitment(
                forged,
                "vault-forge",
                attacker_old_state,
                &fx.prepared.program_hash
            ),
            hash_commitment(
                fx.secret,
                "vault-forge",
                STATE_V0,
                &fx.prepared.program_hash
            )
        );
        assert_ne!(
            auth_pubkey(forged, "vault-forge"),
            auth_pubkey(fx.secret, "vault-forge")
        );

        // Attacker prepares a call with the forged secret (algebraic
        // proof really proves) and a blob under a key they control.
        let attacker_key = generate_contract_key().unwrap();
        let forged_call = prepare_call(
            "vault-forge",
            forged,
            &attacker_key,
            CODE,
            attacker_old_state,
            attacker_new_state,
        )
        .unwrap();
        assert_eq!(forged_call.old_commitment, current);
        let root_before = fx.registry.state_root();
        let err = fx
            .registry
            .apply_call(
                "vault-forge",
                &forged_call.new_encrypted_blob,
                forged_call.new_commitment,
                forged_call.nullifier,
                &forged_call.new_hash_commitment,
                &forged_call.auth_signature,
                &forged_call.proof_bytes,
            )
            .unwrap_err();
        assert!(err.contains("auth signature"), "{}", err);
        assert_eq!(fx.registry.state_root(), root_before);
        assert!(!fx.registry.is_nullifier_used(forged_call.nullifier));
        assert_eq!(fx.registry.get("vault-forge").unwrap().version, 0);

        // Genuine owner call still applies afterwards.
        let call = prepare_call(
            "vault-forge",
            fx.secret,
            &fx.prepared.contract_key,
            CODE,
            STATE_V0,
            STATE_V1,
        )
        .unwrap();
        fx.registry
            .apply_call(
                "vault-forge",
                &call.new_encrypted_blob,
                call.new_commitment,
                call.nullifier,
                &call.new_hash_commitment,
                &call.auth_signature,
                &call.proof_bytes,
            )
            .unwrap();
        assert_eq!(fx.registry.get("vault-forge").unwrap().version, 1);
    }

    #[test]
    fn hash_commitment_binds_secret_and_contract_data() {
        let secret = derive_owner_secret(b"bind-pc");
        let prog = program_hash(CODE);
        let base = hash_commitment(secret, "vault-a", STATE_V0, &prog);
        assert_ne!(base, hash_commitment(secret, "vault-b", STATE_V0, &prog));
        assert_ne!(base, hash_commitment(secret, "vault-a", STATE_V1, &prog));
        assert_ne!(
            base,
            hash_commitment(derive_owner_secret(b"other"), "vault-a", STATE_V0, &prog)
        );
        assert_eq!(base, hash_commitment(secret, "vault-a", STATE_V0, &prog));
    }
}
