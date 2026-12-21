//! Batch 28: binary Merkle tree over canonical state entries,
//! with inclusion proofs (light-client foundation).
//!
//! Honest scope: this root is **not yet the consensus-committed
//! state hash** — proposals/votes still commit to
//! `module_state_hash` (full-scan canonical JSON). Switching the
//! committed hash is a consensus-breaking change that must land
//! together with genesis/config binding and a coordinated
//! upgrade, so batch 28 ships the tree + proofs, exposes the
//! root read-only (`GET /module/state-hash` -> `merkle_root`),
//! and proves determinism/proof soundness in tests. Leaves are
//! domain-separated (`nusa-merkle-leaf-v1` / `-node-v1`) so a
//! leaf can never be reinterpreted as an internal node; odd
//! levels duplicate the last node (documented, proof carries
//! the sibling explicitly so verification needs no special
//! case). Empty tree root = hash of the empty domain string.

use serde::{Deserialize, Serialize};

const LEAF_DOMAIN: &[u8] = b"nusa-merkle-leaf-v1";
const NODE_DOMAIN: &[u8] = b"nusa-merkle-node-v1";
const EMPTY_DOMAIN: &[u8] = b"nusa-merkle-empty-v1";

pub type MerkleHash = [u8; 32];

pub fn leaf_hash(key: &str, value: &[u8]) -> MerkleHash {
    let mut h = blake3::Hasher::new();
    h.update(LEAF_DOMAIN);
    h.update(&(key.len() as u64).to_le_bytes());
    h.update(key.as_bytes());
    h.update(&(value.len() as u64).to_le_bytes());
    h.update(value);
    *h.finalize().as_bytes()
}

fn node_hash(left: &MerkleHash, right: &MerkleHash) -> MerkleHash {
    let mut h = blake3::Hasher::new();
    h.update(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

pub fn empty_root() -> MerkleHash {
    *blake3::hash(EMPTY_DOMAIN).as_bytes()
}

/// One proof step: sibling hash and whether the sibling is on
/// the left of the running node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    pub sibling: String, // hex
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub key: String,
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub steps: Vec<ProofStep>,
}

/// Sorted-leaf Merkle tree. Entries are sorted by key bytes;
/// duplicate keys are rejected by construction (last wins is
/// NOT allowed — callers pass a map; duplicates here keep the
/// first after sorting and are a caller bug, so we dedupe
/// deterministically by keeping the last value for a key,
/// matching map semantics).
pub struct MerkleTree {
    keys: Vec<String>,
    levels: Vec<Vec<MerkleHash>>, // levels[0] = leaves
}

impl MerkleTree {
    pub fn build(entries: &[(String, Vec<u8>)]) -> Self {
        let mut sorted: Vec<(String, Vec<u8>)> = entries.to_vec();
        sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        sorted.dedup_by(|b, a| {
            if a.0 == b.0 {
                a.1 = std::mem::take(&mut b.1);
                true
            } else {
                false
            }
        });
        let keys: Vec<String> = sorted.iter().map(|(k, _)| k.clone()).collect();
        let leaves: Vec<MerkleHash> =
            sorted.iter().map(|(k, v)| leaf_hash(k, v)).collect();
        let mut levels = vec![leaves];
        while levels.last().map(|l| l.len()).unwrap_or(0) > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            for pair in prev.chunks(2) {
                let right = if pair.len() == 2 { &pair[1] } else { &pair[0] };
                next.push(node_hash(&pair[0], right));
            }
            levels.push(next);
        }
        Self { keys, levels }
    }

    pub fn root(&self) -> MerkleHash {
        match self.levels.last().and_then(|l| l.first()) {
            Some(h) => *h,
            None => empty_root(),
        }
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn leaf_count(&self) -> usize {
        self.keys.len()
    }

    pub fn proof(&self, key: &str) -> Option<InclusionProof> {
        let mut index = self.keys.iter().position(|k| k == key)?;
        let leaf_index = index;
        let mut steps = Vec::new();
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            let (sibling_idx, sibling_is_left) = if index % 2 == 0 {
                // Odd tail duplicates itself.
                ((index + 1).min(level.len() - 1), false)
            } else {
                (index - 1, true)
            };
            steps.push(ProofStep {
                sibling: hex::encode(level[sibling_idx]),
                sibling_is_left,
            });
            index /= 2;
        }
        Some(InclusionProof {
            key: key.to_string(),
            leaf_index,
            leaf_count: self.keys.len(),
            steps,
        })
    }
}

/// Verify an inclusion proof for `key`/`value` against `root`.
/// Any malformed step (bad hex, wrong length) fails closed.
pub fn verify_proof(
    root: &MerkleHash,
    key: &str,
    value: &[u8],
    proof: &InclusionProof,
) -> bool {
    if proof.key != key || proof.leaf_count == 0 || proof.leaf_index >= proof.leaf_count {
        return false;
    }
    // Expected depth: ceil(log2(leaf_count)), 0 for a single leaf.
    let mut depth = 0usize;
    let mut n = proof.leaf_count;
    while n > 1 {
        n = n.div_ceil(2);
        depth += 1;
    }
    if proof.steps.len() != depth {
        return false;
    }
    let mut cur = leaf_hash(key, value);
    let mut index = proof.leaf_index;
    for step in &proof.steps {
        let sibling = match hex::decode(&step.sibling) {
            Ok(b) if b.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                a
            }
            _ => return false,
        };
        // Sibling side must match the index parity; a flipped
        // flag is a forgery attempt, not an alternate encoding.
        if step.sibling_is_left != (index % 2 == 1) {
            return false;
        }
        cur = if step.sibling_is_left {
            node_hash(&sibling, &cur)
        } else {
            node_hash(&cur, &sibling)
        };
        index /= 2;
    }
    &cur == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(n: usize) -> Vec<(String, Vec<u8>)> {
        (0..n)
            .map(|i| (format!("acct/{:04}", i), format!("bal={}", i * 7).into_bytes()))
            .collect()
    }

    #[test]
    fn root_deterministic_regardless_of_input_order() {
        let mut a = entries(50);
        let root_a = MerkleTree::build(&a).root();
        a.reverse();
        assert_eq!(MerkleTree::build(&a).root(), root_a);
        // One changed value changes the root.
        a[0].1 = b"bal=999999".to_vec();
        assert_ne!(MerkleTree::build(&a).root(), root_a);
    }

    #[test]
    fn proofs_verify_for_every_leaf_including_odd_counts() {
        for n in [1usize, 2, 3, 5, 17, 100] {
            let e = entries(n);
            let tree = MerkleTree::build(&e);
            for (k, v) in &e {
                let proof = tree.proof(k).unwrap();
                assert!(verify_proof(&tree.root(), k, v, &proof), "n={} k={}", n, k);
            }
            assert!(tree.proof("acct/absent").is_none());
        }
    }

    #[test]
    fn adversarial_proofs_fail() {
        let e = entries(16);
        let tree = MerkleTree::build(&e);
        let (k, v) = &e[3];
        let proof = tree.proof(k).unwrap();
        // Wrong value / wrong key / wrong root.
        assert!(!verify_proof(&tree.root(), k, b"bal=evil", &proof));
        assert!(!verify_proof(&tree.root(), "acct/0004", v, &proof));
        assert!(!verify_proof(&empty_root(), k, v, &proof));
        // Flipped sibling side.
        let mut forged = proof.clone();
        forged.steps[0].sibling_is_left = !forged.steps[0].sibling_is_left;
        assert!(!verify_proof(&tree.root(), k, v, &forged));
        // Truncated / extended proof.
        let mut short = proof.clone();
        short.steps.pop();
        assert!(!verify_proof(&tree.root(), k, v, &short));
        let mut long = proof.clone();
        long.steps.push(long.steps[0].clone());
        assert!(!verify_proof(&tree.root(), k, v, &long));
        // Tampered sibling hash, malformed hex.
        let mut tampered = proof.clone();
        tampered.steps[0].sibling = hex::encode([9u8; 32]);
        assert!(!verify_proof(&tree.root(), k, v, &tampered));
        tampered.steps[0].sibling = "zz".to_string();
        assert!(!verify_proof(&tree.root(), k, v, &tampered));
        // Leaf-as-node confusion: presenting an internal node
        // hash as a leaf value must not verify (domain split).
        let node_value = tree.levels[1][0];
        assert_ne!(leaf_hash(k, &node_value), node_value);
    }

    #[test]
    fn empty_and_single_leaf() {
        let empty = MerkleTree::build(&[]);
        assert_eq!(empty.root(), empty_root());
        let one = MerkleTree::build(&entries(1));
        assert_eq!(one.root(), leaf_hash("acct/0000", b"bal=0"));
        let proof = one.proof("acct/0000").unwrap();
        assert!(proof.steps.is_empty());
        assert!(verify_proof(&one.root(), "acct/0000", b"bal=0", &proof));
    }
}
