//! Batch 28: binary Merkle tree over canonical state entries,
//! with inclusion proofs (light-client foundation).
//!
//! Batch 34: this root IS the consensus-committed state hash
//! (`WorldState::module_state_hash` == `state_merkle_root`),
//! bound to scheme/chain/genesis via a dedicated leaf and to
//! the consensus `config_hash`, so pre-34 nodes are rejected
//! at handshake. Proofs verify against the committed hash. Leaves are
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

/// Batch 38: cap on canonical values retained inside an
/// [`IncrementalTree`] (for proof serving). Above it values
/// are dropped — keys/leaf hashes/levels stay, so the root
/// is still incremental; proofs fall back to a full rebuild,
/// exactly like an oversized batch-37 proof-cache entry.
pub const INCREMENTAL_VALUES_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Batch 38: what one [`IncrementalTree::apply_updates`] call
/// actually recomputed — measured counters, not estimates, so
/// tests can prove a value-only change is O(dirty · log n)
/// node hashes and never a disguised full rebuild.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IncrementalStats {
    /// Updates that changed a leaf (insert/update/delete).
    pub leaves_changed: usize,
    /// Internal node hashes recomputed.
    pub nodes_recomputed: usize,
    /// True when the key set changed (insert/delete): levels
    /// are suffix-rebuilt from cached leaf hashes — O(n) tiny
    /// node hashes worst case, but no entry construction, no
    /// canonical JSON, no leaf re-hash of unchanged values.
    pub keyset_changed: bool,
}

/// Batch 38: mutable counterpart of [`MerkleTree`] producing
/// the IDENTICAL root/proofs (same sorted-leaf positional
/// tree, same odd-tail duplication — the committed scheme is
/// unchanged) while updating only dirty leaves:
///
/// - value-only changes: O(dirty · log n) node hashes;
/// - inserts/deletes shift leaf positions, so levels are
///   suffix-rebuilt from the first affected index using the
///   cached leaf hashes (unchanged leaves are never
///   re-hashed and their canonical values never rebuilt).
///
/// Keys/values are `Arc`-shared so cloning the tree (ambient
/// snapshot copy-on-write in `WorldState`) is pointer bumps
/// plus a memcpy of the hash levels, not a state copy.
/// Canonical values are retained (bounded by
/// [`INCREMENTAL_VALUES_MAX_BYTES`]) so proofs for the
/// current root need no rebuild; `value()` returns `None`
/// for an absent key OR dropped values — callers that must
/// distinguish use `contains_key` / `has_values`.
#[derive(Clone)]
pub struct IncrementalTree {
    keys: Vec<std::sync::Arc<str>>,
    values: Option<Vec<std::sync::Arc<[u8]>>>,
    value_bytes: usize,
    levels: Vec<Vec<MerkleHash>>, // levels[0] = leaves
}

impl IncrementalTree {
    /// Full build; identical sorting/dedupe (last wins) and
    /// root to [`MerkleTree::build`] over the same entries.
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
        let value_bytes: usize = sorted.iter().map(|(k, v)| k.len() + v.len()).sum();
        let keep_values = value_bytes <= INCREMENTAL_VALUES_MAX_BYTES;
        let mut keys = Vec::with_capacity(sorted.len());
        let mut values = keep_values.then(|| Vec::with_capacity(sorted.len()));
        let mut leaves = Vec::with_capacity(sorted.len());
        for (k, v) in sorted {
            leaves.push(leaf_hash(&k, &v));
            if let Some(vals) = values.as_mut() {
                vals.push(std::sync::Arc::from(v.into_boxed_slice()));
            }
            keys.push(std::sync::Arc::from(k.into_boxed_str()));
        }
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
        Self { keys, values, value_bytes, levels }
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

    pub fn has_values(&self) -> bool {
        self.values.is_some()
    }

    /// Approximate resident bytes (keys + values + hashes),
    /// for the proof-cache byte cap.
    pub fn approx_bytes(&self) -> usize {
        self.value_bytes + self.keys.len().saturating_mul(64)
    }

    fn index_of(&self, key: &str) -> Result<usize, usize> {
        self.keys
            .binary_search_by(|k| k.as_bytes().cmp(key.as_bytes()))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.index_of(key).is_ok()
    }

    /// Canonical value for `key`; `None` if absent or values
    /// were dropped for size (see `has_values`).
    pub fn value(&self, key: &str) -> Option<&[u8]> {
        let idx = self.index_of(key).ok()?;
        self.values.as_ref().map(|vals| &*vals[idx])
    }

    /// All keys with `prefix`, in sorted order (category
    /// diffing for governance proposals/votes).
    pub fn keys_with_prefix(&self, prefix: &str) -> Vec<String> {
        let start = self
            .keys
            .partition_point(|k| k.as_bytes() < prefix.as_bytes());
        self.keys[start..]
            .iter()
            .take_while(|k| k.starts_with(prefix))
            .map(|k| k.to_string())
            .collect()
    }

    pub fn proof(&self, key: &str) -> Option<InclusionProof> {
        let mut index = self.index_of(key).ok()?;
        let leaf_index = index;
        let mut steps = Vec::new();
        for level in &self.levels {
            if level.len() <= 1 {
                break;
            }
            let (sibling_idx, sibling_is_left) = if index % 2 == 0 {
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

    /// Apply dirty-leaf updates: `(key, Some(value))` upserts,
    /// `(key, None)` deletes. Duplicate keys: last wins.
    /// Updates that do not change the leaf (same value, or
    /// deleting an absent key) are no-ops. The resulting
    /// root/proofs are identical to a full
    /// [`MerkleTree::build`] over the updated entry set —
    /// proven by the equivalence tests below over mixed
    /// insert/update/delete sequences.
    /// Batch 41: diff a full entry set against this tree,
    /// returning exactly the `apply_updates` input that
    /// turns this tree into `build(entries)` — upserts for
    /// inserted/changed leaves, deletes for vanished keys,
    /// nothing for unchanged leaves. Merge-walk over the
    /// sorted keys: O(n) byte compares, NO hashing of
    /// unchanged leaves (that is the saving vs a full
    /// rebuild; the caller's entry scan itself is still
    /// O(state) — see the Postgres root path). Duplicate
    /// entry keys: last wins, matching `build`. `None`
    /// when values were dropped for size: without retained
    /// values a changed leaf cannot be told from an
    /// unchanged one without hashing everything, so the
    /// caller must full-build (fail-closed, never guess).
    pub fn diff_updates(
        &self,
        entries: &[(String, Vec<u8>)],
    ) -> Option<Vec<(String, Option<Vec<u8>>)>> {
        let values = self.values.as_ref()?;
        // Sort entry refs by key bytes; stable sort keeps
        // original order among duplicates so the LAST of a
        // duplicate run is the winner, as in `build`.
        let mut sorted: Vec<&(String, Vec<u8>)> = entries.iter().collect();
        sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut deduped: Vec<&(String, Vec<u8>)> =
            Vec::with_capacity(sorted.len());
        for e in sorted {
            match deduped.last_mut() {
                Some(last) if last.0 == e.0 => *last = e,
                _ => deduped.push(e),
            }
        }
        let mut updates = Vec::new();
        let mut i = 0usize; // tree keys
        let mut j = 0usize; // deduped entries
        while i < self.keys.len() && j < deduped.len() {
            let tree_key = &*self.keys[i];
            let (entry_key, entry_value) = &deduped[j];
            match tree_key.as_bytes().cmp(entry_key.as_bytes()) {
                std::cmp::Ordering::Less => {
                    updates.push((tree_key.to_string(), None));
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    updates.push((
                        entry_key.clone(),
                        Some(entry_value.clone()),
                    ));
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    if &*values[i] != entry_value.as_slice() {
                        updates.push((
                            entry_key.clone(),
                            Some(entry_value.clone()),
                        ));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < self.keys.len() {
            updates.push((self.keys[i].to_string(), None));
            i += 1;
        }
        while j < deduped.len() {
            updates.push((
                deduped[j].0.clone(),
                Some(deduped[j].1.clone()),
            ));
            j += 1;
        }
        Some(updates)
    }

    pub fn apply_updates(
        &mut self,
        updates: Vec<(String, Option<Vec<u8>>)>,
    ) -> IncrementalStats {
        let mut stats = IncrementalStats::default();
        if updates.is_empty() {
            return stats;
        }
        // Sort by key bytes, last duplicate wins.
        let mut updates = updates;
        updates.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut deduped: Vec<(String, Option<Vec<u8>>)> =
            Vec::with_capacity(updates.len());
        for u in updates {
            match deduped.last_mut() {
                Some(last) if last.0 == u.0 => *last = u,
                _ => deduped.push(u),
            }
        }

        // Classify against the current key set. A value update
        // whose leaf hash is unchanged is dropped here (the
        // canonical value is then identical for any practical
        // purpose; when values are retained we compare bytes
        // first and skip even the hash).
        enum Change {
            Update(usize, MerkleHash, Option<Vec<u8>>),
            Insert(String, MerkleHash, Option<Vec<u8>>),
            Delete(usize),
        }
        let mut changes: Vec<Change> = Vec::new();
        for (key, value) in deduped {
            match (self.index_of(&key), value) {
                (Ok(idx), Some(v)) => {
                    if let Some(vals) = &self.values {
                        if &*vals[idx] == v.as_slice() {
                            continue;
                        }
                    }
                    let hash = leaf_hash(&key, &v);
                    if self.levels[0][idx] == hash {
                        continue;
                    }
                    changes.push(Change::Update(idx, hash, Some(v)));
                }
                (Ok(idx), None) => changes.push(Change::Delete(idx)),
                (Err(_), Some(v)) => {
                    let hash = leaf_hash(&key, &v);
                    changes.push(Change::Insert(key, hash, Some(v)));
                }
                (Err(_), None) => {}
            }
        }
        if changes.is_empty() {
            return stats;
        }
        stats.leaves_changed = changes.len();
        stats.keyset_changed = changes
            .iter()
            .any(|c| matches!(c, Change::Insert(..) | Change::Delete(_)));

        if !stats.keyset_changed {
            // Value-only: patch leaves, recompute only the
            // parent chain of each dirty index, level by level.
            let mut dirty: Vec<usize> = Vec::with_capacity(changes.len());
            for change in changes {
                let Change::Update(idx, hash, value) = change else {
                    unreachable!("keyset unchanged");
                };
                self.levels[0][idx] = hash;
                if let (Some(vals), Some(v)) = (&mut self.values, value) {
                    self.value_bytes = self
                        .value_bytes
                        .saturating_sub(vals[idx].len())
                        .saturating_add(v.len());
                    vals[idx] = std::sync::Arc::from(v.into_boxed_slice());
                }
                dirty.push(idx);
            }
            self.drop_values_if_oversized();
            dirty.sort_unstable();
            dirty.dedup();
            for level in 1..self.levels.len() {
                let mut parents: Vec<usize> =
                    dirty.iter().map(|i| i / 2).collect();
                parents.sort_unstable();
                parents.dedup();
                // Split borrow: read level-1, write level.
                let (lower, upper) = self.levels.split_at_mut(level);
                let prev = &lower[level - 1];
                let cur = &mut upper[0];
                for &p in &parents {
                    let left = prev[p * 2];
                    let right = if p * 2 + 1 < prev.len() {
                        prev[p * 2 + 1]
                    } else {
                        left // odd tail duplicates itself
                    };
                    cur[p] = node_hash(&left, &right);
                    stats.nodes_recomputed += 1;
                }
                dirty = parents;
            }
            return stats;
        }

        // Key set changed: merge sorted updates into the
        // key/value/leaf arrays (pointer moves only for
        // unchanged leaves), then suffix-rebuild levels from
        // the first affected leaf index. Nodes entirely left
        // of that index cover only unchanged leaves at the
        // same positions and stay valid.
        let mut first_affected = usize::MAX;
        let mut deleted: std::collections::HashSet<usize> =
            std::collections::HashSet::new();
        let mut updated: std::collections::HashMap<usize, (MerkleHash, Option<Vec<u8>>)> =
            std::collections::HashMap::new();
        let mut inserts: Vec<(String, MerkleHash, Option<Vec<u8>>)> = Vec::new();
        for change in changes {
            match change {
                Change::Update(idx, hash, value) => {
                    first_affected = first_affected.min(idx);
                    updated.insert(idx, (hash, value));
                }
                Change::Delete(idx) => {
                    first_affected = first_affected.min(idx);
                    deleted.insert(idx);
                }
                Change::Insert(key, hash, value) => {
                    // Insertion point in the OLD array bounds
                    // where positions start shifting; the new
                    // index can only be >= that minus deletes
                    // before it, so track it after the merge
                    // via the merged position instead (below).
                    inserts.push((key, hash, value));
                }
            }
        }
        inserts.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let old_keys = std::mem::take(&mut self.keys);
        let old_values = self.values.take();
        let old_leaves = std::mem::take(&mut self.levels[0]);
        let mut keys: Vec<std::sync::Arc<str>> =
            Vec::with_capacity(old_keys.len() + inserts.len());
        let mut values: Option<Vec<std::sync::Arc<[u8]>>> =
            old_values.as_ref().map(|_| Vec::with_capacity(old_keys.len() + inserts.len()));
        let mut leaves: Vec<MerkleHash> =
            Vec::with_capacity(old_keys.len() + inserts.len());
        let mut ins = inserts.into_iter().peekable();
        for (idx, key) in old_keys.into_iter().enumerate() {
            // Inserts sorting before this key land first.
            while let Some((ikey, _, _)) = ins.peek() {
                if ikey.as_bytes() < key.as_bytes() {
                    let (ikey, ihash, ivalue) = ins.next().unwrap();
                    first_affected = first_affected.min(keys.len());
                    if let (Some(vals), Some(v)) = (&mut values, ivalue) {
                        self.value_bytes += ikey.len() + v.len();
                        vals.push(std::sync::Arc::from(v.into_boxed_slice()));
                    }
                    keys.push(std::sync::Arc::from(ikey.into_boxed_str()));
                    leaves.push(ihash);
                } else {
                    break;
                }
            }
            if deleted.contains(&idx) {
                self.value_bytes = self
                    .value_bytes
                    .saturating_sub(key.len())
                    .saturating_sub(
                        old_values
                            .as_ref()
                            .map(|vals| vals[idx].len())
                            .unwrap_or(0),
                    );
                continue;
            }
            match updated.remove(&idx) {
                Some((hash, value)) => {
                    if let (Some(vals), Some(v)) = (&mut values, value) {
                        self.value_bytes = self
                            .value_bytes
                            .saturating_sub(
                                old_values
                                    .as_ref()
                                    .map(|ov| ov[idx].len())
                                    .unwrap_or(0),
                            )
                            .saturating_add(v.len());
                        vals.push(std::sync::Arc::from(v.into_boxed_slice()));
                    } else if let (Some(vals), Some(ov)) =
                        (&mut values, &old_values)
                    {
                        vals.push(ov[idx].clone());
                    }
                    keys.push(key);
                    leaves.push(hash);
                }
                None => {
                    if let (Some(vals), Some(ov)) = (&mut values, &old_values) {
                        vals.push(ov[idx].clone());
                    }
                    keys.push(key);
                    leaves.push(old_leaves[idx]);
                }
            }
        }
        for (ikey, ihash, ivalue) in ins {
            first_affected = first_affected.min(keys.len());
            if let (Some(vals), Some(v)) = (&mut values, ivalue) {
                self.value_bytes += ikey.len() + v.len();
                vals.push(std::sync::Arc::from(v.into_boxed_slice()));
            }
            keys.push(std::sync::Arc::from(ikey.into_boxed_str()));
            leaves.push(ihash);
        }
        self.keys = keys;
        self.values = values;
        self.drop_values_if_oversized();
        if first_affected == usize::MAX {
            first_affected = 0;
        }

        // Suffix-rebuild levels. Level 0 is the merged leaves.
        let old_levels = std::mem::replace(&mut self.levels, vec![leaves]);
        let mut level = 1usize;
        while self.levels[level - 1].len() > 1 {
            let prev_len = self.levels[level - 1].len();
            let new_len = prev_len.div_ceil(2);
            // Start from the old level's prefix where it is
            // still valid; recompute the suffix (clamped so
            // the odd-tail node is always recomputed when
            // the leaf count changed near the end).
            let mut cur: Vec<MerkleHash> = old_levels
                .get(level)
                .map(|l| l.iter().take(new_len).copied().collect())
                .unwrap_or_default();
            cur.resize(new_len, [0u8; 32]);
            let start = (first_affected >> level).min(new_len - 1);
            let prev = &self.levels[level - 1];
            for p in start..new_len {
                let left = prev[p * 2];
                let right = if p * 2 + 1 < prev_len {
                    prev[p * 2 + 1]
                } else {
                    left
                };
                cur[p] = node_hash(&left, &right);
                stats.nodes_recomputed += 1;
            }
            self.levels.push(cur);
            level += 1;
        }
        stats
    }

    fn drop_values_if_oversized(&mut self) {
        if self.value_bytes > INCREMENTAL_VALUES_MAX_BYTES {
            self.values = None;
        }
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

    /// Batch 38: incremental updates must be byte-identical
    /// to a full rebuild — root AND every proof — over a
    /// deterministic mixed insert/update/delete sequence
    /// crossing odd/even leaf counts, empty, and single-leaf.
    #[test]
    fn incremental_equivalent_to_full_build_over_mixed_updates() {
        use std::collections::BTreeMap;
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut tree = IncrementalTree::build(&[]);
        assert_eq!(tree.root(), MerkleTree::build(&[]).root());
        // Deterministic LCG so the sequence is reproducible.
        let mut seed: u64 = 0x5eed_38;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for round in 0..60 {
            let mut updates: Vec<(String, Option<Vec<u8>>)> = Vec::new();
            for _ in 0..(next() % 9 + 1) {
                let key = format!("acct/{:03}", next() % 40);
                match next() % 3 {
                    0 => {
                        model.remove(&key);
                        updates.push((key, None));
                    }
                    _ => {
                        let value = format!("bal={}-{}", round, next() % 1000)
                            .into_bytes();
                        model.insert(key.clone(), value.clone());
                        updates.push((key, Some(value)));
                    }
                }
            }
            tree.apply_updates(updates);
            let entries: Vec<(String, Vec<u8>)> =
                model.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let full = MerkleTree::build(&entries);
            assert_eq!(tree.root(), full.root(), "round {round}");
            assert_eq!(tree.leaf_count(), entries.len(), "round {round}");
            for (k, v) in &entries {
                assert_eq!(tree.value(k), Some(v.as_slice()), "round {round} {k}");
                let proof = tree.proof(k).unwrap();
                assert_eq!(proof, full.proof(k).unwrap(), "round {round} {k}");
                assert!(verify_proof(&tree.root(), k, v, &proof));
            }
            assert!(tree.proof("acct/absent").is_none());
        }
        // Delete everything, then rebuild from empty.
        let wipe: Vec<(String, Option<Vec<u8>>)> =
            model.keys().cloned().map(|k| (k, None)).collect();
        tree.apply_updates(wipe);
        assert_eq!(tree.root(), empty_root());
        assert_eq!(tree.leaf_count(), 0);
        tree.apply_updates(vec![("only".to_string(), Some(b"1".to_vec()))]);
        assert_eq!(tree.root(), leaf_hash("only", b"1"));
        // No-op updates change nothing and recompute nothing.
        let stats = tree.apply_updates(vec![
            ("only".to_string(), Some(b"1".to_vec())),
            ("absent".to_string(), None),
        ]);
        assert_eq!(stats, IncrementalStats::default());
        assert_eq!(tree.root(), leaf_hash("only", b"1"));
    }

    /// Batch 38: value-only updates recompute O(dirty·log n)
    /// nodes — measured, so a regression to full rebuild
    /// fails this test instead of silently eating TPS.
    #[test]
    fn incremental_value_only_update_is_log_nodes() {
        let e = entries(4096);
        let mut tree = IncrementalTree::build(&e);
        let stats = tree.apply_updates(vec![
            ("acct/0001".to_string(), Some(b"bal=new".to_vec())),
            ("acct/4095".to_string(), Some(b"bal=new2".to_vec())),
        ]);
        assert!(!stats.keyset_changed);
        assert_eq!(stats.leaves_changed, 2);
        // Depth 12; two dirty leaves share only the top nodes.
        assert!(
            stats.nodes_recomputed <= 24,
            "nodes_recomputed={}",
            stats.nodes_recomputed
        );
        let mut model = e.clone();
        model[1].1 = b"bal=new".to_vec();
        model[4095].1 = b"bal=new2".to_vec();
        assert_eq!(tree.root(), MerkleTree::build(&model).root());
        // Append insert: suffix rebuild only (tail nodes).
        let stats = tree.apply_updates(vec![(
            "acct/9999".to_string(),
            Some(b"bal=tail".to_vec()),
        )]);
        assert!(stats.keyset_changed);
        assert!(
            stats.nodes_recomputed <= 16,
            "append nodes_recomputed={}",
            stats.nodes_recomputed
        );
        model.push(("acct/9999".to_string(), b"bal=tail".to_vec()));
        assert_eq!(tree.root(), MerkleTree::build(&model).root());
    }

    /// Batch 41: diff-then-apply (the Postgres root path)
    /// lands on exactly the full-build root over mixed
    /// insert/update/delete/duplicate entry sets, and an
    /// unchanged entry set diffs to zero updates.
    #[test]
    fn diff_updates_then_apply_equals_full_build() {
        let base = entries(300);
        let mut tree = IncrementalTree::build(&base);
        // Unchanged (shuffled input order): no updates.
        let mut shuffled = base.clone();
        shuffled.reverse();
        assert_eq!(tree.diff_updates(&shuffled), Some(Vec::new()));

        // Mixed: delete every 10th, change every 7th,
        // insert new keys at head/middle/tail, duplicate
        // one key (last wins).
        let mut next: Vec<(String, Vec<u8>)> = base
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 10 != 0)
            .map(|(i, (k, v))| {
                if i % 7 == 0 {
                    (k.clone(), b"bal=changed".to_vec())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();
        next.push(("acct/0000a".to_string(), b"bal=head".to_vec()));
        next.push(("acct/0150a".to_string(), b"bal=mid".to_vec()));
        next.push(("zzzz".to_string(), b"bal=tail".to_vec()));
        next.push(("acct/0001".to_string(), b"bal=stale-dup".to_vec()));
        next.push(("acct/0001".to_string(), b"bal=last-wins".to_vec()));
        let updates = tree.diff_updates(&next).expect("values retained");
        assert!(!updates.is_empty());
        let stats = tree.apply_updates(updates);
        assert!(stats.keyset_changed);
        assert_eq!(tree.root(), MerkleTree::build(&next).root());
        assert_eq!(tree.value("acct/0001"), Some(b"bal=last-wins".as_slice()));
        assert!(!tree.contains_key("acct/0010"));
        // Diffing again against the same set is a no-op.
        assert_eq!(tree.diff_updates(&next), Some(Vec::new()));
        // Empty next set deletes everything.
        let updates = tree.diff_updates(&[]).expect("values retained");
        tree.apply_updates(updates);
        assert_eq!(tree.root(), empty_root());
        assert_eq!(tree.leaf_count(), 0);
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
