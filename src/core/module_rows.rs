//! Batch 81 — per-entity module-state rows for non-EVM modules.
//!
//! Before this batch every non-EVM replicated module persisted
//! one canonical JSON blob under its module name (`token`,
//! `dex`, ...), so any mutation rewrote (and re-hashed as one
//! Merkle leaf) the module's whole state. EVM accounts/receipts
//! already persist per-entity rows (batches 78/79); this module
//! applies the same idea to the remaining replicated modules
//! through one schema-driven decomposition engine:
//!
//! - Each module declares its entity collections (map/array
//!   paths inside its snapshot JSON, e.g. token
//!   `erc20.*.balances` is one row per holder). A snapshot
//!   decomposes deterministically into one `module_state` row
//!   per entity (`module-row-v4:<module>:<path…>`, path segments
//!   percent-escaped), plus small "meta" rows carrying the
//!   non-collection remainder of each split object (scalars,
//!   params) and which fields were split out. The root meta
//!   row is the format marker.
//! - Saving diffs the decomposed row set against the rows
//!   already stored: only changed/new entity rows are written,
//!   rows for deleted/pruned entities are deleted, untouched
//!   entity rows are not rewritten and stay byte-identical.
//! - A legacy blob under the bare module name loads read-only
//!   (legacy mode) and migrates deterministically to rows on
//!   the first save under this format, deleting the blob. If
//!   rows and a stale blob both exist, rows win (a crash
//!   between writing rows and deleting the blob must not
//!   resurrect the blob) — same rule as batch 78 EVM.
//! - Writes ride the ambient block transaction like every
//!   other module-state save, so a block rollback (including
//!   speculative execution) undoes migration and row writes
//!   together. Snapshot export/import and state-sync carry the
//!   rows like every other `module_state` entry, and the
//!   rollback/state-sync restore hook reassembles snapshots
//!   from rows (or a legacy blob) before feeding the in-memory
//!   services their usual snapshot JSON.
//! - The leaf set changes versus batch 80, so
//!   `MODULE_STATE_FORMAT` is bumped to v4 and bound into the
//!   consensus `config_hash`: pre-81 nodes are rejected at
//!   handshake instead of diverging. Coordinated upgrade; safe
//!   while the public testnet is OFF, all validators upgrade
//!   together and migrate on their first save (boot persist
//!   migrates every persisted module deterministically from
//!   the same restored snapshot).
//!
//! Honest limits, stated plainly:
//! - The in-memory module services still hold whole state and
//!   `snapshot()` still serializes the whole module; saving
//!   still reads the module's existing rows to diff. What
//!   became per-entity is the persisted leaf set and the
//!   write set: a mutation touches O(changed entities)
//!   module-state leaves instead of one whole-module leaf.
//! - Load is still whole-module reassembly at boot/rollback:
//!   the services validate cross-entity invariants on restore
//!   (token balances sum to supply, bridge/lending escrow
//!   coverage, shielded roots), so loading only touched
//!   entities into them is not feasible without redesigning
//!   those services. `load_module_entity` provides the
//!   on-demand single-entity row read for future callers.
//! - `wasm-storage` stays a local-only blob (excluded from
//!   the state hash by design, batch 16); it is not
//!   replicated state.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use super::state::WorldState;

pub const MODULE_ROW_PREFIX: &str = "module-row-v4:";
const ROW_VERSION: u64 = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Obj,
    Arr,
}

#[derive(Clone, Copy)]
enum KeyKind {
    /// Object key, or array index.
    Default,
    /// Array element keyed by these id fields (composite).
    IdFields(&'static [&'static str]),
    /// Array of strings keyed by the string itself. Only for
    /// collections whose snapshot order is already sorted, so
    /// reassembly order is exact.
    ValueString,
}

struct CollectionSpec {
    /// Path segments from the snapshot root; `*` is a dynamic
    /// entity key (map key / array element).
    path: &'static [&'static str],
    kind: Kind,
    key: KeyKind,
}

const fn obj(path: &'static [&'static str]) -> CollectionSpec {
    CollectionSpec {
        path,
        kind: Kind::Obj,
        key: KeyKind::Default,
    }
}
const fn arr(path: &'static [&'static str]) -> CollectionSpec {
    CollectionSpec {
        path,
        kind: Kind::Arr,
        key: KeyKind::Default,
    }
}
const fn arr_id(path: &'static [&'static str], fields: &'static [&'static str]) -> CollectionSpec {
    CollectionSpec {
        path,
        kind: Kind::Arr,
        key: KeyKind::IdFields(fields),
    }
}
const fn arr_value(path: &'static [&'static str]) -> CollectionSpec {
    CollectionSpec {
        path,
        kind: Kind::Arr,
        key: KeyKind::ValueString,
    }
}

/// Entity collections per replicated module. Paths are inside
/// each module's existing snapshot JSON; the snapshot format
/// itself is unchanged, only its persisted decomposition.
// Most frequently written first: `token` is marked dirty by
// almost every module op (marketplace/dex/lending/
// stablecoin/bridge/gamefi all settle through it), and its
// balances are the largest entity set. Oracle submissions
// and shielded leaves append on their ops; the rest are
// entity registries that previously rewrote whole blobs.
static TOKEN_SCHEMA: &[CollectionSpec] = &[
    obj(&["erc20"]),
    obj(&["erc20", "*", "balances"]),
    obj(&["erc20", "*", "allowances", "*"]),
    obj(&["erc721"]),
    obj(&["erc721", "*", "owners"]),
    obj(&["erc721", "*", "approvals"]),
    obj(&["erc721", "*", "operators"]),
];
static ORACLE_SCHEMA: &[CollectionSpec] = &[
    obj(&["submissions", "*"]),
    arr(&["deviations"]),
    arr(&["slash_evidence"]),
    obj(&["pending_deviations", "*"]),
];
static DEX_SCHEMA: &[CollectionSpec] = &[obj(&["pools"]), obj(&["positions"])];
static LENDING_SCHEMA: &[CollectionSpec] = &[
    obj(&["pools"]),
    obj(&["positions"]),
    obj(&["positions", "*", "supplied"]),
    obj(&["positions", "*", "borrowed"]),
    obj(&["positions", "*", "collateral"]),
    obj(&["positions", "*", "supply_shares"]),
    obj(&["positions", "*", "borrow_shares"]),
    obj(&["positions", "*", "supply_index"]),
    obj(&["positions", "*", "borrow_index"]),
    obj(&["positions", "*", "accrued_supply_interest"]),
    obj(&["positions", "*", "accrued_borrow_interest"]),
];
static MARKETPLACE_SCHEMA: &[CollectionSpec] = &[
    obj(&["nfts"]),
    obj(&["listings"]),
    obj(&["auctions"]),
    obj(&["collections"]),
];
static STABLECOIN_SCHEMA: &[CollectionSpec] = &[obj(&["positions"])];
static BRIDGE_SCHEMA: &[CollectionSpec] = &[
    obj(&["transactions"]),
    arr_value(&["processed_claims"]),
    obj(&["locked_assets"]),
    obj(&["wrapped_tokens"]),
    arr(&["validators"]),
    obj(&["outflow"]),
    obj(&["withdrawals"]),
];
static ROLLUPS_SCHEMA: &[CollectionSpec] = &[
    obj(&["rollups"]),
    obj(&["deposits", "*"]),
    obj(&["l2_states"]),
    obj(&["l2_states", "*", "balances"]),
    obj(&["l2_states", "*", "storage"]),
];
static GAMEFI_SCHEMA: &[CollectionSpec] = &[
    obj(&["games"]),
    obj(&["nfts"]),
    obj(&["players"]),
    obj(&["tournaments"]),
    obj(&["guilds"]),
    obj(&["staking_pools"]),
    obj(&["lootboxes"]),
    obj(&["pending_lootboxes"]),
    obj(&["achievements"]),
    obj(&["marketplace"]),
];
static SHIELDED_SCHEMA: &[CollectionSpec] = &[
    arr(&["leaves"]),
    arr(&["hash_commitments"]),
    arr(&["auth_pubkeys"]),
    arr(&["roots"]),
    arr(&["nullifiers"]),
];
static PRIVATE_CONTRACTS_SCHEMA: &[CollectionSpec] =
    &[arr_id(&["contracts"], &["id"]), arr(&["nullifiers"])];
static WASM_RPC_REGISTRY_SCHEMA: &[CollectionSpec] = &[
    arr_id(&["contracts"], &["contract_id"]),
    arr(&["contracts", "*", "storage"]),
];
static VALIDATOR_DELEGATIONS_V1_SCHEMA: &[CollectionSpec] = &[arr_id(
    &[],
    &["validator", "delegator", "status", "release_height"],
)];
static SYSTEM_UBI_SCHEMA: &[CollectionSpec] =
    &[obj(&["verified_identities"]), obj(&["used_proof_ids"])];
static SYSTEM_TOKENOMICS_SCHEMA: &[CollectionSpec] = &[
    obj(&["genesis_allocations"]),
    arr_value(&["vesting_release_ids"]),
];

fn schema(module: &str) -> Option<&'static [CollectionSpec]> {
    match module {
        "token" => Some(TOKEN_SCHEMA),
        "oracle" => Some(ORACLE_SCHEMA),
        "dex" => Some(DEX_SCHEMA),
        "lending" => Some(LENDING_SCHEMA),
        "bridge" => Some(BRIDGE_SCHEMA),
        "wasm-rpc-registry" => Some(WASM_RPC_REGISTRY_SCHEMA),
        "system:ubi" => Some(SYSTEM_UBI_SCHEMA),
        "system:tokenomics" => Some(SYSTEM_TOKENOMICS_SCHEMA),
        "marketplace" => Some(MARKETPLACE_SCHEMA),
        "stablecoin" => Some(STABLECOIN_SCHEMA),
        "rollups" => Some(ROLLUPS_SCHEMA),
        "gamefi" => Some(GAMEFI_SCHEMA),
        "shielded" => Some(SHIELDED_SCHEMA),
        "private-contracts" => Some(PRIVATE_CONTRACTS_SCHEMA),
        "validator-delegations-v1" => Some(VALIDATOR_DELEGATIONS_V1_SCHEMA),
        _ => None,
    }
}

/// Modules whose replicated state persists as per-entity rows
/// under this format (all of them; see module docs for the
/// local-only `wasm-storage` exception).
pub fn is_row_module(module: &str) -> bool {
    schema(module).is_some()
}

fn escape_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn unescape_segment(seg: &str) -> Result<String, String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = seg
                .get(i + 1..i + 3)
                .ok_or_else(|| format!("module rows: bad escape in {seg:?}"))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("module rows: bad escape in {seg:?}"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("module rows: non-utf8 segment {seg:?}"))
}

/// Row-key prefix covering every row of `module` (root meta
/// included). The escaped module segment contains no `:`, so
/// prefixes of different modules never overlap.
pub fn row_key_prefix(module: &str) -> String {
    format!("{MODULE_ROW_PREFIX}{}:", escape_segment(module))
}

fn row_key(module: &str, path: &[String]) -> String {
    let mut key = row_key_prefix(module);
    for (i, seg) in path.iter().enumerate() {
        if i > 0 {
            key.push(':');
        }
        key.push_str(&escape_segment(seg));
    }
    key
}

fn parse_row_key(module: &str, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(rest) = key.strip_prefix(&row_key_prefix(module)) else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(Vec::new()));
    }
    rest.split(':')
        .map(unescape_segment)
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn pattern_matches(pattern: &[&str], path: &[String]) -> bool {
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(path)
            .all(|(p, seg)| *p == "*" || *p == seg.as_str())
}

fn pattern_prefix_matches(pattern: &[&str], path: &[String]) -> bool {
    pattern.len() > path.len()
        && pattern[..path.len()]
            .iter()
            .zip(path)
            .all(|(p, seg)| *p == "*" || *p == seg.as_str())
}

fn collection_at<'a>(specs: &'a [CollectionSpec], path: &[String]) -> Option<&'a CollectionSpec> {
    specs.iter().find(|s| pattern_matches(s.path, path))
}

/// Next path segments of collections strictly below `path`.
fn descendant_next_segments(specs: &[CollectionSpec], path: &[String]) -> BTreeSet<&'static str> {
    specs
        .iter()
        .filter(|s| pattern_prefix_matches(s.path, path))
        .map(|s| s.path[path.len()])
        .collect()
}

fn kind_of(value: &Value) -> Option<Kind> {
    match value {
        Value::Object(_) => Some(Kind::Obj),
        Value::Array(_) => Some(Kind::Arr),
        _ => None,
    }
}

fn kind_str(kind: Kind) -> &'static str {
    match kind {
        Kind::Obj => "object",
        Kind::Arr => "array",
    }
}

fn element_segment(spec: &CollectionSpec, index: usize, value: &Value) -> Result<String, String> {
    match spec.key {
        KeyKind::Default => Ok(index.to_string()),
        KeyKind::ValueString => value
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "module rows: value-keyed element is not a string".to_string()),
        KeyKind::IdFields(fields) => {
            let mut parts = Vec::with_capacity(fields.len());
            for field in fields {
                let v = value
                    .get(field)
                    .ok_or_else(|| format!("module rows: element missing id field {field}"))?;
                parts.push(match v {
                    Value::String(s) => s.clone(),
                    // Zero-pad numbers so segment sort matches
                    // numeric order (delegation release_height).
                    Value::Number(n) => format!("{:020}", n.as_u64().unwrap_or(0)),
                    _ => return Err(format!("module rows: id field {field} not string/number")),
                });
            }
            Ok(parts.join("~"))
        }
    }
}

/// Decompose a module snapshot into its deterministic row set.
/// Pure function of the snapshot: every validator executing the
/// same op decomposes the same snapshot to the same rows.
pub fn decompose(module: &str, snapshot: &Value) -> Result<BTreeMap<String, Value>, String> {
    let specs = schema(module)
        .ok_or_else(|| format!("module rows: no row schema for module {module:?}"))?;
    let mut rows = BTreeMap::new();
    if collection_at(specs, &[]).is_some() {
        // Root collection (delegations): explicit marker row so
        // row format is distinguishable from absent/legacy even
        // when the collection is empty.
        rows.insert(
            row_key(module, &[]),
            json!({ "v": ROW_VERSION, "root": "array" }),
        );
        decompose_node(module, specs, &[], snapshot, &mut rows)?;
    } else {
        decompose_node(module, specs, &[], snapshot, &mut rows)?;
        // Tag the root meta row as the format marker.
        let root = rows
            .get_mut(&row_key(module, &[]))
            .ok_or_else(|| format!("module rows: {module} snapshot did not split at root"))?;
        root.as_object_mut()
            .ok_or("module rows: root row is not an object")?
            .insert("root".to_string(), json!("object"));
    }
    Ok(rows)
}

fn decompose_node(
    module: &str,
    specs: &[CollectionSpec],
    path: &[String],
    value: &Value,
    rows: &mut BTreeMap<String, Value>,
) -> Result<(), String> {
    if let Some(spec) = collection_at(specs, path) {
        match (spec.kind, value) {
            (Kind::Obj, Value::Object(map)) => {
                // BTreeMap iteration: deterministic row set
                // regardless of snapshot key order.
                let sorted: BTreeMap<&String, &Value> = map.iter().collect();
                for (k, v) in sorted {
                    let mut child = path.to_vec();
                    child.push(k.clone());
                    decompose_node(module, specs, &child, v, rows)?;
                }
                return Ok(());
            }
            (Kind::Arr, Value::Array(items)) => {
                for (i, item) in items.iter().enumerate() {
                    let mut child = path.to_vec();
                    child.push(element_segment(spec, i, item)?);
                    // Duplicate entity key would silently merge
                    // two entities into one row set. (Collection
                    // children have no row of their own;
                    // duplicates there surface as duplicate
                    // leaf/meta rows in the recursion.)
                    if rows.contains_key(&row_key(module, &child)) {
                        return Err(format!(
                            "module rows: duplicate entity key at {}",
                            child.join("/")
                        ));
                    }
                    decompose_node(module, specs, &child, item, rows)?;
                }
                return Ok(());
            }
            _ => {
                return Err(format!(
                    "module rows: {module} collection at {} has wrong container kind",
                    path.join("/")
                ))
            }
        }
    }

    let next = descendant_next_segments(specs, path);
    if !next.is_empty() {
        let map = value.as_object().ok_or_else(|| {
            format!(
                "module rows: {module} node at {} must be an object to split",
                path.join("/")
            )
        })?;
        if next.iter().all(|seg| *seg == "*") {
            // Dynamic map node (e.g. allowances owner ->
            // spender map): entries recurse, no meta row; the
            // parent meta records this field as an object.
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            for (k, v) in sorted {
                let mut child = path.to_vec();
                child.push(k.clone());
                decompose_node(module, specs, &child, v, rows)?;
            }
            return Ok(());
        }
        if next.contains("*") {
            return Err(format!(
                "module rows: {module} schema mixes map and field splits at {}",
                path.join("/")
            ));
        }
        let mut remainder = Map::new();
        let mut split = Map::new();
        let mut split_fields: Vec<(String, &Value)> = Vec::new();
        for (field, field_value) in map {
            // Only container fields split out; a scalar where a
            // collection is expected (malformed/legacy shape)
            // stays in the meta remainder so reassembly is
            // still exact and restore validation sees it.
            if next.contains(field.as_str()) {
                if let Some(kind) = kind_of(field_value) {
                    split.insert(field.clone(), json!(kind_str(kind)));
                    split_fields.push((field.clone(), field_value));
                    continue;
                }
            }
            remainder.insert(field.clone(), field_value.clone());
        }
        let key = row_key(module, path);
        if rows
            .insert(
                key,
                json!({ "v": ROW_VERSION, "meta": Value::Object(remainder), "split": Value::Object(split) }),
            )
            .is_some()
        {
            return Err(format!(
                "module rows: duplicate entity key at {}",
                path.join("/")
            ));
        }
        for (field, field_value) in split_fields {
            let mut child = path.to_vec();
            child.push(field);
            decompose_node(module, specs, &child, field_value, rows)?;
        }
        return Ok(());
    }

    let key = row_key(module, path);
    if rows
        .insert(key, json!({ "v": ROW_VERSION, "value": value.clone() }))
        .is_some()
    {
        return Err(format!(
            "module rows: duplicate entity key at {}",
            path.join("/")
        ));
    }
    Ok(())
}

struct Reassembler<'a> {
    module: &'a str,
    specs: &'a [CollectionSpec],
    /// path -> row wrapper
    rows: BTreeMap<Vec<String>, &'a Value>,
    /// parent path -> direct child segments present in rows.
    /// Precomputed so reassembly is O(rows), not
    /// O(collections x rows) — the rollback hook reassembles
    /// every module after speculative execution.
    children: BTreeMap<Vec<String>, BTreeSet<String>>,
    consumed: BTreeSet<Vec<String>>,
}

impl<'a> Reassembler<'a> {
    fn new(
        module: &'a str,
        specs: &'a [CollectionSpec],
        rows: BTreeMap<Vec<String>, &'a Value>,
    ) -> Self {
        let mut children: BTreeMap<Vec<String>, BTreeSet<String>> = BTreeMap::new();
        for path in rows.keys() {
            for depth in 0..path.len() {
                children
                    .entry(path[..depth].to_vec())
                    .or_default()
                    .insert(path[depth].clone());
            }
        }
        Self {
            module,
            specs,
            rows,
            children,
            consumed: BTreeSet::new(),
        }
    }
}

impl Reassembler<'_> {
    fn wrapper(&mut self, path: &[String]) -> Result<Option<&Value>, String> {
        match self.rows.get(path) {
            Some(v) => {
                if v.get("v").and_then(|x| x.as_u64()) != Some(ROW_VERSION) {
                    return Err(format!(
                        "module rows: {} row at {} has unsupported version",
                        self.module,
                        path.join("/")
                    ));
                }
                self.consumed.insert(path.to_vec());
                Ok(Some(v))
            }
            None => Ok(None),
        }
    }

    fn child_segments(&self, path: &[String]) -> Vec<String> {
        self.children
            .get(path)
            .map(|segs| segs.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn rebuild_collection(&mut self, path: &[String], kind: Kind) -> Result<Value, String> {
        let mut segs = self.child_segments(path);
        if kind == Kind::Arr && segs.iter().all(|s| s.parse::<u64>().is_ok()) {
            segs.sort_by_key(|s| s.parse::<u64>().unwrap_or(0));
            // Index rows must be dense: a gap is a lost entity,
            // fail closed instead of silently renumbering.
            for (i, seg) in segs.iter().enumerate() {
                if seg.parse::<u64>().unwrap_or(u64::MAX) != i as u64 {
                    return Err(format!(
                        "module rows: {} array at {} has missing index {i}",
                        self.module,
                        path.join("/")
                    ));
                }
            }
        }
        match kind {
            Kind::Obj => {
                let mut map = Map::new();
                for seg in segs {
                    let mut child = path.to_vec();
                    child.push(seg.clone());
                    let value = self.rebuild_node(&child)?;
                    map.insert(seg, value);
                }
                Ok(Value::Object(map))
            }
            Kind::Arr => {
                let mut items = Vec::with_capacity(segs.len());
                for seg in segs {
                    let mut child = path.to_vec();
                    child.push(seg);
                    items.push(self.rebuild_node(&child)?);
                }
                Ok(Value::Array(items))
            }
        }
    }

    fn rebuild_node(&mut self, path: &[String]) -> Result<Value, String> {
        if let Some(spec) = collection_at(self.specs, path) {
            let kind = spec.kind;
            return self.rebuild_collection(path, kind);
        }
        if let Some(wrapper) = self.wrapper(path)? {
            let wrapper = wrapper.clone();
            if let Some(value) = wrapper.get("value") {
                return Ok(value.clone());
            }
            if let Some(meta) = wrapper.get("meta") {
                let mut map = meta
                    .as_object()
                    .ok_or_else(|| {
                        format!(
                            "module rows: {} meta at {} not an object",
                            self.module,
                            path.join("/")
                        )
                    })?
                    .clone();
                let split = wrapper
                    .get("split")
                    .and_then(|s| s.as_object())
                    .cloned()
                    .unwrap_or_default();
                for (field, kind_value) in split {
                    let kind = match kind_value.as_str() {
                        Some("object") => Kind::Obj,
                        Some("array") => Kind::Arr,
                        _ => {
                            return Err(format!(
                                "module rows: {} bad split kind at {}/{field}",
                                self.module,
                                path.join("/")
                            ))
                        }
                    };
                    let mut child = path.to_vec();
                    child.push(field.clone());
                    let value = self.rebuild_collection(&child, kind)?;
                    map.insert(field, value);
                }
                return Ok(Value::Object(map));
            }
            return Err(format!(
                "module rows: {} row at {} is neither leaf nor meta",
                self.module,
                path.join("/")
            ));
        }
        let next = descendant_next_segments(self.specs, path);
        if !next.is_empty() && next.iter().all(|seg| *seg == "*") {
            // Dynamic map node: no row of its own.
            return self.rebuild_collection(path, Kind::Obj);
        }
        Err(format!(
            "module rows: {} missing row at {}",
            self.module,
            path.join("/")
        ))
    }
}

/// Reassemble a module snapshot from its rows. `Ok(None)` when
/// the module has no rows (absent or legacy blob). Fail-closed
/// on partial/corrupt row sets: missing root marker, unknown
/// leftover rows, array index gaps.
pub fn reassemble(module: &str, entries: &[(String, Value)]) -> Result<Option<Value>, String> {
    let specs = schema(module)
        .ok_or_else(|| format!("module rows: no row schema for module {module:?}"))?;
    let mut rows: BTreeMap<Vec<String>, &Value> = BTreeMap::new();
    for (key, value) in entries {
        if let Some(path) = parse_row_key(module, key)? {
            if rows.insert(path, value).is_some() {
                return Err(format!("module rows: duplicate row key {key}"));
            }
        }
    }
    if rows.is_empty() {
        return Ok(None);
    }
    let root = rows.get(&Vec::new()).ok_or_else(|| {
        format!("module rows: {module} rows present without root marker (partial migration?)")
    })?;
    let root_kind = root
        .get("root")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("module rows: {module} root row missing format marker"))?
        .to_string();
    let mut reassembler = Reassembler::new(module, specs, rows);
    let snapshot = match root_kind.as_str() {
        "array" => {
            reassembler.wrapper(&[])?;
            reassembler.rebuild_collection(&[], Kind::Arr)?
        }
        "object" => reassembler.rebuild_node(&[])?,
        other => return Err(format!("module rows: {module} bad root kind {other:?}")),
    };
    let leftover: Vec<String> = reassembler
        .rows
        .keys()
        .filter(|p| !reassembler.consumed.contains(*p))
        .map(|p| p.join("/"))
        .collect();
    if !leftover.is_empty() {
        return Err(format!(
            "module rows: {module} has unknown/leftover rows: {}",
            leftover.join(", ")
        ));
    }
    Ok(Some(snapshot))
}

/// Reassemble from a full `load_all_module_states` listing:
/// rows win over a stale legacy blob; legacy blob is returned
/// as-is when no rows exist yet.
pub fn reassemble_from_all(
    module: &str,
    entries: &[(String, Value)],
) -> Result<Option<Value>, String> {
    if let Some(snapshot) = reassemble(module, entries)? {
        return Ok(Some(snapshot));
    }
    Ok(entries
        .iter()
        .find(|(k, _)| k == module)
        .map(|(_, v)| v.clone()))
}

/// Load a module snapshot: rows if present, else the legacy
/// blob, else `None`. Read-only; migration happens on save.
pub async fn load_module_snapshot(
    state: &WorldState,
    module: &str,
) -> Result<Option<Value>, String> {
    let rows = state
        .load_module_states_with_prefix(&row_key_prefix(module))
        .await?;
    if let Some(snapshot) = reassemble(module, &rows)? {
        return Ok(Some(snapshot));
    }
    state.load_module_state(module).await
}

/// On-demand single-entity read: load only the rows under
/// `path` (e.g. `["erc20", addr, "balances", holder]`) and
/// reassemble that subtree. `Ok(None)` when no such entity row
/// exists (or the module is still a legacy blob).
pub async fn load_module_entity(
    state: &WorldState,
    module: &str,
    path: &[&str],
) -> Result<Option<Value>, String> {
    let specs = schema(module)
        .ok_or_else(|| format!("module rows: no row schema for module {module:?}"))?;
    let path: Vec<String> = path.iter().map(|s| s.to_string()).collect();
    let prefix = format!("{}:", row_key(module, &path));
    let mut entries = state.load_module_states_with_prefix(&prefix).await?;
    if let Some(value) = state.load_module_state(&row_key(module, &path)).await? {
        entries.push((row_key(module, &path), value));
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let mut rows: BTreeMap<Vec<String>, &Value> = BTreeMap::new();
    for (key, value) in &entries {
        if let Some(p) = parse_row_key(module, key)? {
            rows.insert(p, value);
        }
    }
    let mut reassembler = Reassembler::new(module, specs, rows);
    Ok(Some(reassembler.rebuild_node(&path)?))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SaveStats {
    pub rows_total: usize,
    pub rows_written: usize,
    pub rows_deleted: usize,
    pub migrated_legacy_blob: bool,
}

/// Persist a module snapshot as per-entity rows, writing only
/// changed rows and deleting rows of removed entities (and
/// the legacy blob on migration). Rides the ambient block
/// transaction when one is open. The write/delete delta is one storage
/// mutation even outside a block, so migration and pruning cannot
/// persist half-applied.
pub async fn save_module_snapshot(
    state: &WorldState,
    module: &str,
    snapshot: &Value,
) -> Result<SaveStats, String> {
    let new_rows = decompose(module, snapshot)?;
    let existing: BTreeMap<String, Value> = state
        .load_module_states_with_prefix(&row_key_prefix(module))
        .await?
        .into_iter()
        .collect();
    let writes: Vec<(String, Value)> = new_rows
        .iter()
        .filter(|(k, v)| existing.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut deletes: Vec<String> = existing
        .keys()
        .filter(|k| !new_rows.contains_key(*k))
        .cloned()
        .collect();
    let migrated_legacy_blob = state.load_module_state(module).await?.is_some();
    if migrated_legacy_blob {
        deletes.push(module.to_string());
    }
    let stats = SaveStats {
        rows_total: new_rows.len(),
        rows_written: writes.len(),
        rows_deleted: deletes.len(),
        migrated_legacy_blob,
    };
    state.apply_module_state_delta(&writes, &deletes).await?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn token_snapshot() -> Value {
        json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_AAA": {
                    "name": "A", "symbol": "AAA", "decimals": 6,
                    "total_supply": "1000",
                    "balances": {"nusa1alice": "600", "nusa1bob": "400"},
                    "allowances": {"nusa1alice": {"nusa1spender": "50"}}
                },
                "0xTOKEN_BBB": {
                    "name": "B", "symbol": "BBB", "decimals": 6,
                    "total_supply": "7",
                    "balances": {"nusa1carol": "7"},
                    "allowances": {}
                }
            },
            "erc721": {}
        })
    }

    #[test]
    fn decompose_reassemble_round_trip_all_modules() {
        let cases: Vec<(&str, Value)> = vec![
            ("token", token_snapshot()),
            (
                "dex",
                json!({"v":1,"pools":{"p1":{"token_a":"ZRAX","reserve_a":"10"}},"positions":{"nusa1alice":[{"pool_id":"p1","shares":"3"}]}}),
            ),
            (
                "lending",
                json!({"v":1,"pools":{"ZRAX":{"asset":"ZRAX"}},"positions":{"nusa1alice":{"user":"nusa1alice","supplied":{"ZRAX":"5"},"borrowed":{},"collateral":{},"supply_shares":{},"borrow_shares":{},"health_factor":1.5,"supply_index":{},"borrow_index":{},"accrued_supply_interest":{},"accrued_borrow_interest":{},"last_accrual_block":9}},"liquidation_threshold":0.8,"paused":false}),
            ),
            (
                "marketplace",
                json!({"v":1,"marketplace_fee":0.02,"mint_counter":2,"nfts":{"n1":{"owner":"nusa1alice"}},"listings":{},"auctions":{},"collections":{"art":"nusa1alice"}}),
            ),
            (
                "stablecoin",
                json!({"v":1,"data":{"total_supply":"9"},"positions":{"nusa1alice":{"user":"nusa1alice","nusd_minted":"9"}},"liquidation_threshold":1.2}),
            ),
            (
                "bridge",
                json!({"v":1,"transactions":{"tx1":{"amount":"5"}},"processed_claims":["claim-a","claim-b"],"locked_assets":{"ZRAX":"5"},"wrapped_tokens":{},"validators":["nusa1v1","nusa1v2"],"min_validators":1,"total_volume":"5","outflow":{},"withdrawals":{}}),
            ),
            (
                "oracle",
                json!({"v":1,"submissions":{"ZRAX":{"nusa1oracle":{"price_usd":1.5,"timestamp":10}}},"deviations":[{"asset":"ZRAX"}],"slash_evidence":[{"asset":"ZRAX"}],"pending_deviations":{"ZRAX":{"nusa1oracle":{"price_usd":9.9}}}}),
            ),
            (
                "rollups",
                json!({"v":1,"rollups":{"r1":{"id":"r1"}},"deposits":{"r1":{"nusa1alice":"50"}},"l2_states":{"r1":{"balances":{"nusa1alice":"50"},"storage":{"k":"v"}}},"total_rollups":"1","total_transactions":"2"}),
            ),
            (
                "gamefi",
                json!({"v":1,"games":{"g1":{"game_id":"g1"}},"nfts":{},"players":{"nusa1alice":{"address":"nusa1alice"}},"tournaments":{},"guilds":{},"staking_pools":{},"lootboxes":{},"pending_lootboxes":{},"achievements":{},"marketplace":{},"total_games":1,"total_players":1}),
            ),
            (
                "shielded",
                json!({"v":2,"denomination":"100","leaves":["11","22"],"hash_commitments":["aa","bb"],"auth_pubkeys":["cc","dd"],"roots":["33","44"],"nullifiers":["55"]}),
            ),
            (
                "private-contracts",
                json!({"v":2,"contracts":[{"id":"c1","encrypted_blob":"ee"},{"id":"c2","encrypted_blob":"ff"}],"nullifiers":["7","9"]}),
            ),
            (
                "wasm-rpc-registry",
                json!({"v":1,"contracts":[{"contract_id":"wasm_1","code_hex":"00","storage":[["k","v"]]}]}),
            ),
            (
                "validator-delegations-v1",
                json!([{"validator":"nusa1v1","delegator":"nusa1alice","amount":"100","status":"active","release_height":0},{"validator":"nusa1v1","delegator":"nusa1bob","amount":"50","status":"unbonding","release_height":123}]),
            ),
            (
                "system:ubi",
                json!({"v":1,"verified_identities":{"nusa1alice":{"provider":"registry","total_claimed":"5"}},"used_proof_ids":{"proof1":"nusa1alice"},"total_distributed":"5","total_claims":1}),
            ),
            (
                "system:tokenomics",
                json!({"v":1,"total_minted":"5000000","genesis_allocations":{"system:dev":"2000000"},"vesting_release_ids":["rel-1","rel-2"]}),
            ),
        ];
        for (module, snapshot) in cases {
            let rows = decompose(module, &snapshot).unwrap();
            let entries: Vec<(String, Value)> = rows.into_iter().collect();
            let back = reassemble(module, &entries).unwrap().unwrap();
            assert_eq!(back, snapshot, "round trip {module}");
        }
    }

    #[tokio::test]
    async fn batch81_legacy_blob_migrates_and_diff_writes_only_changed() {
        let state = WorldState::new_in_memory();
        let legacy = token_snapshot();
        state.save_module_state("token", &legacy).await.unwrap();
        // Legacy loads read-only before any save.
        assert_eq!(
            load_module_snapshot(&state, "token").await.unwrap(),
            Some(legacy.clone())
        );

        // First save migrates: blob deleted, per-entity rows.
        let stats = save_module_snapshot(&state, "token", &legacy)
            .await
            .unwrap();
        assert!(stats.migrated_legacy_blob);
        assert_eq!(state.load_module_state("token").await.unwrap(), None);
        let alice_row = row_key(
            "token",
            &[
                "erc20".into(),
                "0xTOKEN_AAA".into(),
                "balances".into(),
                "nusa1alice".into(),
            ],
        );
        let bob_row = row_key(
            "token",
            &[
                "erc20".into(),
                "0xTOKEN_AAA".into(),
                "balances".into(),
                "nusa1bob".into(),
            ],
        );
        let carol_row = row_key(
            "token",
            &[
                "erc20".into(),
                "0xTOKEN_BBB".into(),
                "balances".into(),
                "nusa1carol".into(),
            ],
        );
        let bob_before = state.load_module_state(&bob_row).await.unwrap().unwrap();
        let _carol_before = state.load_module_state(&carol_row).await.unwrap().unwrap();
        let root_before = state.module_state_hash().await.unwrap();

        // Mutate alice, delete BBB entirely: only alice's row
        // (plus AAA meta supply) writes; BBB rows are deleted;
        // bob's untouched row stays byte-identical.
        let mut mutated = legacy.clone();
        mutated["erc20"]["0xTOKEN_AAA"]["balances"]["nusa1alice"] = json!("650");
        mutated["erc20"]["0xTOKEN_AAA"]["total_supply"] = json!("1050");
        mutated["erc20"]
            .as_object_mut()
            .unwrap()
            .remove("0xTOKEN_BBB");
        let stats = save_module_snapshot(&state, "token", &mutated)
            .await
            .unwrap();
        assert!(!stats.migrated_legacy_blob);
        assert_eq!(stats.rows_written, 2, "alice balance + AAA meta only");
        assert!(stats.rows_deleted >= 2, "BBB meta + carol balance deleted");
        assert_eq!(
            state.load_module_state(&bob_row).await.unwrap().unwrap(),
            bob_before,
            "untouched entity row byte-identical"
        );
        assert_eq!(state.load_module_state(&carol_row).await.unwrap(), None);
        assert_ne!(state.module_state_hash().await.unwrap(), root_before);
        assert_eq!(
            load_module_snapshot(&state, "token").await.unwrap(),
            Some(mutated.clone())
        );
        // On-demand single-entity read.
        assert_eq!(
            load_module_entity(
                &state,
                "token",
                &["erc20", "0xTOKEN_AAA", "balances", "nusa1alice"]
            )
            .await
            .unwrap(),
            Some(json!("650"))
        );
        let _ = alice_row;

        // Reload into a fresh state from rows only (snapshot /
        // state-sync shape): identical snapshot and root.
        let fresh = WorldState::new_in_memory();
        for (k, v) in state.load_all_module_states().await.unwrap() {
            fresh.save_module_state(&k, &v).await.unwrap();
        }
        assert_eq!(
            load_module_snapshot(&fresh, "token").await.unwrap(),
            Some(mutated)
        );
        assert_eq!(
            fresh.module_state_hash().await.unwrap(),
            state.module_state_hash().await.unwrap(),
            "reload root identical"
        );
    }

    #[tokio::test]
    async fn module_state_delta_delete_wins_and_rejects_duplicate_writes() {
        let state = WorldState::new_in_memory();
        state
            .save_module_states(&[
                ("keep".into(), json!(1)),
                ("update".into(), json!(2)),
                ("remove".into(), json!(3)),
            ])
            .await
            .unwrap();
        let before = state.load_all_module_states().await.unwrap();
        assert!(state
            .apply_module_state_delta(
                &[("update".into(), json!(4)), ("update".into(), json!(5))],
                &["remove".into()],
            )
            .await
            .is_err());
        assert_eq!(state.load_all_module_states().await.unwrap(), before);

        let writes = [
            ("update".into(), json!(4)),
            ("remove".into(), json!(5)),
            ("new".into(), json!(6)),
        ];
        let deletes = ["remove".into()];
        let tx = state.begin_ambient_tx_guard().await.unwrap();
        state
            .apply_module_state_delta(&writes, &deletes)
            .await
            .unwrap();
        assert_eq!(
            state.load_module_state("update").await.unwrap(),
            Some(json!(4))
        );
        assert_eq!(state.load_module_state("remove").await.unwrap(), None);
        tx.rollback().await.unwrap();
        assert_eq!(state.load_all_module_states().await.unwrap(), before);
        state
            .apply_module_state_delta(&writes, &deletes)
            .await
            .unwrap();
        assert_eq!(
            state.load_module_state("keep").await.unwrap(),
            Some(json!(1))
        );
        assert_eq!(
            state.load_module_state("new").await.unwrap(),
            Some(json!(6))
        );
        assert_eq!(state.load_module_state("remove").await.unwrap(), None);
    }

    #[tokio::test]
    async fn batch81_ambient_rollback_undoes_migration() {
        let state = WorldState::new_in_memory();
        let legacy = token_snapshot();
        state.save_module_state("token", &legacy).await.unwrap();
        let hash_before = state.module_state_hash().await.unwrap();

        let guard = state.begin_ambient_tx_guard().await.unwrap();
        let stats = save_module_snapshot(&state, "token", &legacy)
            .await
            .unwrap();
        assert!(stats.migrated_legacy_blob);
        assert_eq!(state.load_module_state("token").await.unwrap(), None);
        guard.rollback().await.unwrap();

        // Migration fully undone: legacy blob back, no rows,
        // root identical to before speculation.
        assert_eq!(
            state.load_module_state("token").await.unwrap(),
            Some(legacy)
        );
        assert!(state
            .load_module_states_with_prefix(&row_key_prefix("token"))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(state.module_state_hash().await.unwrap(), hash_before);
    }

    #[test]
    fn reassemble_fails_closed_on_partial_or_unknown_rows() {
        let rows = decompose(
            "dex",
            &json!({"v":1,"pools":{"p1":{"token_a":"ZRAX"}},"positions":{}}),
        )
        .unwrap();
        let mut entries: Vec<(String, Value)> = rows.into_iter().collect();
        // Drop the root marker: partial migration must not load.
        entries.retain(|(k, _)| k != &row_key("dex", &[]));
        assert!(reassemble("dex", &entries).is_err());

        let rows = decompose("shielded", &json!({"v":2,"denomination":"1","leaves":["1","2","3"],"hash_commitments":[],"auth_pubkeys":[],"roots":[],"nullifiers":[]})).unwrap();
        let mut entries: Vec<(String, Value)> = rows.into_iter().collect();
        entries.retain(|(k, _)| !k.ends_with(":leaves:1"));
        assert!(
            reassemble("shielded", &entries).is_err(),
            "array gap fails closed"
        );
    }
}
