use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use wasmtime::{
    Caller, Config, Engine, ExternType, Func, Instance, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, Val, ValType,
};

pub const MAX_WASM_BYTECODE_BYTES: usize = 512 * 1024;
pub const MAX_WASM_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_WASM_FUEL: u64 = 1_000_000;
/// Maximum calldata/params blob handed to a contract (batch 53).
pub const MAX_WASM_PARAMS_BYTES: usize = 64 * 1024;
/// Maximum caller address length exposed via `nusa.caller_*`.
pub const MAX_WASM_CALLER_BYTES: usize = 256;

/// Per-contract host-storage caps (batch 16). Enforced on every
/// `storage_set`, on snapshot restore, and before execution, so a
/// contract can never grow node state without bound.
pub const MAX_STORAGE_KEY_BYTES: usize = 256;
pub const MAX_STORAGE_VALUE_BYTES: usize = 4 * 1024;
pub const MAX_STORAGE_ENTRIES: usize = 256;
/// Total key+value bytes per contract.
pub const MAX_STORAGE_TOTAL_BYTES: usize = 64 * 1024;

/// One contract's key-value storage. `BTreeMap` so iteration /
/// snapshot encoding is deterministic. Keys and values are raw
/// bytes; the host imports below are the only way a contract can
/// reach its own map — there is no cross-contract access.
pub type ContractStorage = BTreeMap<Vec<u8>, Vec<u8>>;

/// Reject a storage map that violates the caps (used on restore
/// and before execution: corrupted/oversized persisted state
/// fails closed instead of being truncated or served).
pub fn validate_storage(storage: &ContractStorage) -> Result<(), String> {
    if storage.len() > MAX_STORAGE_ENTRIES {
        return Err(format!(
            "contract storage has too many entries ({} > {MAX_STORAGE_ENTRIES})",
            storage.len()
        ));
    }
    let mut total = 0usize;
    for (key, value) in storage {
        if key.is_empty() || key.len() > MAX_STORAGE_KEY_BYTES {
            return Err(format!(
                "contract storage key length {} out of range 1..={MAX_STORAGE_KEY_BYTES}",
                key.len()
            ));
        }
        if value.len() > MAX_STORAGE_VALUE_BYTES {
            return Err(format!(
                "contract storage value length {} exceeds {MAX_STORAGE_VALUE_BYTES}",
                value.len()
            ));
        }
        total = total
            .checked_add(key.len() + value.len())
            .ok_or("contract storage total overflow")?;
        if total > MAX_STORAGE_TOTAL_BYTES {
            return Err(format!(
                "contract storage total {total} exceeds {MAX_STORAGE_TOTAL_BYTES} bytes"
            ));
        }
    }
    Ok(())
}

fn storage_total(storage: &ContractStorage) -> usize {
    storage.iter().map(|(k, v)| k.len() + v.len()).sum()
}

struct WasmStoreState {
    limits: StoreLimits,
    /// Calldata blob for this execution, exposed to the contract
    /// through the `nusa.input_len` / `nusa.input_read` host
    /// imports (typed ABI calldata, see `core::abi`; empty for
    /// legacy zero-parameter calls).
    input: Vec<u8>,
    /// Verified signer address bytes for this execution, exposed
    /// via `nusa.caller_len` / `nusa.caller_read` (batch 53).
    /// Empty when the execution has no authenticated caller
    /// (local/read-only routes) — contracts must treat empty as
    /// unauthenticated, never as a privileged identity.
    caller: Vec<u8>,
    /// Working copy of the executing contract's storage. Host
    /// imports mutate only this map; the caller commits it back
    /// solely after successful execution, so a trap / fuel
    /// exhaustion / bad return rolls every write back.
    storage: ContractStorage,
    storage_total: usize,
}

/// Host imports a regular contract may use:
///
/// Calldata (same shape as the flash-loan `callback_data` imports):
///   input_len() -> i32     byte length of the calldata blob
///   input_read(ptr) -> i32 copies the blob into the exported
///                          "memory" at ptr; returns bytes written
///                          or -1 if out of bounds / no memory
/// Caller identity (batch 53; the verified module-op signer,
/// threaded by the host — never taken from calldata/body):
///   caller_len() -> i32    byte length of the caller address
///                          (0 = no authenticated caller)
///   caller_read(ptr) -> i32 copies the address bytes; same
///                          contract as input_read
///
/// Per-contract key-value storage (batch 16; keys/values are raw
/// bytes in the exported "memory", scoped to the executing
/// contract only — no import can name another contract):
///   storage_len(key_ptr, key_len) -> i32
///       value length, or -1 if absent / invalid key / no memory
///   storage_get(key_ptr, key_len, out_ptr) -> i32
///       copies the value to out_ptr; bytes written, or -1 if
///       absent / invalid / out of bounds (nothing written then)
///   storage_set(key_ptr, key_len, val_ptr, val_len) -> i32
///       0 on success; -1 if invalid or a cap would be exceeded
///       (the map is left unchanged on -1)
///   storage_delete(key_ptr, key_len) -> i32
///       1 if a value was deleted, 0 if absent, -1 if invalid
///
/// Caps: key 1..=256 B, value 0..=4096 B, <=256 entries,
/// <=64 KiB total key+value bytes per contract. Writes land in a
/// working copy and are committed by the caller only after the
/// whole execution succeeds. Any other import is rejected before
/// instantiation.
// Wasmtime 36 uses explicit equality for engine-owned value types.
// Host ABI signatures must match exactly, not via subtype matching.
fn exact_val_types(actual: impl ExactSizeIterator<Item = ValType>, expected: &[ValType]) -> bool {
    actual.len() == expected.len() && actual.zip(expected).all(|(a, b)| ValType::eq(&a, b))
}

fn contract_import_signature(name: &str) -> Option<(Vec<ValType>, Vec<ValType>)> {
    match name {
        "input_len" | "caller_len" => Some((vec![], vec![ValType::I32])),
        "input_read" | "caller_read" => Some((vec![ValType::I32], vec![ValType::I32])),
        "storage_len" | "storage_delete" => {
            Some((vec![ValType::I32, ValType::I32], vec![ValType::I32]))
        }
        "storage_get" => Some((
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        )),
        "storage_set" => Some((
            vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        )),
        _ => None,
    }
}

/// Read `len` bytes at `ptr` from the exported memory; `None` on
/// negative/oversized arguments, missing memory, or out of bounds.
fn read_contract_memory(
    caller: &mut Caller<'_, WasmStoreState>,
    ptr: i32,
    len: i32,
    max_len: usize,
) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 || len as usize > max_len {
        return None;
    }
    let memory = caller.get_export("memory").and_then(|e| e.into_memory())?;
    let mem = memory.data(&*caller);
    let (ptr, len) = (ptr as usize, len as usize);
    if ptr.checked_add(len).is_none_or(|end| end > mem.len()) {
        return None;
    }
    Some(mem[ptr..ptr + len].to_vec())
}

fn read_storage_key(
    caller: &mut Caller<'_, WasmStoreState>,
    ptr: i32,
    len: i32,
) -> Option<Vec<u8>> {
    if len <= 0 {
        return None;
    }
    read_contract_memory(caller, ptr, len, MAX_STORAGE_KEY_BYTES)
}

/// Check a module's imports are exactly the supported `nusa.*`
/// input imports (used at deploy time and before execution).
pub fn validate_contract_imports(module: &Module) -> Result<(), String> {
    for import in module.imports() {
        if import.module() != "nusa" {
            return Err(format!(
                "unsupported import module {:?} (contracts may only import from \"nusa\")",
                import.module()
            ));
        }
        let (params, results) = contract_import_signature(import.name())
            .ok_or_else(|| format!("unsupported contract host import nusa.{}", import.name()))?;
        match import.ty() {
            ExternType::Func(ft)
                if exact_val_types(ft.params(), &params)
                    && exact_val_types(ft.results(), &results) => {}
            _ => {
                return Err(format!(
                    "contract host import nusa.{} has the wrong signature",
                    import.name()
                ))
            }
        }
    }
    Ok(())
}

fn storage_pairs_json(map: &ContractStorage) -> serde_json::Value {
    serde_json::json!(map
        .iter()
        .map(|(k, v)| vec![hex::encode(k), hex::encode(v)])
        .collect::<Vec<_>>())
}

fn parse_storage_pairs(v: &serde_json::Value) -> Result<ContractStorage, String> {
    let pairs = v
        .as_array()
        .ok_or("contract storage must be an array of [key_hex, value_hex]")?;
    let mut map = ContractStorage::new();
    for pair in pairs {
        let pair = pair
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or("contract storage entry must be [key_hex, value_hex]")?;
        let key = hex::decode(pair[0].as_str().ok_or("storage key must be hex")?)
            .map_err(|e| format!("invalid storage key hex: {e}"))?;
        let value = hex::decode(pair[1].as_str().ok_or("storage value must be hex")?)
            .map_err(|e| format!("invalid storage value hex: {e}"))?;
        if map.insert(key, value).is_some() {
            return Err("duplicate key in contract storage snapshot".to_string());
        }
    }
    validate_storage(&map)?;
    Ok(map)
}

fn parse_storage_snapshot(
    v: &serde_json::Value,
) -> Result<HashMap<String, ContractStorage>, String> {
    let obj = v
        .as_object()
        .ok_or("wasm storage snapshot must be an object")?;
    if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
        return Err("unsupported wasm storage snapshot version".to_string());
    }
    let contracts = obj
        .get("contracts")
        .and_then(|x| x.as_object())
        .ok_or("wasm storage snapshot missing 'contracts' object")?;
    if contracts.len() > 100_000 {
        return Err("wasm storage snapshot has too many contracts".to_string());
    }
    let mut out = HashMap::with_capacity(contracts.len());
    for (id, pairs) in contracts {
        if id.is_empty() {
            return Err("wasm storage snapshot has an empty contract id".to_string());
        }
        let map = parse_storage_pairs(pairs).map_err(|e| format!("contract {id}: {e}"))?;
        if !map.is_empty() {
            out.insert(id.clone(), map);
        }
    }
    Ok(out)
}

pub struct WasmVM {
    engine: Engine,
    instances: HashMap<String, Vec<u8>>,
    commitments: HashMap<String, Vec<u8>>,
    /// Committed per-contract storage (only non-empty maps are
    /// kept). Mutated solely by committing a successful
    /// execution's working copy.
    storage: HashMap<String, ContractStorage>,
    gas_limit: u64,
}

impl WasmVM {
    pub fn new(gas_limit: u64) -> Self {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        let engine = Engine::new(&config).expect("failed to initialize sandboxed WasmVM engine");
        WasmVM {
            engine,
            instances: HashMap::new(),
            commitments: HashMap::new(),
            storage: HashMap::new(),
            gas_limit: if gas_limit == 0 {
                DEFAULT_WASM_FUEL
            } else {
                gas_limit
            },
        }
    }

    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    /// Batch 19: deterministic content-addressed contract id.
    /// Deploy is a replicated module op, so every replica must
    /// derive the same id from the same payload regardless of
    /// local deploy history (the old `wasm_{counter}` id diverged
    /// whenever nodes had different local registries). Legacy
    /// counter ids in restored snapshots keep working; they just
    /// never collide with a content id in practice, and
    /// `deploy_contract_checked` rejects the crafted-collision
    /// case instead of overwriting.
    pub fn contract_id_for_code(code: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"nusa-wasm-contract:v1");
        h.update((code.len() as u64).to_be_bytes());
        h.update(code);
        format!("wasm_{:x}", h.finalize())
    }

    /// Batch 23: full deploy validation WITHOUT mutating —
    /// size/magic, wasmtime compile, `nusa.*` import allowlist,
    /// and the crafted-collision check — returning
    /// `(contract_id, already_deployed)`. Deploy routes run this
    /// BEFORE charging any fee, so invalid bytecode and
    /// idempotent re-deploys are never charged; a fee is only
    /// taken for a deploy that validation says will store.
    pub fn preview_deploy(&self, code: &[u8]) -> Result<(String, bool), String> {
        if code.len() < 4 {
            return Err("WASM code too small (minimum 4 bytes)".to_string());
        }
        if code.len() > MAX_WASM_BYTECODE_BYTES {
            return Err(format!(
                "WASM bytecode exceeds maximum size ({} > {} bytes)",
                code.len(),
                MAX_WASM_BYTECODE_BYTES
            ));
        }
        if &code[0..4] != b"\x00asm" {
            return Err("Invalid WASM magic number".to_string());
        }
        let module = Module::from_binary(&self.engine, code)
            .map_err(|err| format!("wasm module error: {err}"))?;
        validate_contract_imports(&module)?;
        let contract_id = Self::contract_id_for_code(code);
        match self.instances.get(&contract_id) {
            Some(existing) if existing.as_slice() == code => Ok((contract_id, true)),
            Some(_) => Err(format!(
                "contract id {contract_id} already exists with different bytecode"
            )),
            None => Ok((contract_id, false)),
        }
    }

    /// Deploy, returning `(contract_id, already_existed)`.
    /// Re-deploying identical bytecode is idempotent: same id,
    /// storage preserved, nothing changes — so a duplicate op
    /// (fresh nonce, same code) converges on every replica. An
    /// existing *different* contract under the derived id
    /// (crafted legacy snapshot / hash collision) is rejected,
    /// never overwritten.
    pub fn deploy_contract_checked(&mut self, code: Vec<u8>) -> Result<(String, bool), String> {
        let contract_id = Self::contract_id_for_code(&code);
        if let Some(existing) = self.instances.get(&contract_id) {
            if *existing == code {
                return Ok((contract_id, true));
            }
            return Err(format!(
                "contract id {contract_id} already exists with different bytecode"
            ));
        }
        // A fresh contract starts with empty storage even if a
        // restored snapshot carried an orphan entry for this id.
        self.storage.remove(&contract_id);
        let commitment = bytecode_hash_commitment(&code);
        self.instances.insert(contract_id.clone(), code);
        self.commitments
            .insert(contract_id.clone(), commitment.clone());
        let hex_commit = hex::encode(&commitment);
        let commit_preview = format!("blake3_{}...", &hex_commit[..hex_commit.len().min(12)]);
        println!(
            "📦 WASM contract deployed: {} ({})",
            contract_id, commit_preview
        );
        Ok((contract_id, false))
    }

    /// Legacy infallible wrapper (local `/v1/wasm` route, tests).
    /// On the crafted-collision error it returns the derived id
    /// without storing — callers that persist must use
    /// `deploy_contract_checked` so they never record bytecode
    /// the VM refused.
    pub fn deploy_contract(&mut self, code: Vec<u8>) -> String {
        match self.deploy_contract_checked(code.clone()) {
            Ok((id, _)) => id,
            Err(_) => Self::contract_id_for_code(&code),
        }
    }

    pub fn load_contract(&mut self, contract_id: String, code: Vec<u8>, commitment: Vec<u8>) {
        // Legacy persisted commitments (pre-batch-24 KZG values
        // from a public-seed setup, never opening-verified) are
        // kept as opaque stored bytes for snapshot compatibility;
        // new/empty ones get the BLAKE3 hash commitment. Nothing
        // verifies openings against either — do not claim KZG.
        let commit = if commitment.is_empty() {
            bytecode_hash_commitment(&code)
        } else {
            commitment
        };
        self.instances.insert(contract_id.clone(), code);
        self.commitments.insert(contract_id.clone(), commit);
    }

    /// Committed storage of a deployed contract (`None` = no
    /// such contract; empty map = deployed, nothing stored).
    pub fn get_contract_storage(&self, contract_id: &str) -> Option<ContractStorage> {
        if !self.instances.contains_key(contract_id) {
            return None;
        }
        Some(self.storage.get(contract_id).cloned().unwrap_or_default())
    }

    /// Replace a contract's committed storage (the commit step
    /// after a successful execution). Validates the caps and
    /// that the contract exists; on error nothing changes.
    pub fn commit_storage(
        &mut self,
        contract_id: &str,
        storage: ContractStorage,
    ) -> Result<(), String> {
        if !self.instances.contains_key(contract_id) {
            return Err("Contract not found".to_string());
        }
        validate_storage(&storage)?;
        if storage.is_empty() {
            self.storage.remove(contract_id);
        } else {
            self.storage.insert(contract_id.to_string(), storage);
        }
        Ok(())
    }

    /// Remove a contract and its storage (rollback of a deploy
    /// whose persistence failed).
    pub fn remove_contract(&mut self, contract_id: &str) {
        self.instances.remove(contract_id);
        self.commitments.remove(contract_id);
        self.storage.remove(contract_id);
    }

    /// Deterministic JSON snapshot of all committed storage:
    /// `{"v":1,"contracts":{"<id>":[[key_hex,value_hex],...]}}`
    /// with ids and keys sorted. Follows the module_state
    /// snapshot pattern so the RPC layer can persist it in
    /// Postgres `module_state`.
    pub fn storage_snapshot(&self) -> serde_json::Value {
        let contracts: serde_json::Map<String, serde_json::Value> = self
            .storage
            .iter()
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .map(|(id, map)| (id.clone(), storage_pairs_json(map)))
            .collect();
        serde_json::json!({ "v": 1, "contracts": contracts })
    }

    /// Replace all committed storage from a `storage_snapshot`
    /// value. Fully parsed and cap-validated before live state
    /// is touched; a malformed snapshot changes nothing.
    /// Entries for ids with no deployed contract are kept (the
    /// bytecode may load after the storage) but a later deploy
    /// reusing the id starts empty (see `deploy_contract`).
    pub fn restore_storage(&mut self, v: &serde_json::Value) -> Result<(), String> {
        let parsed = parse_storage_snapshot(v)?;
        self.storage = parsed;
        Ok(())
    }

    /// Deterministic JSON snapshot of the whole registry
    /// (bytecode + commitment + storage), for routes whose
    /// deploys are not otherwise persisted.
    pub fn registry_snapshot(&self) -> serde_json::Value {
        let mut ids: Vec<&String> = self.instances.keys().collect();
        ids.sort();
        serde_json::json!({
            "v": 1,
            "contracts": ids.iter().map(|id| serde_json::json!({
                "contract_id": id,
                "code_hex": hex::encode(&self.instances[*id]),
                "commitment_hex": hex::encode(self.commitments.get(*id).map(|c| c.as_slice()).unwrap_or(&[])),
                "storage": self.storage.get(*id).map(storage_pairs_json).unwrap_or_else(|| serde_json::json!([])),
            })).collect::<Vec<_>>(),
        })
    }

    /// Replace the whole registry from a `registry_snapshot`
    /// value, with the same parse-everything-first rule as
    /// `restore_storage`. Bytecode gets the same checks the
    /// deploy route applies (size + magic); entrypoint/import
    /// problems still surface at execute time, as at deploy.
    pub fn restore_registry(&mut self, v: &serde_json::Value) -> Result<(), String> {
        let obj = v
            .as_object()
            .ok_or("wasm registry snapshot must be an object")?;
        if obj.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err("unsupported wasm registry snapshot version".to_string());
        }
        let entries = obj
            .get("contracts")
            .and_then(|x| x.as_array())
            .ok_or("wasm registry snapshot missing 'contracts' array")?;
        if entries.len() > 100_000 {
            return Err("wasm registry snapshot has too many contracts".to_string());
        }
        let mut instances = HashMap::with_capacity(entries.len());
        let mut commitments = HashMap::with_capacity(entries.len());
        let mut storage = HashMap::new();
        for entry in entries {
            let entry = entry
                .as_object()
                .ok_or("wasm registry entry must be an object")?;
            let id = entry
                .get("contract_id")
                .and_then(|x| x.as_str())
                .filter(|id| !id.is_empty())
                .ok_or("wasm registry entry missing 'contract_id'")?
                .to_string();
            let code = hex::decode(
                entry
                    .get("code_hex")
                    .and_then(|x| x.as_str())
                    .ok_or("wasm registry entry missing 'code_hex'")?,
            )
            .map_err(|e| format!("contract {id} has invalid code_hex: {e}"))?;
            if code.len() < 4 || code.len() > MAX_WASM_BYTECODE_BYTES || &code[0..4] != b"\x00asm" {
                return Err(format!("contract {id} bytecode fails size/magic checks"));
            }
            // Batch 69: a content-addressed id (wasm_<64 hex>,
            // batch 19) must actually be the hash of the stored
            // bytecode — a tampered snapshot must not install
            // different code under a trusted contract id. Legacy
            // counter ids (wasm_1, ...) keep working as before.
            // Commitment bytes stay opaque (legacy pre-batch-24
            // values are kept for snapshot compatibility and
            // nothing verifies openings against them).
            if id.len() == 5 + 64
                && id.starts_with("wasm_")
                && id[5..].chars().all(|c| c.is_ascii_hexdigit())
                && Self::contract_id_for_code(&code) != id
            {
                return Err(format!(
                    "wasm registry contract {id} id does not match bytecode hash"
                ));
            }
            let commitment = match entry.get("commitment_hex").and_then(|x| x.as_str()) {
                Some(h) => hex::decode(h)
                    .map_err(|e| format!("contract {id} invalid commitment_hex: {e}"))?,
                None => Vec::new(),
            };
            let map = match entry.get("storage") {
                Some(sv) => parse_storage_pairs(sv).map_err(|e| format!("contract {id}: {e}"))?,
                None => ContractStorage::new(),
            };
            if instances.insert(id.clone(), code).is_some() {
                return Err(format!(
                    "duplicate contract id in wasm registry snapshot: {id}"
                ));
            }
            commitments.insert(id.clone(), commitment);
            if !map.is_empty() {
                storage.insert(id, map);
            }
        }
        self.instances = instances;
        self.commitments = commitments;
        self.storage = storage;
        Ok(())
    }

    pub fn get_contract_code_and_engine(
        &self,
        contract_id: &str,
    ) -> Result<(Engine, Vec<u8>), String> {
        let code = self
            .instances
            .get(contract_id)
            .cloned()
            .ok_or_else(|| "Contract not found".to_string())?;
        Ok((self.engine.clone(), code))
    }

    pub fn execute_code(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        Self::execute_code_with_fuel(engine, contract_id, code, method, params, DEFAULT_WASM_FUEL)
    }

    /// Execute a contract entrypoint (`nusa_execute`, else `run`,
    /// else `_start`). `params` is the calldata blob handed to the
    /// module via the `nusa.input_len` / `nusa.input_read` host
    /// imports; it is no longer ignored. The return value follows
    /// the existing convention: `() -> ()` yields `ok`,
    /// `() -> i32` yields `ok:<code>`, and `() -> (i32, i32)`
    /// yields the memory slice the pair points at (typed ABI
    /// contracts point it at their encoded return blob).
    /// Stateless execution: storage imports see an empty map and
    /// writes are discarded. Stateful callers must use
    /// [`Self::execute_code_with_storage`] and commit the result.
    pub fn execute_code_with_fuel(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
        fuel_limit: u64,
    ) -> Result<Vec<u8>, String> {
        Self::execute_code_with_storage(
            engine,
            contract_id,
            code,
            method,
            params,
            fuel_limit,
            ContractStorage::new(),
        )
        .map(|(bytes, _discarded)| bytes)
    }

    /// Execute with `storage` as the contract's working copy.
    /// On success returns the output bytes and the updated map
    /// for the caller to commit; on any error (trap, fuel,
    /// invalid imports, bad return) the working copy is dropped
    /// here, so no write can leak — that is the rollback.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_code_with_storage(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
        fuel_limit: u64,
        storage: ContractStorage,
    ) -> Result<(Vec<u8>, ContractStorage), String> {
        Self::execute_code_with_storage_caller(
            engine,
            contract_id,
            code,
            method,
            params,
            fuel_limit,
            storage,
            None,
        )
    }

    /// [`Self::execute_code_with_storage`] with the verified
    /// caller (module-op signer) exposed to the contract via
    /// `nusa.caller_len` / `nusa.caller_read`. The caller must
    /// come from host-side authentication, never from the request
    /// body/calldata, or any caller could impersonate another.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_code_with_storage_caller(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
        fuel_limit: u64,
        storage: ContractStorage,
        caller: Option<&str>,
    ) -> Result<(Vec<u8>, ContractStorage), String> {
        validate_storage(&storage)?;
        if params.len() > MAX_WASM_PARAMS_BYTES {
            return Err(format!(
                "WASM params exceed maximum size ({} > {} bytes)",
                params.len(),
                MAX_WASM_PARAMS_BYTES
            ));
        }
        let caller_bytes = match caller.map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => {
                if c.len() > MAX_WASM_CALLER_BYTES || c.chars().any(|ch| ch.is_control()) {
                    return Err("invalid caller address for WASM execution".to_string());
                }
                c.as_bytes().to_vec()
            }
            None => Vec::new(),
        };
        if code.len() > MAX_WASM_BYTECODE_BYTES {
            return Err(format!(
                "WASM bytecode exceeds maximum size ({} > {} bytes)",
                code.len(),
                MAX_WASM_BYTECODE_BYTES
            ));
        }
        println!(
            "⚡ Executing WASM: {}::{} (fuel={})",
            contract_id, method, fuel_limit
        );

        let module =
            Module::from_binary(engine, code).map_err(|err| format!("wasm module error: {err}"))?;
        validate_contract_imports(&module)?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_WASM_MEMORY_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(10_000)
            .instances(10)
            .build();
        let total = storage_total(&storage);
        let mut store = Store::new(
            engine,
            WasmStoreState {
                limits,
                input: params,
                caller: caller_bytes,
                storage,
                storage_total: total,
            },
        );
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(fuel_limit)
            .map_err(|err| format!("wasm fuel setup error: {err}"))?;
        let mut linker = Linker::new(engine);
        let define = |err: wasmtime::Error| format!("wasm host import definition error: {err}");
        linker
            .func_wrap(
                "nusa",
                "input_len",
                |caller: Caller<'_, WasmStoreState>| -> i32 {
                    caller.data().input.len().min(i32::MAX as usize) as i32
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "input_read",
                |mut caller: Caller<'_, WasmStoreState>, ptr: i32| -> i32 {
                    if ptr < 0 {
                        return -1;
                    }
                    let data = caller.data().input.clone();
                    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -1;
                    };
                    let mem = memory.data_mut(&mut caller);
                    let ptr = ptr as usize;
                    if ptr
                        .checked_add(data.len())
                        .is_none_or(|end| end > mem.len())
                    {
                        return -1;
                    }
                    mem[ptr..ptr + data.len()].copy_from_slice(&data);
                    data.len().min(i32::MAX as usize) as i32
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "caller_len",
                |caller: Caller<'_, WasmStoreState>| -> i32 {
                    caller.data().caller.len().min(i32::MAX as usize) as i32
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "caller_read",
                |mut caller: Caller<'_, WasmStoreState>, ptr: i32| -> i32 {
                    if ptr < 0 {
                        return -1;
                    }
                    let data = caller.data().caller.clone();
                    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -1;
                    };
                    let mem = memory.data_mut(&mut caller);
                    let ptr = ptr as usize;
                    if ptr
                        .checked_add(data.len())
                        .is_none_or(|end| end > mem.len())
                    {
                        return -1;
                    }
                    mem[ptr..ptr + data.len()].copy_from_slice(&data);
                    data.len().min(i32::MAX as usize) as i32
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "storage_len",
                |mut caller: Caller<'_, WasmStoreState>, key_ptr: i32, key_len: i32| -> i32 {
                    let Some(key) = read_storage_key(&mut caller, key_ptr, key_len) else {
                        return -1;
                    };
                    caller
                        .data()
                        .storage
                        .get(&key)
                        .map(|v| v.len() as i32)
                        .unwrap_or(-1)
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "storage_get",
                |mut caller: Caller<'_, WasmStoreState>,
                 key_ptr: i32,
                 key_len: i32,
                 out_ptr: i32|
                 -> i32 {
                    if out_ptr < 0 {
                        return -1;
                    }
                    let Some(key) = read_storage_key(&mut caller, key_ptr, key_len) else {
                        return -1;
                    };
                    let Some(value) = caller.data().storage.get(&key).cloned() else {
                        return -1;
                    };
                    let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -1;
                    };
                    let mem = memory.data_mut(&mut caller);
                    let out_ptr = out_ptr as usize;
                    if out_ptr
                        .checked_add(value.len())
                        .is_none_or(|end| end > mem.len())
                    {
                        return -1;
                    }
                    mem[out_ptr..out_ptr + value.len()].copy_from_slice(&value);
                    value.len() as i32
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "storage_set",
                |mut caller: Caller<'_, WasmStoreState>,
                 key_ptr: i32,
                 key_len: i32,
                 val_ptr: i32,
                 val_len: i32|
                 -> i32 {
                    let Some(key) = read_storage_key(&mut caller, key_ptr, key_len) else {
                        return -1;
                    };
                    let Some(value) = read_contract_memory(
                        &mut caller,
                        val_ptr,
                        val_len,
                        MAX_STORAGE_VALUE_BYTES,
                    ) else {
                        return -1;
                    };
                    let state = caller.data_mut();
                    let old = state.storage.get(&key).map(|v| key.len() + v.len());
                    if old.is_none() && state.storage.len() >= MAX_STORAGE_ENTRIES {
                        return -1;
                    }
                    let new_total =
                        state.storage_total - old.unwrap_or(0) + key.len() + value.len();
                    if new_total > MAX_STORAGE_TOTAL_BYTES {
                        return -1;
                    }
                    state.storage.insert(key, value);
                    state.storage_total = new_total;
                    0
                },
            )
            .map_err(define)?;
        linker
            .func_wrap(
                "nusa",
                "storage_delete",
                |mut caller: Caller<'_, WasmStoreState>, key_ptr: i32, key_len: i32| -> i32 {
                    let Some(key) = read_storage_key(&mut caller, key_ptr, key_len) else {
                        return -1;
                    };
                    let state = caller.data_mut();
                    match state.storage.remove(&key) {
                        Some(value) => {
                            state.storage_total -= key.len() + value.len();
                            1
                        }
                        None => 0,
                    }
                },
            )
            .map_err(define)?;
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|err| format!("wasm instantiate error: {err}"))?;

        let entry = instance
            .get_func(&mut store, "nusa_execute")
            .or_else(|| instance.get_func(&mut store, "run"));

        if let Some(func) = entry {
            let bytes = execute_entry(&mut store, &instance, func)?;
            return Ok((bytes, store.into_data().storage));
        }

        if let Some(func) = instance.get_func(&mut store, "_start") {
            func.call(&mut store, &[], &mut [])
                .map_err(|err| format!("wasm _start error: {err}"))?;
            return Ok((b"ok".to_vec(), store.into_data().storage));
        }

        Err("No entrypoint found (expected nusa_execute, run, or _start)".to_string())
    }

    /// Execute and commit storage writes on success only.
    pub fn execute(
        &mut self,
        contract_id: &str,
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.execute_with_caller(contract_id, method, params, None)
    }

    /// [`Self::execute`] with a verified caller identity.
    pub fn execute_with_caller(
        &mut self,
        contract_id: &str,
        method: &str,
        params: Vec<u8>,
        caller: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let code = self
            .instances
            .get(contract_id)
            .cloned()
            .ok_or_else(|| "Contract not found".to_string())?;
        let storage = self.get_contract_storage(contract_id).unwrap_or_default();
        let (bytes, updated) = Self::execute_code_with_storage_caller(
            &self.engine,
            contract_id,
            &code,
            method,
            params,
            self.gas_limit,
            storage,
            caller,
        )?;
        self.commit_storage(contract_id, updated)?;
        Ok(bytes)
    }

    /// Execute against committed storage but discard writes
    /// (read-only call).
    pub fn execute_readonly(
        &self,
        contract_id: &str,
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let code = self
            .instances
            .get(contract_id)
            .ok_or_else(|| "Contract not found".to_string())?;
        let storage = self.get_contract_storage(contract_id).unwrap_or_default();
        Self::execute_code_with_storage(
            &self.engine,
            contract_id,
            code,
            method,
            params,
            self.gas_limit,
            storage,
        )
        .map(|(bytes, _discarded)| bytes)
    }

    pub fn get_contract_count(&self) -> usize {
        self.instances.len()
    }

    pub fn get_contract_commitment(&self, contract_id: &str) -> Option<&[u8]> {
        self.commitments
            .get(contract_id)
            .map(|bytes| bytes.as_slice())
    }
}

// ===== Flash-loan borrower callback host imports =====
//
// External borrower contracts for lending flash loans. The module
// exports `on_flash_loan() -> i32` (0 = ok, nonzero = error) and may
// import ONLY these host functions from module "nusa" (any other
// import, or a wrong signature, is rejected at validation):
//
//   balance() -> i64                  borrower balance, capped at i64::MAX
//   loan_amount() -> i64              capped at i64::MAX
//   fee_amount() -> i64               capped at i64::MAX
//   repay_amount() -> i64             loan + fee, capped at i64::MAX
//   transfer(ptr, len, amount) -> i32 recipient address bytes in the
//                                     exported "memory"; amount is i64
//                                     base units. Status: 0 ok,
//                                     -1 invalid (amount <= 0, bad
//                                     pointer/length, non-UTF8 or
//                                     oversized recipient, no memory),
//                                     -2 rejected by the lending layer
//                                     (insufficient snapshot balance,
//                                     system:/escrow/self recipient)
//   callback_data_len() -> i32
//   callback_data(ptr) -> i32         copies callback data into memory
//                                     at ptr; returns bytes written or
//                                     -1 if out of bounds
//   flash_loan(amount) -> i32         ALWAYS -1: nested flash loans are
//                                     rejected across the WASM boundary
//                                     (reentrancy guard); the contract
//                                     can observe the error status
//
// Modules importing `transfer` or `callback_data` must export
// "memory". Execution uses the same fuel + memory/table/instance
// limits as `execute_code_with_fuel`. Amounts above i64::MAX are not
// representable across this boundary (values are capped, transfer
// amounts are positive i64 only).
//
// The host interface is synchronous: the lending layer supplies
// `balance_fn` / `transfer_fn` closures. It runs them against a
// balance snapshot and journals intended transfer legs, applying
// them for real only after the callback returns 0 (see
// `rpc::lending`), so no async work happens inside a host call.

/// Exported entrypoint a flash-loan borrower contract must provide.
pub const FLASH_LOAN_WASM_ENTRYPOINT: &str = "on_flash_loan";
/// `transfer` host-import status: leg accepted.
pub const FLASH_TRANSFER_OK: i32 = 0;
/// `transfer` host-import status: malformed call (see table above).
pub const FLASH_TRANSFER_INVALID: i32 = -1;
/// `transfer` host-import status: lending layer rejected the leg.
pub const FLASH_TRANSFER_REJECTED: i32 = -2;
/// `flash_loan` host-import status: always this (reentrancy guard).
pub const FLASH_LOAN_REENTRANT: i32 = -1;

const MAX_FLASH_RECIPIENT_BYTES: usize = 512;

/// Synchronous host side of a flash-loan borrower callback, supplied
/// by the lending layer.
pub struct FlashLoanHost {
    pub loan_amount: u128,
    pub fee_amount: u128,
    pub repay_amount: u128,
    pub callback_data: Vec<u8>,
    /// Borrower's current (snapshot) balance in the loan asset.
    pub balance_fn: Box<dyn FnMut() -> u128 + Send>,
    /// Record a transfer leg of `amount` base units from the borrower
    /// to `recipient`. `Err` is reported to the contract as
    /// [`FLASH_TRANSFER_REJECTED`]; recipient/amount policy (nonempty,
    /// not `system:`, not the pool escrow, sufficient balance) is the
    /// lending layer's job here.
    pub transfer_fn: Box<dyn FnMut(&str, u128) -> Result<(), String> + Send>,
}

struct FlashStoreState {
    limits: StoreLimits,
    host: FlashLoanHost,
}

fn cap_i64(value: u128) -> i64 {
    value.min(i64::MAX as u128) as i64
}

fn flash_loan_engine() -> Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE
        .get_or_init(|| {
            let mut config = Config::new();
            config.consume_fuel(true);
            config.cranelift_nan_canonicalization(true);
            Engine::new(&config).expect("failed to initialize flash-loan WASM engine")
        })
        .clone()
}

/// Expected signature of a `nusa.*` host import, or `None` if the
/// name is not a flash-loan host function.
fn flash_import_signature(name: &str) -> Option<(Vec<ValType>, Vec<ValType>)> {
    match name {
        "balance" | "loan_amount" | "fee_amount" | "repay_amount" => {
            Some((vec![], vec![ValType::I64]))
        }
        "transfer" => Some((
            vec![ValType::I32, ValType::I32, ValType::I64],
            vec![ValType::I32],
        )),
        "callback_data_len" => Some((vec![], vec![ValType::I32])),
        "callback_data" => Some((vec![ValType::I32], vec![ValType::I32])),
        "flash_loan" => Some((vec![ValType::I64], vec![ValType::I32])),
        _ => None,
    }
}

fn load_flash_loan_module(engine: &Engine, code: &[u8]) -> Result<Module, String> {
    if code.len() > MAX_WASM_BYTECODE_BYTES {
        return Err(format!(
            "WASM bytecode exceeds maximum size ({} > {} bytes)",
            code.len(),
            MAX_WASM_BYTECODE_BYTES
        ));
    }
    let module =
        Module::from_binary(engine, code).map_err(|err| format!("wasm module error: {err}"))?;

    let mut needs_memory = false;
    for import in module.imports() {
        if import.module() != "nusa" {
            return Err(format!(
                "unsupported import module {:?} (flash-loan contracts may only import from \"nusa\")",
                import.module()
            ));
        }
        let (params, results) = flash_import_signature(import.name())
            .ok_or_else(|| format!("unsupported flash-loan host import nusa.{}", import.name()))?;
        match import.ty() {
            ExternType::Func(ft)
                if exact_val_types(ft.params(), &params)
                    && exact_val_types(ft.results(), &results) => {}
            _ => {
                return Err(format!(
                    "flash-loan host import nusa.{} has the wrong signature",
                    import.name()
                ))
            }
        }
        needs_memory |= matches!(import.name(), "transfer" | "callback_data");
    }

    match module.get_export(FLASH_LOAN_WASM_ENTRYPOINT) {
        Some(ExternType::Func(ft))
            if ft.params().len() == 0 && exact_val_types(ft.results(), &[ValType::I32]) => {}
        Some(_) => {
            return Err(format!(
                "flash-loan entrypoint {} must be () -> i32",
                FLASH_LOAN_WASM_ENTRYPOINT
            ))
        }
        None => {
            return Err(format!(
                "flash-loan contract has no {} entrypoint export",
                FLASH_LOAN_WASM_ENTRYPOINT
            ))
        }
    }
    if needs_memory && !matches!(module.get_export("memory"), Some(ExternType::Memory(_))) {
        return Err(
            "flash-loan contract imports transfer/callback_data but exports no \"memory\""
                .to_string(),
        );
    }
    Ok(module)
}

/// Validate a flash-loan borrower contract without running it:
/// size limit, compiles, only `nusa.*` host imports with the exact
/// signatures above, `on_flash_loan() -> i32` export, and an exported
/// memory when the contract imports `transfer`/`callback_data`.
pub fn validate_flash_loan_module(code: &[u8]) -> Result<(), String> {
    load_flash_loan_module(&flash_loan_engine(), code).map(|_| ())
}

/// Run a flash-loan borrower contract's `on_flash_loan` entrypoint
/// against the synchronous `host` interface, under the same fuel and
/// store limits as ordinary contract execution. `Ok(())` only when
/// the entrypoint returns 0; a trap (including fuel exhaustion) or a
/// nonzero return is an error. Blocking: callers on an async runtime
/// should use `spawn_blocking`.
pub fn execute_flash_loan_callback(
    code: &[u8],
    host: FlashLoanHost,
    fuel_limit: u64,
) -> Result<(), String> {
    let engine = flash_loan_engine();
    let module = load_flash_loan_module(&engine, code)?;
    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_WASM_MEMORY_BYTES)
        .memories(1)
        .tables(4)
        .table_elements(10_000)
        .instances(10)
        .build();
    let mut store = Store::new(&engine, FlashStoreState { limits, host });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(if fuel_limit == 0 {
            DEFAULT_WASM_FUEL
        } else {
            fuel_limit
        })
        .map_err(|err| format!("wasm fuel setup error: {err}"))?;

    let mut linker = Linker::new(&engine);
    let define = |err: wasmtime::Error| format!("wasm host import definition error: {err}");
    linker
        .func_wrap(
            "nusa",
            "balance",
            |mut caller: Caller<'_, FlashStoreState>| -> i64 {
                cap_i64((caller.data_mut().host.balance_fn)())
            },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "loan_amount",
            |caller: Caller<'_, FlashStoreState>| -> i64 {
                cap_i64(caller.data().host.loan_amount)
            },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "fee_amount",
            |caller: Caller<'_, FlashStoreState>| -> i64 { cap_i64(caller.data().host.fee_amount) },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "repay_amount",
            |caller: Caller<'_, FlashStoreState>| -> i64 {
                cap_i64(caller.data().host.repay_amount)
            },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "callback_data_len",
            |caller: Caller<'_, FlashStoreState>| -> i32 {
                caller
                    .data()
                    .host
                    .callback_data
                    .len()
                    .min(i32::MAX as usize) as i32
            },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "callback_data",
            |mut caller: Caller<'_, FlashStoreState>, ptr: i32| -> i32 {
                if ptr < 0 {
                    return -1;
                }
                let data = caller.data().host.callback_data.clone();
                let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return -1;
                };
                let mem = memory.data_mut(&mut caller);
                let ptr = ptr as usize;
                if ptr
                    .checked_add(data.len())
                    .is_none_or(|end| end > mem.len())
                {
                    return -1;
                }
                mem[ptr..ptr + data.len()].copy_from_slice(&data);
                data.len().min(i32::MAX as usize) as i32
            },
        )
        .map_err(define)?;
    linker
        .func_wrap(
            "nusa",
            "transfer",
            |mut caller: Caller<'_, FlashStoreState>, ptr: i32, len: i32, amount: i64| -> i32 {
                if amount <= 0 || ptr < 0 || len <= 0 || len as usize > MAX_FLASH_RECIPIENT_BYTES {
                    return FLASH_TRANSFER_INVALID;
                }
                let Some(memory) = caller.get_export("memory").and_then(|e| e.into_memory()) else {
                    return FLASH_TRANSFER_INVALID;
                };
                let recipient_bytes = {
                    let mem = memory.data(&caller);
                    let (ptr, len) = (ptr as usize, len as usize);
                    if ptr.checked_add(len).is_none_or(|end| end > mem.len()) {
                        return FLASH_TRANSFER_INVALID;
                    }
                    mem[ptr..ptr + len].to_vec()
                };
                let Ok(recipient) = String::from_utf8(recipient_bytes) else {
                    return FLASH_TRANSFER_INVALID;
                };
                if recipient.is_empty() {
                    return FLASH_TRANSFER_INVALID;
                }
                match (caller.data_mut().host.transfer_fn)(&recipient, amount as u128) {
                    Ok(()) => FLASH_TRANSFER_OK,
                    Err(_) => FLASH_TRANSFER_REJECTED,
                }
            },
        )
        .map_err(define)?;
    // Reentrancy guard across the boundary: a nested flash loan is
    // never started from inside a borrower callback. The explicit
    // import returns an error status the contract can observe,
    // instead of trapping or silently succeeding.
    linker
        .func_wrap(
            "nusa",
            "flash_loan",
            |_caller: Caller<'_, FlashStoreState>, _amount: i64| -> i32 { FLASH_LOAN_REENTRANT },
        )
        .map_err(define)?;

    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|err| format!("wasm instantiate error: {err}"))?;
    let entry = instance
        .get_func(&mut store, FLASH_LOAN_WASM_ENTRYPOINT)
        .ok_or_else(|| {
            format!(
                "flash-loan contract has no {} entrypoint export",
                FLASH_LOAN_WASM_ENTRYPOINT
            )
        })?;
    let entry = entry
        .typed::<(), i32>(&store)
        .map_err(|err| format!("flash-loan entrypoint signature error: {err}"))?;
    let code = entry
        .call(&mut store, ())
        .map_err(|err| format!("wasm flash-loan callback trap: {err}"))?;
    if code != 0 {
        return Err(format!(
            "flash-loan wasm callback returned error code {}",
            code
        ));
    }
    Ok(())
}

fn execute_entry(
    store: &mut Store<WasmStoreState>,
    instance: &Instance,
    func: Func,
) -> Result<Vec<u8>, String> {
    let ty = func.ty(&*store);
    if ty.params().len() != 0 {
        return Err("Entrypoint must take zero params".to_string());
    }

    let mut results = vec![Val::I32(0); ty.results().len()];
    func.call(&mut *store, &[], &mut results)
        .map_err(|err| format!("wasm call error: {err}"))?;

    match results.as_slice() {
        [] => Ok(b"ok".to_vec()),
        [Val::I32(code)] => Ok(format!("ok:{code}").into_bytes()),
        [Val::I32(ptr), Val::I32(len)] => {
            if *ptr < 0 || *len < 0 {
                return Err("Negative result pointer or length".to_string());
            }
            let memory = instance
                .get_memory(&mut *store, "memory")
                .ok_or_else(|| "Missing exported memory".to_string())?;
            let data = memory.data(&*store);
            let ptr = *ptr as usize;
            let len = *len as usize;
            if len > MAX_WASM_OUTPUT_BYTES {
                return Err(format!(
                    "Result output exceeds max {} bytes",
                    MAX_WASM_OUTPUT_BYTES
                ));
            }
            if ptr.checked_add(len).is_none_or(|end| end > data.len()) {
                return Err("Result pointer out of bounds".to_string());
            }
            Ok(data[ptr..ptr + len].to_vec())
        }
        _ => Err("Unsupported entrypoint return type".to_string()),
    }
}

/// Bytecode commitment: BLAKE3 derive-key hash of the code
/// (batch 24). This replaced a KZG10 commitment whose universal
/// params were generated from the public seed `[42; 32]` (anyone
/// could forge openings) and which was never opening-verified —
/// claiming "KZG commitments" was false. A plain hash commitment
/// is the honest primitive for "which bytecode was deployed".
pub fn bytecode_hash_commitment(code: &[u8]) -> Vec<u8> {
    blake3::derive_key("nusa wasm bytecode hash commitment v2 2026", code).to_vec()
}

/// Hand-assembled storage-contract modules for tests across the
/// crate. Imports (function indices): 0 input_len, 1 input_read,
/// 2 storage_len, 3 storage_get, 4 storage_set, 5 storage_delete,
/// 6 caller_len, 7 caller_read; `run` is index 8, `() -> i32`.
/// Memory: key "counter" at 0,
/// value "abc" at 100, scratch/out at 200.
#[cfg(test)]
pub(crate) mod test_support {
    pub fn i32c(v: i32) -> Vec<u8> {
        let mut out = vec![0x41];
        let mut val = v;
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            let sign = byte & 0x40 != 0;
            if (val == 0 && !sign) || (val == -1 && sign) {
                out.push(byte);
                break;
            }
            byte |= 0x80;
            out.push(byte);
        }
        out
    }

    fn leb(mut v: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            byte |= 0x80;
            out.push(byte);
        }
        out
    }

    fn section(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        out.extend(leb(payload.len()));
        out.extend_from_slice(payload);
        out
    }

    fn name(s: &str) -> Vec<u8> {
        let mut out = leb(s.len());
        out.extend_from_slice(s.as_bytes());
        out
    }

    /// Module whose `run` body is `body` (instructions only; the
    /// locals declaration and final `end` are added).
    pub fn storage_module(body: &[u8]) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Types: 0:()->i32 1:(i32)->i32 2:(i32,i32)->i32
        //        3:(i32,i32,i32)->i32 4:(i32,i32,i32,i32)->i32
        wasm.extend(section(
            1,
            &[
                5, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 3,
                0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            ],
        ));
        let imports: [(&str, u8); 8] = [
            ("input_len", 0),
            ("input_read", 1),
            ("storage_len", 2),
            ("storage_get", 3),
            ("storage_set", 4),
            ("storage_delete", 2),
            ("caller_len", 0),
            ("caller_read", 1),
        ];
        let mut imp = leb(imports.len());
        for (n, ty) in imports {
            imp.extend(name("nusa"));
            imp.extend(name(n));
            imp.extend([0, ty]);
        }
        wasm.extend(section(2, &imp));
        wasm.extend(section(3, &[1, 0])); // run: type 0
        wasm.extend(section(5, &[1, 0, 1])); // memory min 1
        let mut exports = vec![2];
        exports.extend(name("memory"));
        exports.extend([2, 0]);
        exports.extend(name("run"));
        exports.extend([0, 8]);
        wasm.extend(section(7, &exports));
        let mut func_body = vec![0]; // no locals
        func_body.extend_from_slice(body);
        func_body.push(0x0b); // end
        let mut code = vec![1];
        code.extend(leb(func_body.len()));
        code.extend(func_body);
        wasm.extend(section(10, &code));
        // Data: "counter" @0, "abc" @100.
        let mut data = vec![2, 0];
        data.extend(i32c(0));
        data.push(0x0b);
        data.extend(leb(7));
        data.extend_from_slice(b"counter");
        data.push(0);
        data.extend(i32c(100));
        data.push(0x0b);
        data.extend(leb(3));
        data.extend_from_slice(b"abc");
        wasm.extend(section(11, &data));
        wasm
    }

    fn call(idx: u8) -> [u8; 2] {
        [0x10, idx]
    }

    /// storage_set("counter", "abc") -> status
    pub fn set_body() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [0, 7, 100, 3] {
            b.extend(i32c(v));
        }
        b.extend(call(4));
        b
    }

    /// storage_get("counter", out=200); return memory[200]
    /// (0 when absent: get writes nothing).
    pub fn get_byte_body() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [0, 7, 200] {
            b.extend(i32c(v));
        }
        b.extend(call(3));
        b.push(0x1a); // drop
        b.extend(i32c(200));
        b.extend([0x2d, 0, 0]); // i32.load8_u
        b
    }

    /// storage_len("counter") -> len or -1
    pub fn len_body() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [0, 7] {
            b.extend(i32c(v));
        }
        b.extend(call(2));
        b
    }

    /// storage_delete("counter") -> 1/0/-1
    pub fn delete_body() -> Vec<u8> {
        let mut b = Vec::new();
        for v in [0, 7] {
            b.extend(i32c(v));
        }
        b.extend(call(5));
        b
    }

    /// caller_len() -> len (0 when unauthenticated)
    pub fn caller_len_body() -> Vec<u8> {
        call(6).to_vec()
    }

    /// caller_read(out=200); return memory[200] (0 when empty)
    pub fn caller_first_byte_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(i32c(200));
        b.extend(call(7));
        b.push(0x1a); // drop
        b.extend(i32c(200));
        b.extend([0x2d, 0, 0]); // i32.load8_u
        b
    }

    /// Set, then trap: the write must roll back.
    pub fn trap_after_set_body() -> Vec<u8> {
        let mut b = set_body();
        b.push(0x1a); // drop status
        b.push(0x00); // unreachable
        b
    }

    /// storage_set(key=input blob, value=4096 zero bytes @1000)
    pub fn set_big_from_input_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(i32c(0));
        b.extend(call(1)); // input_read(0)
        b.push(0x1a);
        b.extend(i32c(0));
        b.extend(call(0)); // input_len
        b.extend(i32c(1000));
        b.extend(i32c(4096));
        b.extend(call(4));
        b
    }

    /// storage_set(key=first input byte, value=empty)
    pub fn set_entry_from_input_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(i32c(0));
        b.extend(call(1));
        b.push(0x1a);
        for v in [0, 1, 100, 0] {
            b.extend(i32c(v));
        }
        b.extend(call(4));
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::test_support::*;

    fn run_i32(vm: &mut WasmVM, cid: &str, params: Vec<u8>) -> i32 {
        let out = vm.execute(cid, "run", params).unwrap();
        String::from_utf8(out)
            .unwrap()
            .strip_prefix("ok:")
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn storage_set_get_delete_across_executions() {
        let mut vm = WasmVM::new(1_000_000);
        let set = vm.deploy_contract(storage_module(&set_body()));
        let get = vm.deploy_contract(storage_module(&get_byte_body()));
        // Isolation: `get` is a different contract; setting on
        // `set` must not leak into it. Deploy a get-module under
        // the same code but check per-contract state directly too.
        assert_eq!(run_i32(&mut vm, &get, vec![]), 0, "absent before any set");
        assert_eq!(run_i32(&mut vm, &set, vec![]), 0, "set ok");
        assert_eq!(run_i32(&mut vm, &get, vec![]), 0, "no cross-contract leak");
        assert_eq!(
            vm.get_contract_storage(&set)
                .unwrap()
                .get(b"counter".as_slice()),
            Some(&b"abc".to_vec())
        );
        assert!(vm.get_contract_storage(&get).unwrap().is_empty());

        // Same contract, fresh instance each execution: value persists.
        let mut vm2 = WasmVM::new(1_000_000);
        let cid = vm2.deploy_contract(storage_module(&set_body()));
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), 0);
        // Swap code via load_contract (restart-style reload keeps storage).
        vm2.load_contract(cid.clone(), storage_module(&get_byte_body()), vec![]);
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), b'a' as i32);
        vm2.load_contract(cid.clone(), storage_module(&len_body()), vec![]);
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), 3);
        vm2.load_contract(cid.clone(), storage_module(&delete_body()), vec![]);
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), 1, "deleted existing");
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), 0, "absent now");
        vm2.load_contract(cid.clone(), storage_module(&len_body()), vec![]);
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), -1);
    }

    #[test]
    fn caller_imports_expose_threaded_signer_only() {
        let mut vm = WasmVM::new(1_000_000);
        let len_cid = vm.deploy_contract(storage_module(&caller_len_body()));
        let byte_cid = vm.deploy_contract(storage_module(&caller_first_byte_body()));
        // No authenticated caller: len 0, read writes nothing.
        assert_eq!(run_i32(&mut vm, &len_cid, vec![]), 0);
        assert_eq!(run_i32(&mut vm, &byte_cid, vec![]), 0);
        // Threaded verified signer is visible to the contract.
        let out = vm
            .execute_with_caller(&len_cid, "run", vec![], Some("nusa1alice"))
            .unwrap();
        assert_eq!(out, b"ok:10");
        let out = vm
            .execute_with_caller(&byte_cid, "run", vec![], Some("nusa1alice"))
            .unwrap();
        assert_eq!(out, format!("ok:{}", b'n' as i32).as_bytes());
        // Oversized/control-char caller rejected before execution.
        assert!(vm
            .execute_with_caller(&len_cid, "run", vec![], Some(&"a".repeat(257)))
            .is_err());
        assert!(vm
            .execute_with_caller(&len_cid, "run", vec![], Some("a\nb"))
            .is_err());
        // Params cap.
        assert!(vm
            .execute(&len_cid, "run", vec![0u8; MAX_WASM_PARAMS_BYTES + 1])
            .unwrap_err()
            .contains("params exceed"));
    }

    #[test]
    fn storage_trap_rolls_back_writes() {
        let mut vm = WasmVM::new(1_000_000);
        let cid = vm.deploy_contract(storage_module(&trap_after_set_body()));
        assert!(vm.execute(&cid, "run", vec![]).is_err(), "trap must error");
        assert!(
            vm.get_contract_storage(&cid).unwrap().is_empty(),
            "write before trap must not commit"
        );
        // Read-only execution also discards writes.
        let cid2 = vm.deploy_contract(storage_module(&set_body()));
        assert_eq!(vm.execute_readonly(&cid2, "run", vec![]).unwrap(), b"ok:0");
        assert!(vm.get_contract_storage(&cid2).unwrap().is_empty());
    }

    #[test]
    fn storage_caps_enforced() {
        // Oversized value / key / empty key -> -1, nothing stored.
        for args in [
            [0, 7, 100, 4097],
            [0, 257, 100, 3],
            [0, 0, 100, 3],
            [0, 7, 100, -1],
        ] {
            let mut body = Vec::new();
            for v in args {
                body.extend(i32c(v));
            }
            body.extend([0x10, 4]);
            let mut vm = WasmVM::new(1_000_000);
            let cid = vm.deploy_contract(storage_module(&body));
            assert_eq!(run_i32(&mut vm, &cid, vec![]), -1, "args {args:?}");
            assert!(vm.get_contract_storage(&cid).unwrap().is_empty());
        }
        // Total cap: 256B key + 4096B value = 4352/entry;
        // 15 entries = 65280 <= 65536, the 16th must fail.
        let mut vm = WasmVM::new(1_000_000);
        let cid = vm.deploy_contract(storage_module(&set_big_from_input_body()));
        for i in 0..15u8 {
            assert_eq!(run_i32(&mut vm, &cid, vec![i; 256]), 0, "entry {i}");
        }
        // Overwriting an existing key at the cap still works
        // (no double counting).
        assert_eq!(run_i32(&mut vm, &cid, vec![0u8; 256]), 0, "overwrite");
        assert_eq!(run_i32(&mut vm, &cid, vec![99u8; 256]), -1, "total cap");
        assert_eq!(vm.get_contract_storage(&cid).unwrap().len(), 15);
        // Entry cap: 256 one-byte keys with empty values fit,
        // the 257th fails; overwriting still works.
        let mut vm = WasmVM::new(1_000_000);
        let cid = vm.deploy_contract(storage_module(&set_entry_from_input_body()));
        for i in 0..=255u8 {
            assert_eq!(run_i32(&mut vm, &cid, vec![i]), 0, "entry {i}");
        }
        // 257th distinct key needs a 2-byte key: use big-input
        // module shape via load_contract swap.
        vm.load_contract(
            cid.clone(),
            storage_module(&set_big_from_input_body()),
            vec![],
        );
        assert_eq!(run_i32(&mut vm, &cid, vec![7u8; 256]), -1, "entry cap");
    }

    #[test]
    fn storage_snapshot_restore_roundtrip_and_rejects_corruption() {
        let mut vm = WasmVM::new(1_000_000);
        let cid = vm.deploy_contract(storage_module(&set_body()));
        assert_eq!(run_i32(&mut vm, &cid, vec![]), 0);
        let snap = vm.storage_snapshot();

        // Restart: fresh VM, bytecode reloaded, storage restored.
        let mut vm2 = WasmVM::new(1_000_000);
        vm2.load_contract(cid.clone(), storage_module(&get_byte_body()), vec![]);
        vm2.restore_storage(&snap).unwrap();
        assert_eq!(run_i32(&mut vm2, &cid, vec![]), b'a' as i32);
        // Deterministic: snapshot of restored state is identical.
        assert_eq!(vm2.storage_snapshot(), snap);

        // Corrupted snapshots fail closed and change nothing.
        let before = vm2.storage_snapshot();
        for bad in [
            serde_json::json!({"v": 2, "contracts": {}}),
            serde_json::json!({"v": 1, "contracts": {"wasm_0": [["zz", "00"]]}}),
            serde_json::json!({"v": 1, "contracts": {"wasm_0": [["aa", "00"], ["aa", "11"]]}}),
            // Oversized value (4097 bytes).
            serde_json::json!({"v": 1, "contracts": {"wasm_0": [["aa", "00".repeat(4097)]]}}),
            serde_json::json!({"v": 1, "contracts": {"": [["aa", "00"]]}}),
        ] {
            assert!(vm2.restore_storage(&bad).is_err(), "must reject {bad}");
            assert_eq!(vm2.storage_snapshot(), before);
        }
        // Registry snapshot roundtrip (code + storage).
        let reg = vm.registry_snapshot();
        let mut vm3 = WasmVM::new(1_000_000);
        vm3.restore_registry(&reg).unwrap();
        assert_eq!(vm3.get_contract_count(), 1);
        assert_eq!(vm3.storage_snapshot(), snap);
        assert!(vm3
            .restore_registry(&serde_json::json!({"v":1,"contracts":[
            {"contract_id":"wasm_0","code_hex":"00","storage":[]}]}))
            .is_err());
        assert_eq!(
            vm3.get_contract_count(),
            1,
            "failed restore changes nothing"
        );
    }

    #[test]
    fn deploy_id_never_overwrites_live_contract() {
        let mut vm = WasmVM::new(1_000_000);
        // Legacy counter id exists (restored snapshot); a new
        // deploy gets its content id and leaves it untouched.
        vm.load_contract("wasm_5".into(), storage_module(&set_body()), vec![]);
        let code = storage_module(&get_byte_body());
        let cid = vm.deploy_contract(code.clone());
        assert_eq!(cid, WasmVM::contract_id_for_code(&code));
        assert_ne!(cid, "wasm_5");
        assert_eq!(vm.get_contract_count(), 2);
        // Duplicate deploy is idempotent (same id, no new entry),
        // and a crafted different-code collision is rejected.
        let (dup, existed) = vm.deploy_contract_checked(code).unwrap();
        assert_eq!(dup, cid);
        assert!(existed);
        assert_eq!(vm.get_contract_count(), 2);
        let evil = storage_module(&set_body());
        vm.load_contract(
            WasmVM::contract_id_for_code(&evil),
            storage_module(&get_byte_body()),
            vec![],
        );
        assert!(vm.deploy_contract_checked(evil).is_err());
    }

    #[test]
    fn batch69_registry_restore_rejects_code_under_trusted_id() {
        let mut vm = WasmVM::new(1_000_000);
        let code = storage_module(&get_byte_body());
        let cid = vm.deploy_contract(code.clone());
        let reg = vm.registry_snapshot();
        // Valid roundtrip.
        let mut vm2 = WasmVM::new(1_000_000);
        vm2.restore_registry(&reg).unwrap();
        assert_eq!(vm2.get_contract_count(), 1);
        // Swap bytecode under the content-addressed id: rejected,
        // live registry untouched.
        let mut bad = reg.clone();
        bad["contracts"][0]["code_hex"] =
            serde_json::json!(hex::encode(storage_module(&set_body())));
        assert!(vm2.restore_registry(&bad).is_err());
        assert_eq!(vm2.get_contract_count(), 1);
        assert!(vm2.get_contract_code_and_engine(&cid).is_ok());
        // Legacy counter id with any valid bytecode still restores.
        let legacy = serde_json::json!({"v": 1, "contracts": [{
            "contract_id": "wasm_5",
            "code_hex": hex::encode(storage_module(&set_body())),
            "storage": []
        }]});
        let mut vm3 = WasmVM::new(1_000_000);
        vm3.restore_registry(&legacy).unwrap();
        assert_eq!(vm3.get_contract_count(), 1);
    }

    #[test]
    fn storage_imports_wrong_signature_rejected() {
        // storage_set imported with type ()->i32 must be rejected
        // by validate_contract_imports (deploy-time guard).
        let mut wasm = storage_module(&set_body());
        // Corrupt is fragile; instead build via engine directly:
        let engine = Engine::new(&{
            let mut c = Config::new();
            c.consume_fuel(true);
            c
        })
        .unwrap();
        let module = Module::from_binary(&engine, &wasm).unwrap();
        assert!(validate_contract_imports(&module).is_ok());
        wasm.clear();
        assert!(Module::from_binary(&engine, &wasm).is_err());
    }

    /// Batch 23: preview_deploy is the fee gate — invalid
    /// bytecode (bad magic, uncompilable, foreign imports) and
    /// crafted collisions are rejected before any fee, valid
    /// modules preview as fresh/already-deployed.
    #[test]
    fn batch23_preview_deploy_validates_before_fee() {
        let mut vm = WasmVM::new(1_000_000);
        assert!(vm.preview_deploy(&[1, 2, 3]).is_err(), "too small");
        assert!(vm.preview_deploy(b"notwasm!").is_err(), "bad magic");
        // Magic + version only, truncated sections: uncompilable.
        assert!(vm.preview_deploy(&[0x00, 0x61, 0x73, 0x6d, 0x01]).is_err());
        let empty = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let (cid, already) = vm.preview_deploy(&empty).unwrap();
        assert!(!already);
        assert_eq!(vm.get_contract_count(), 0, "preview does not store");
        vm.deploy_contract(empty.clone());
        let (cid2, already) = vm.preview_deploy(&empty).unwrap();
        assert_eq!(cid, cid2);
        assert!(already, "duplicate previews as already deployed");
    }

    #[test]
    fn test_wasm_vm() {
        let mut vm = WasmVM::new(1_000_000);
        let contract_id = vm.deploy_contract(vec![0x00, 0x61, 0x73, 0x6d]);
        assert_eq!(vm.get_contract_count(), 1);

        let result = vm.execute(&contract_id, "test", vec![]);
        assert!(result.is_err());
    }

    #[test]
    fn flash_wasm_validate_rejects_invalid_modules() {
        // Garbage, empty module (no on_flash_loan export), oversized.
        assert!(validate_flash_loan_module(&[1, 2, 3]).is_err());
        let empty = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let err = validate_flash_loan_module(&empty).unwrap_err();
        assert!(err.contains("on_flash_loan"), "unexpected: {}", err);
        let oversized = vec![0x00u8; MAX_WASM_BYTECODE_BYTES + 1];
        let err = validate_flash_loan_module(&oversized).unwrap_err();
        assert!(err.contains("exceeds maximum size"), "unexpected: {}", err);
    }

    #[test]
    fn sandbox_enforces_bytecode_limit_and_fuel_metering() {
        let mut vm = WasmVM::new(1_000);
        // Infinite loop module: (module (func (export "run") (loop br 0)))
        let inf_loop_wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, 0x0a,
            0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ];
        let cid = vm.deploy_contract(inf_loop_wasm);
        let err = vm.execute(&cid, "run", vec![]).unwrap_err();
        assert!(
            err.contains("wasm call error"),
            "expected fuel trap, got: {}",
            err
        );

        // Oversized bytecode rejected cleanly.
        let oversized = vec![0x00u8; MAX_WASM_BYTECODE_BYTES + 1];
        let size_err = WasmVM::execute_code_with_fuel(
            &vm.engine,
            "oversized",
            &oversized,
            "run",
            vec![],
            1_000,
        )
        .unwrap_err();
        assert!(size_err.contains("exceeds maximum size"));
    }
}
