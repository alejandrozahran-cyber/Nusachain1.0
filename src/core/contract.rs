//! Contract deploy/call backed by the real sandboxed WASM VM
//! ([`crate::vm::wasm::WasmVM`], wasmtime with fuel + memory limits).
//!
//! This replaces the old stub whose `call` returned fixed bytes
//! `vec![1, 2, 3, 4]` for any deployed code. Now:
//!
//! - `deploy` only accepts actual WASM binaries that compile under
//!   the VM engine and export a supported entrypoint; anything else
//!   is rejected with a typed error instead of being stored.
//! - `call` executes the deployed bytecode through the same
//!   `WasmVM::execute_code_with_fuel` path as `/v1/wasm/execute`, so
//!   the returned bytes are whatever the contract actually returns.
//! - Entrypoint resolution is `nusa_execute`, else `run`, else
//!   `_start` (that order lives in `src/vm/wasm.rs`). A `method`
//!   naming an entrypoint that resolution would shadow (e.g. `run`
//!   when `nusa_execute` is also exported) is rejected instead of
//!   quietly running a different function. `method = "call"` means
//!   "default entrypoint resolution".
//! - Typed ABI (batch 9C, see [`crate::core::abi`]): a contract may
//!   register an ABI at deploy time via
//!   [`ContractEngine::deploy_with_abi`] (method name -> typed
//!   params + optional typed return). [`ContractEngine::call_typed`]
//!   / [`ContractEngine::call_typed_json`] encode the arguments
//!   into a calldata blob, the WASM module reads it through the
//!   `nusa.input_len` / `nusa.input_read` host imports and
//!   dispatches on the method name inside the blob, and its
//!   `(ptr, len)` return is decoded against the declared return
//!   type. The legacy [`ContractEngine::call`] also accepts raw
//!   calldata in `params` when an ABI is registered (validated by
//!   decoding it first); with no ABI, non-empty `params` are still
//!   rejected with [`ContractError::UnsupportedParams`] rather than
//!   silently ignored, and zero-parameter contracts behave exactly
//!   as before.
//!
//! Persistence (batch 11C): the registry can survive a restart two
//! ways, both using the same versioned JSON snapshot format
//! (`{"v":1,"next_id":N,"contracts":[...]}` with hex bytecode):
//!
//! - [`ContractEngine::snapshot`] / [`ContractEngine::restore`]
//!   follow the module-state pattern used by the other registries
//!   (DEX, private contracts, ...), so the RPC layer can persist
//!   the value in Postgres `module_state` like theirs. Wiring that
//!   into the server's module list is deliberately NOT done here.
//! - A file store: [`ContractEngine::open_store`] loads the
//!   snapshot from a JSON file at startup and rewrites it
//!   atomically (tmp file + fsync + rename) on every deploy.
//!   [`ContractEngine::new`] uses it when the
//!   `NUSA_CONTRACT_REGISTRY_PATH` env var is set, so a node can
//!   opt in with no code change; unset = in-memory only, as
//!   before. A corrupted store fails closed (load error / panic
//!   in `new`) instead of silently starting empty and overwriting
//!   the evidence on the next deploy.
//!
//! Honest limits: `/v1/contract/deploy` is a local RPC, not a
//! replicated module op, so this persistence is per-node —
//! validators do not converge on the same contract set through
//! consensus. Contract `storage` is written during execution
//! through the `nusa.storage_*` host imports (batch 16): each
//! call runs against a working copy of that contract's map and
//! commits it — in memory and to the file store, when configured
//! — only after the whole call succeeds (for typed calls, after
//! the return blob also decodes), so traps roll writes back.

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::RwLock;
use wasmtime::{Config, Engine, Module};

use crate::core::abi::{decode_call, decode_return, encode_call, AbiError, AbiValue, ContractAbi};
use crate::vm::wasm::{
    validate_contract_imports, validate_storage, ContractStorage, WasmVM, DEFAULT_WASM_FUEL,
    MAX_WASM_BYTECODE_BYTES,
};

/// Entrypoints in the resolution order used by `WasmVM` execution.
const ENTRYPOINTS: [&str; 3] = ["nusa_execute", "run", "_start"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    NotFound(String),
    /// Bytecode is not a compilable WASM module with a supported
    /// entrypoint, or exceeds the size limit.
    UnsupportedCode(String),
    /// `method` is not an exported entrypoint of this contract.
    UnknownMethod(String),
    /// `method` is exported but entrypoint resolution would run a
    /// higher-priority entrypoint instead.
    ShadowedMethod {
        method: String,
        resolved: String,
    },
    /// No ABI is registered for this contract, so raw params
    /// cannot be interpreted and would be ignored.
    UnsupportedParams,
    /// Typed ABI problem: invalid ABI at deploy, unknown method,
    /// argument count/type mismatch, or malformed calldata/return.
    Abi(AbiError),
    /// Execution trapped / ran out of fuel / bad return shape.
    Execution(String),
    /// Persisting the registry to its file store failed; the
    /// deploy was rolled back rather than reported as durable.
    Persistence(String),
}

impl From<AbiError> for ContractError {
    fn from(err: AbiError) -> Self {
        ContractError::Abi(err)
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractError::NotFound(addr) => write!(f, "contract not found: {addr}"),
            ContractError::UnsupportedCode(msg) => write!(f, "unsupported contract code: {msg}"),
            ContractError::UnknownMethod(method) => {
                write!(f, "unknown method {method:?} (expected an exported entrypoint: nusa_execute, run, _start, or \"call\")")
            }
            ContractError::ShadowedMethod { method, resolved } => write!(
                f,
                "method {method:?} is shadowed by entrypoint {resolved:?} in WASM entrypoint resolution"
            ),
            ContractError::UnsupportedParams => write!(
                f,
                "params require a typed ABI registered at deploy time; this contract has none"
            ),
            ContractError::Abi(err) => write!(f, "{err}"),
            ContractError::Execution(msg) => write!(f, "contract execution failed: {msg}"),
            ContractError::Persistence(msg) => {
                write!(f, "contract registry persistence failed: {msg}")
            }
        }
    }
}

impl std::error::Error for ContractError {}

#[derive(Clone)]
pub struct Contract {
    pub address: String,
    pub code: Vec<u8>,
    /// Per-contract key-value storage, written only via the
    /// `nusa.storage_*` host imports during a successful call.
    pub storage: ContractStorage,
    /// ABI registered at deploy time; empty = legacy
    /// zero-parameter behaviour.
    pub abi: ContractAbi,
}

/// Env var opting `ContractEngine::new` into the file store.
pub const CONTRACT_REGISTRY_PATH_ENV: &str = "NUSA_CONTRACT_REGISTRY_PATH";
/// Sanity cap on contracts accepted from a persisted snapshot, so
/// a corrupted/hostile store cannot force unbounded allocation.
/// Each contract's bytecode is separately capped by
/// `MAX_WASM_BYTECODE_BYTES` during restore validation.
const MAX_PERSISTED_CONTRACTS: usize = 100_000;

#[derive(Default, Clone)]
struct RegistryState {
    contracts: HashMap<String, Contract>,
    /// Monotonic address counter. Persisted with the snapshot:
    /// deriving the next address from `contracts.len()` would
    /// collide (and silently overwrite a live contract) after a
    /// restore whose addresses have gaps.
    next_id: u64,
}

pub struct ContractEngine {
    state: Arc<RwLock<RegistryState>>,
    engine: Engine,
    fuel_limit: u64,
    /// JSON snapshot file rewritten on every deploy/restore;
    /// `None` = in-memory only.
    store_path: Option<PathBuf>,
    /// Serializes contract execution so two concurrent calls
    /// cannot clone the same storage, diverge, and lose one
    /// call's writes at commit (last-writer-wins). Deploy /
    /// restore / reads are not serialized by this lock.
    exec_lock: tokio::sync::Mutex<()>,
}

impl Default for ContractEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ContractEngine {
    /// In-memory engine, unless `NUSA_CONTRACT_REGISTRY_PATH` is
    /// set, in which case the registry is loaded from that file
    /// (missing file = empty registry) and persisted back on every
    /// deploy. A corrupted store panics — fail-closed at startup
    /// beats silently starting empty (same posture as the bridge
    /// light-client config check in the RPC server). Use
    /// [`ContractEngine::open_store`] to handle the error instead.
    pub fn new() -> Self {
        match std::env::var(CONTRACT_REGISTRY_PATH_ENV) {
            Ok(path) if !path.trim().is_empty() => Self::open_store(path.trim()).unwrap_or_else(|e| {
                panic!("contract registry store ({CONTRACT_REGISTRY_PATH_ENV}) failed to load: {e}")
            }),
            _ => Self::with_fuel(DEFAULT_WASM_FUEL),
        }
    }

    pub fn with_fuel(fuel_limit: u64) -> Self {
        Self::build(fuel_limit, None, RegistryState::default())
    }

    /// Open a file-backed registry: load the snapshot at `path`
    /// if it exists (parent directories are created), start empty
    /// if it does not, and persist atomically on every deploy.
    /// A present-but-corrupted file is an error and is left
    /// untouched — never silently reset.
    pub fn open_store(path: impl AsRef<Path>) -> Result<Self, String> {
        Self::open_store_with_fuel(path, DEFAULT_WASM_FUEL)
    }

    pub fn open_store_with_fuel(path: impl AsRef<Path>, fuel_limit: u64) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "cannot create contract registry directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        let engine = Self::build(fuel_limit, Some(path.clone()), RegistryState::default());
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
                    format!(
                        "contract registry store {} is corrupted (invalid JSON): {e}",
                        path.display()
                    )
                })?;
                let state = engine.parse_snapshot(&value).map_err(|e| {
                    format!(
                        "contract registry store {} is corrupted: {e}",
                        path.display()
                    )
                })?;
                // Fresh engine, no contention; block on the lock
                // via try_write to stay synchronous at startup.
                *engine
                    .state
                    .try_write()
                    .expect("fresh contract engine state lock") = state;
                Ok(engine)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(engine),
            Err(e) => Err(format!(
                "cannot read contract registry store {}: {e}",
                path.display()
            )),
        }
    }

    fn build(fuel_limit: u64, store_path: Option<PathBuf>, state: RegistryState) -> Self {
        // Same engine configuration as WasmVM::new, so bytecode that
        // validates here executes under identical sandbox rules.
        let mut config = Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        let engine = Engine::new(&config).expect("failed to initialize contract WASM engine");
        ContractEngine {
            state: Arc::new(RwLock::new(state)),
            engine,
            fuel_limit: if fuel_limit == 0 {
                DEFAULT_WASM_FUEL
            } else {
                fuel_limit
            },
            store_path,
            exec_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Whether this engine persists to a file store, and where.
    pub fn store_path(&self) -> Option<&Path> {
        self.store_path.as_deref()
    }

    /// Validate + store WASM bytecode, returning its address.
    /// Non-WASM or entrypoint-less code is rejected, not stored.
    /// No ABI is registered: legacy zero-parameter calls only.
    pub async fn deploy(&self, code: Vec<u8>) -> Result<String, ContractError> {
        self.deploy_with_abi(code, ContractAbi::default()).await
    }

    /// Deploy with a typed ABI registered for the contract.
    /// The ABI is validated (unique method/param names, bounded
    /// sizes) and checked against the module: a method declaring a
    /// return value needs a returning entrypoint (`nusa_execute`
    /// or `run`); `_start` alone cannot return a typed value.
    pub async fn deploy_with_abi(
        &self,
        code: Vec<u8>,
        abi: ContractAbi,
    ) -> Result<String, ContractError> {
        abi.validate()?;
        let exports = self.validate(&code)?;
        if abi.methods.iter().any(|m| m.returns.is_some())
            && !exports.iter().any(|e| e == "nusa_execute" || e == "run")
        {
            return Err(ContractError::Abi(AbiError::InvalidAbi(
                "ABI declares return values but the module only exports _start, \
                 which cannot return a typed value"
                    .to_string(),
            )));
        }
        let mut state = self.state.write().await;
        let address = format!("0xContract{}", state.next_id);
        state.next_id = state.next_id.checked_add(1).ok_or_else(|| {
            ContractError::Persistence("contract address counter overflow".into())
        })?;
        state.contracts.insert(
            address.clone(),
            Contract {
                address: address.clone(),
                code,
                storage: ContractStorage::new(),
                abi,
            },
        );
        // Persist while still holding the write lock so concurrent
        // deploys cannot write snapshots out of order (an older
        // snapshot landing last would drop the newer contract).
        // Deploy is not a hot path; the brief reader stall is the
        // price of that ordering guarantee. On failure the deploy
        // is rolled back: reporting an address that would vanish
        // on restart would be a lie.
        if let Err(e) = self.persist_locked(&state) {
            state.contracts.remove(&address);
            state.next_id -= 1;
            return Err(ContractError::Persistence(e));
        }
        Ok(address)
    }

    /// Versioned JSON snapshot of the whole registry (bytecode and
    /// storage hex-encoded, ABI in its deploy-time JSON shape),
    /// following the module-state pattern of the other registries
    /// so the RPC layer can persist it in `module_state`.
    /// Contracts are sorted by address for a deterministic value.
    pub async fn snapshot(&self) -> serde_json::Value {
        Self::snapshot_of(&*self.state.read().await)
    }

    fn snapshot_of(state: &RegistryState) -> serde_json::Value {
        let mut contracts: Vec<&Contract> = state.contracts.values().collect();
        contracts.sort_by(|a, b| a.address.cmp(&b.address));
        serde_json::json!({
            // v2 (batch 16): storage keys are raw bytes, so the
            // map is [[key_hex, value_hex], ...] sorted by key.
            // v1 snapshots (storage object, plain-string keys)
            // are still accepted by parse_snapshot.
            "v": 2,
            "next_id": state.next_id,
            "contracts": contracts.iter().map(|c| {
                let storage: Vec<Vec<String>> = c
                    .storage
                    .iter()
                    .map(|(k, v)| vec![hex::encode(k), hex::encode(v)])
                    .collect();
                serde_json::json!({
                    "address": c.address,
                    "code_hex": hex::encode(&c.code),
                    "abi": c.abi,
                    "storage": storage,
                })
            }).collect::<Vec<_>>(),
        })
    }

    /// Replace ALL registry state from a `snapshot()` value.
    /// Everything is parsed and re-validated (bytecode must still
    /// compile with a supported entrypoint, ABI must still be
    /// valid for the module, addresses unique, `next_id` ahead of
    /// every issued address) before live state is touched, so a
    /// corrupted snapshot leaves the registry unchanged. If a
    /// file store is configured the restored state is persisted
    /// too, with the same rollback-on-failure rule as deploy.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let parsed = self.parse_snapshot(&v)?;
        let mut state = self.state.write().await;
        let previous = state.clone();
        *state = parsed;
        if let Err(e) = self.persist_locked(&state) {
            *state = previous;
            return Err(e);
        }
        Ok(())
    }

    fn parse_snapshot(&self, v: &serde_json::Value) -> Result<RegistryState, String> {
        let obj = v
            .as_object()
            .ok_or("contract registry snapshot must be a JSON object")?;
        let version = obj.get("v").and_then(|x| x.as_u64());
        if version != Some(1) && version != Some(2) {
            return Err("unsupported contract registry snapshot version".to_string());
        }
        let next_id = obj
            .get("next_id")
            .and_then(|x| x.as_u64())
            .ok_or("contract registry snapshot missing 'next_id'")?;
        let entries = obj
            .get("contracts")
            .and_then(|x| x.as_array())
            .ok_or("contract registry snapshot missing 'contracts' array")?;
        if entries.len() > MAX_PERSISTED_CONTRACTS {
            return Err(format!(
                "contract registry snapshot has too many contracts ({} > {MAX_PERSISTED_CONTRACTS})",
                entries.len()
            ));
        }
        let mut contracts = HashMap::with_capacity(entries.len());
        for entry in entries {
            let entry = entry
                .as_object()
                .ok_or("contract registry snapshot entry must be an object")?;
            let address = entry
                .get("address")
                .and_then(|x| x.as_str())
                .filter(|a| !a.is_empty())
                .ok_or("contract registry snapshot entry missing 'address'")?
                .to_string();
            // A next_id at or behind an issued address would let a
            // future deploy overwrite that contract.
            if let Some(id) = address
                .strip_prefix("0xContract")
                .and_then(|n| n.parse::<u64>().ok())
            {
                if next_id <= id {
                    return Err(format!(
                        "contract registry snapshot next_id {next_id} does not exceed issued address {address}"
                    ));
                }
            }
            let code_hex = entry
                .get("code_hex")
                .and_then(|x| x.as_str())
                .ok_or_else(|| format!("contract {address} missing 'code_hex'"))?;
            let code = hex::decode(code_hex.strip_prefix("0x").unwrap_or(code_hex))
                .map_err(|e| format!("contract {address} has invalid code_hex: {e}"))?;
            let abi: ContractAbi = match entry.get("abi") {
                Some(abi_v) => serde_json::from_value(abi_v.clone())
                    .map_err(|e| format!("contract {address} has invalid abi: {e}"))?,
                None => ContractAbi::default(),
            };
            abi.validate()
                .map_err(|e| format!("contract {address} has invalid abi: {e}"))?;
            // Re-run deploy-time validation: persisted bytecode
            // that no longer compiles / has no entrypoint, or an
            // ABI declaring returns the module cannot produce, is
            // corruption, not a contract to serve calls for.
            let exports = self
                .validate(&code)
                .map_err(|e| format!("contract {address} failed re-validation: {e}"))?;
            if abi.methods.iter().any(|m| m.returns.is_some())
                && !exports.iter().any(|e| e == "nusa_execute" || e == "run")
            {
                return Err(format!(
                    "contract {address} ABI declares return values but the module only exports _start"
                ));
            }
            let mut storage = ContractStorage::new();
            if let Some(storage_v) = entry.get("storage") {
                if version == Some(2) {
                    let pairs = storage_v.as_array().ok_or_else(|| {
                        format!(
                            "contract {address} 'storage' must be an array of [key_hex, value_hex]"
                        )
                    })?;
                    for pair in pairs {
                        let pair = pair.as_array().filter(|a| a.len() == 2).ok_or_else(|| {
                            format!("contract {address} storage entry must be [key_hex, value_hex]")
                        })?;
                        let key = hex::decode(pair[0].as_str().ok_or_else(|| {
                            format!("contract {address} storage key must be hex")
                        })?)
                        .map_err(|e| format!("contract {address} storage key invalid hex: {e}"))?;
                        let value = hex::decode(pair[1].as_str().ok_or_else(|| {
                            format!("contract {address} storage value must be hex")
                        })?)
                        .map_err(|e| {
                            format!("contract {address} storage value invalid hex: {e}")
                        })?;
                        if storage.insert(key, value).is_some() {
                            return Err(format!("contract {address} storage has a duplicate key"));
                        }
                    }
                } else {
                    // v1: object with plain-string keys. Nothing
                    // ever wrote storage before batch 16, so this
                    // is empty in practice; keys become raw bytes.
                    let storage_obj = storage_v
                        .as_object()
                        .ok_or_else(|| format!("contract {address} 'storage' must be an object"))?;
                    for (key, value) in storage_obj {
                        let value_hex = value.as_str().ok_or_else(|| {
                            format!("contract {address} storage {key:?} must be hex")
                        })?;
                        let bytes = hex::decode(value_hex.strip_prefix("0x").unwrap_or(value_hex))
                            .map_err(|e| {
                                format!("contract {address} storage {key:?} has invalid hex: {e}")
                            })?;
                        storage.insert(key.clone().into_bytes(), bytes);
                    }
                }
                validate_storage(&storage).map_err(|e| format!("contract {address}: {e}"))?;
            }
            if contracts
                .insert(
                    address.clone(),
                    Contract {
                        address: address.clone(),
                        code,
                        storage,
                        abi,
                    },
                )
                .is_some()
            {
                return Err(format!("duplicate contract address in snapshot: {address}"));
            }
        }
        Ok(RegistryState { contracts, next_id })
    }

    /// Rewrite the file store from `state` (no-op when in-memory).
    /// Caller must hold the state write lock (see deploy). Atomic:
    /// write a tmp file in the same directory, fsync, rename over
    /// the store, fsync the directory — a crash mid-write leaves
    /// either the old or the new snapshot, never a torn file.
    fn persist_locked(&self, state: &RegistryState) -> Result<(), String> {
        let Some(path) = &self.store_path else {
            return Ok(());
        };
        let text = serde_json::to_string(&Self::snapshot_of(state))
            .map_err(|e| format!("cannot serialize contract registry: {e}"))?;
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let tmp_name = format!(
            ".{}.tmp-{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("contracts.json"),
            std::process::id()
        );
        let tmp_path = match dir {
            Some(dir) => dir.join(&tmp_name),
            None => PathBuf::from(&tmp_name),
        };
        let write_result = (|| -> Result<(), String> {
            let mut file = std::fs::File::create(&tmp_path)
                .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
            drop(file);
            std::fs::rename(&tmp_path, path)
                .map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
            if let Some(dir) = dir {
                // Best-effort directory fsync so the rename itself
                // is durable; some filesystems reject it.
                if let Ok(dir_file) = std::fs::File::open(dir) {
                    let _ = dir_file.sync_all();
                }
            }
            Ok(())
        })();
        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result
    }

    fn validate(&self, code: &[u8]) -> Result<Vec<String>, ContractError> {
        if code.len() > MAX_WASM_BYTECODE_BYTES {
            return Err(ContractError::UnsupportedCode(format!(
                "bytecode exceeds maximum size ({} > {} bytes)",
                code.len(),
                MAX_WASM_BYTECODE_BYTES
            )));
        }
        if !code.starts_with(b"\0asm") {
            return Err(ContractError::UnsupportedCode(
                "not a WASM binary (missing \\0asm magic)".to_string(),
            ));
        }
        let module = Module::from_binary(&self.engine, code)
            .map_err(|e| ContractError::UnsupportedCode(format!("wasm module error: {e}")))?;
        // Only the nusa.input_* / nusa.storage_* host imports
        // exist; reject other imports at deploy instead of
        // failing every call.
        validate_contract_imports(&module).map_err(ContractError::UnsupportedCode)?;
        let exports: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
        if !ENTRYPOINTS
            .iter()
            .any(|entry| exports.iter().any(|e| e == entry))
        {
            return Err(ContractError::UnsupportedCode(
                "no supported entrypoint exported (expected nusa_execute, run, or _start)"
                    .to_string(),
            ));
        }
        Ok(exports)
    }

    async fn lookup(
        &self,
        address: &str,
    ) -> Result<(Vec<u8>, ContractAbi, ContractStorage), ContractError> {
        let state = self.state.read().await;
        state
            .contracts
            .get(address)
            .map(|c| (c.code.clone(), c.abi.clone(), c.storage.clone()))
            .ok_or_else(|| ContractError::NotFound(address.to_string()))
    }

    /// Commit a successful call's storage working copy. No-op
    /// when unchanged (read-only calls never touch the file
    /// store). On persistence failure the in-memory map is
    /// rolled back and the call reports an error instead of
    /// claiming a durable write that would vanish on restart.
    async fn commit_storage(
        &self,
        address: &str,
        updated: ContractStorage,
    ) -> Result<(), ContractError> {
        let mut state = self.state.write().await;
        let contract = state
            .contracts
            .get_mut(address)
            .ok_or_else(|| ContractError::NotFound(address.to_string()))?;
        if contract.storage == updated {
            return Ok(());
        }
        let previous = std::mem::replace(&mut contract.storage, updated);
        if let Err(e) = self.persist_locked(&state) {
            if let Some(contract) = state.contracts.get_mut(address) {
                contract.storage = previous;
            }
            return Err(ContractError::Persistence(e));
        }
        Ok(())
    }

    /// Run the contract against a working copy of its storage.
    /// Returns the output plus the *uncommitted* updated map;
    /// the caller commits via `commit_storage` only once the
    /// whole call is known to have succeeded. Caller must hold
    /// `exec_lock`.
    async fn execute(
        &self,
        address: &str,
        code: Vec<u8>,
        method: &str,
        params: Vec<u8>,
        storage: ContractStorage,
        caller: Option<String>,
    ) -> Result<(Vec<u8>, ContractStorage), ContractError> {
        // WASM execution is CPU-bound; keep it off the async workers
        // (same pattern as the /v1/wasm/execute route).
        let engine = self.engine.clone();
        let address_owned = address.to_string();
        let method_owned = method.to_string();
        let fuel = self.fuel_limit;
        tokio::task::spawn_blocking(move || {
            WasmVM::execute_code_with_storage_caller(
                &engine,
                &address_owned,
                &code,
                &method_owned,
                params,
                fuel,
                storage,
                caller.as_deref(),
            )
        })
        .await
        .map_err(|e| ContractError::Execution(format!("wasm task failed: {e}")))?
        .map_err(ContractError::Execution)
    }

    /// Execute the contract at `address` in the sandboxed WASM VM
    /// and return its actual return bytes.
    ///
    /// Legacy path: empty `params` + entrypoint `method` (or
    /// `"call"`) is the original zero-parameter call. If the
    /// contract registered a typed ABI, non-empty `params` are
    /// treated as an encoded calldata blob (see `core::abi`): the
    /// blob is decoded against the ABI first (unknown method /
    /// type mismatch / trailing bytes are rejected before any
    /// execution), `method` must be `"call"`, the ABI method name,
    /// or the resolved entrypoint, and the raw return bytes are
    /// handed back (the encoded return blob for ABI methods).
    /// With no ABI registered, non-empty `params` are rejected.
    pub async fn call(
        &self,
        address: &str,
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, ContractError> {
        self.call_with_caller(address, method, params, None).await
    }

    /// [`Self::call`] with the verified signer threaded to the
    /// contract as `nusa.caller_*` (batch 53). Host-authenticated
    /// identity only; never a body/calldata-named address.
    pub async fn call_with_caller(
        &self,
        address: &str,
        method: &str,
        params: Vec<u8>,
        caller: Option<String>,
    ) -> Result<Vec<u8>, ContractError> {
        let _exec_guard = self.exec_lock.lock().await;
        let (code, abi, storage) = self.lookup(address).await?;

        if !params.is_empty() {
            if abi.is_empty() {
                return Err(ContractError::UnsupportedParams);
            }
            let (abi_method, _args) = decode_call(&abi, &params)?;
            if method != "call" && method != abi_method.name {
                // Allow naming the resolved entrypoint too; anything
                // else would silently run a different method.
                let exports = self.validate(&code)?;
                let resolved = ENTRYPOINTS
                    .iter()
                    .find(|entry| exports.iter().any(|e| e == *entry))
                    .expect("validate() guarantees an entrypoint");
                if method != *resolved {
                    return Err(ContractError::UnknownMethod(method.to_string()));
                }
            }
            let (bytes, updated) = self
                .execute(
                    address,
                    code,
                    &abi_method.name.clone(),
                    params,
                    storage,
                    caller.clone(),
                )
                .await?;
            self.commit_storage(address, updated).await?;
            return Ok(bytes);
        }

        // Method honesty: "call" = default resolution. A named
        // entrypoint must exist and must be the one resolution picks.
        if method != "call" {
            let exports = self.validate(&code)?;
            if !exports.iter().any(|e| e == method) {
                return Err(ContractError::UnknownMethod(method.to_string()));
            }
            let resolved = ENTRYPOINTS
                .iter()
                .find(|entry| exports.iter().any(|e| e == *entry))
                .expect("validate() guarantees an entrypoint");
            if method != *resolved {
                return Err(ContractError::ShadowedMethod {
                    method: method.to_string(),
                    resolved: resolved.to_string(),
                });
            }
        }

        let (bytes, updated) = self
            .execute(address, code, method, params, storage, caller)
            .await?;
        self.commit_storage(address, updated).await?;
        Ok(bytes)
    }

    /// Typed ABI call: look `method` up in the ABI registered at
    /// deploy time, encode `args` (count and types checked against
    /// the declaration), execute, and decode the return blob
    /// against the declared return type (`None` = void method).
    /// Unknown methods and type mismatches are rejected before
    /// execution; a return blob that does not match the declared
    /// type is rejected after it.
    pub async fn call_typed(
        &self,
        address: &str,
        method: &str,
        args: Vec<AbiValue>,
    ) -> Result<Option<AbiValue>, ContractError> {
        self.call_typed_with_caller(address, method, args, None)
            .await
    }

    /// [`Self::call_typed`] with a verified caller identity.
    pub async fn call_typed_with_caller(
        &self,
        address: &str,
        method: &str,
        args: Vec<AbiValue>,
        caller: Option<String>,
    ) -> Result<Option<AbiValue>, ContractError> {
        let _exec_guard = self.exec_lock.lock().await;
        let (code, abi, storage) = self.lookup(address).await?;
        let abi_method = abi
            .method(method)
            .ok_or_else(|| ContractError::Abi(AbiError::UnknownMethod(method.to_string())))?
            .clone();
        let calldata = encode_call(&abi_method, &args)?;
        let (raw, updated) = self
            .execute(address, code, method, calldata, storage, caller)
            .await?;
        // Decode first: a return blob that does not match the
        // declared type fails the call, so its writes roll back
        // with it instead of committing under an error.
        let decoded = decode_return(abi_method.returns, &raw)?;
        self.commit_storage(address, updated).await?;
        Ok(decoded)
    }

    /// JSON variant of [`ContractEngine::call_typed`] for RPC:
    /// arguments are converted per declared type (see
    /// [`AbiValue::from_json`]) and the result is returned as JSON
    /// (`null` for a void method).
    pub async fn call_typed_json(
        &self,
        address: &str,
        method: &str,
        args: &[serde_json::Value],
    ) -> Result<serde_json::Value, ContractError> {
        self.call_typed_json_with_caller(address, method, args, None)
            .await
    }

    /// [`Self::call_typed_json`] with a verified caller identity.
    pub async fn call_typed_json_with_caller(
        &self,
        address: &str,
        method: &str,
        args: &[serde_json::Value],
        caller: Option<String>,
    ) -> Result<serde_json::Value, ContractError> {
        let (_code, abi, _storage) = self.lookup(address).await?;
        let abi_method = abi
            .method(method)
            .ok_or_else(|| ContractError::Abi(AbiError::UnknownMethod(method.to_string())))?;
        if args.len() != abi_method.params.len() {
            return Err(ContractError::Abi(AbiError::ArgCount {
                method: method.to_string(),
                expected: abi_method.params.len(),
                got: args.len(),
            }));
        }
        let mut typed = Vec::with_capacity(args.len());
        for (param, arg) in abi_method.params.iter().zip(args) {
            typed.push(AbiValue::from_json(param.ty, arg).map_err(|e| match e {
                AbiError::TypeMismatch { expected, detail } => {
                    ContractError::Abi(AbiError::TypeMismatch {
                        expected,
                        detail: format!("param {:?}: {detail}", param.name),
                    })
                }
                other => ContractError::Abi(other),
            })?);
        }
        let result = self
            .call_typed_with_caller(address, method, typed, caller)
            .await?;
        Ok(result
            .map(|v| v.to_json())
            .unwrap_or(serde_json::Value::Null))
    }

    /// The ABI registered for a contract, if the contract exists
    /// (empty ABI = legacy zero-parameter contract).
    pub async fn get_abi(&self, address: &str) -> Option<ContractAbi> {
        let state = self.state.read().await;
        state.contracts.get(address).map(|c| c.abi.clone())
    }

    /// Committed storage of a contract (`None` = no such
    /// contract).
    pub async fn get_storage(&self, address: &str) -> Option<ContractStorage> {
        let state = self.state.read().await;
        state.contracts.get(address).map(|c| c.storage.clone())
    }

    pub async fn get_code(&self, address: &str) -> Option<Vec<u8>> {
        let state = self.state.read().await;
        state.contracts.get(address).map(|c| c.code.clone())
    }

    pub async fn contract_count(&self) -> usize {
        self.state.read().await.contracts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assemble a minimal WASM module exporting each `(name, value)`
    /// as a zero-param function returning `value` as i32.
    fn module_returning(exports: &[(&str, i32)]) -> Vec<u8> {
        fn section(id: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![id, payload.len() as u8];
            out.extend_from_slice(payload);
            out
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Type section: one type () -> i32.
        wasm.extend(section(1, &[1, 0x60, 0, 1, 0x7f]));
        // Function section: one function per export, all type 0.
        let mut funcs = vec![exports.len() as u8];
        funcs.extend(std::iter::repeat(0u8).take(exports.len()));
        wasm.extend(section(3, &funcs));
        // Export section.
        let mut export_payload = vec![exports.len() as u8];
        for (i, (name, _)) in exports.iter().enumerate() {
            export_payload.push(name.len() as u8);
            export_payload.extend_from_slice(name.as_bytes());
            export_payload.push(0); // function kind
            export_payload.push(i as u8);
        }
        wasm.extend(section(7, &export_payload));
        // Code section: body = no locals, i32.const value, end.
        let mut code_payload = vec![exports.len() as u8];
        for (_, value) in exports {
            assert!(
                (0..64).contains(value),
                "test helper only encodes small consts"
            );
            code_payload.extend_from_slice(&[4, 0, 0x41, *value as u8, 0x0b]);
        }
        wasm.extend(section(10, &code_payload));
        wasm
    }

    #[tokio::test]
    async fn call_returns_real_execution_result_that_differs_by_code() {
        let engine = ContractEngine::new();
        let seven = engine
            .deploy(module_returning(&[("run", 7)]))
            .await
            .unwrap();
        let forty_two = engine
            .deploy(module_returning(&[("run", 42)]))
            .await
            .unwrap();

        let a = engine.call(&seven, "call", vec![]).await.unwrap();
        let b = engine.call(&forty_two, "run", vec![]).await.unwrap();
        assert_eq!(a, b"ok:7");
        assert_eq!(b, b"ok:42");
        assert_ne!(a, b);
        assert_ne!(a, vec![1, 2, 3, 4], "must not be the old stub bytes");
    }

    #[tokio::test]
    async fn deploy_rejects_non_wasm_and_entrypoint_less_code() {
        let engine = ContractEngine::new();
        assert!(matches!(
            engine.deploy(b"not wasm at all".to_vec()).await,
            Err(ContractError::UnsupportedCode(_))
        ));
        assert!(matches!(
            engine.deploy(vec![]).await,
            Err(ContractError::UnsupportedCode(_))
        ));
        // Valid WASM, but exports no supported entrypoint.
        assert!(matches!(
            engine.deploy(module_returning(&[("helper", 1)])).await,
            Err(ContractError::UnsupportedCode(_))
        ));
        assert_eq!(
            engine.contract_count().await,
            0,
            "rejected code must not be stored"
        );
    }

    #[tokio::test]
    async fn call_rejects_unknown_contract_method_and_params() {
        let engine = ContractEngine::new();
        let addr = engine
            .deploy(module_returning(&[("run", 7)]))
            .await
            .unwrap();

        assert_eq!(
            engine.call("0xContract999", "call", vec![]).await,
            Err(ContractError::NotFound("0xContract999".to_string()))
        );
        assert_eq!(
            engine.call(&addr, "transfer", vec![]).await,
            Err(ContractError::UnknownMethod("transfer".to_string()))
        );
        // No ABI registered at deploy: raw params cannot be
        // interpreted, so they are rejected instead of faked.
        // (With an ABI, the same call accepts encoded calldata —
        // see typed_call_end_to_end_through_wasm_input_imports.)
        assert_eq!(
            engine.call(&addr, "run", vec![1, 2, 3]).await,
            Err(ContractError::UnsupportedParams)
        );
        // Typed call on a contract with no ABI: unknown method.
        assert_eq!(
            engine.call_typed(&addr, "add", vec![]).await,
            Err(ContractError::Abi(AbiError::UnknownMethod(
                "add".to_string()
            )))
        );
    }

    /// Hand-assembled module implementing ABI method
    /// `add(a: u64, b: u64) -> u64`: it imports
    /// `nusa.input_len`/`nusa.input_read`, checks the calldata is
    /// exactly 26 bytes (version + name + count + 2 tagged u64s),
    /// reads it to memory offset 0, loads the u64 payloads at
    /// offsets 9 and 18, and returns `(1024, 10)` pointing at the
    /// encoded return blob `[0x01, 0x01, sum as u64 LE]`.
    fn add_contract_module() -> Vec<u8> {
        fn section(id: u8, payload: &[u8]) -> Vec<u8> {
            let mut out = vec![id, payload.len() as u8];
            out.extend_from_slice(payload);
            out
        }
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        // Types: () -> i32, (i32) -> i32, () -> (i32, i32).
        wasm.extend(section(
            1,
            &[
                3, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 2, 0x7f, 0x7f,
            ],
        ));
        // Imports: nusa.input_len (type 0), nusa.input_read (type 1).
        let mut imports = vec![2];
        imports.extend_from_slice(&[4]);
        imports.extend_from_slice(b"nusa");
        imports.extend_from_slice(&[9]);
        imports.extend_from_slice(b"input_len");
        imports.extend_from_slice(&[0, 0]);
        imports.extend_from_slice(&[4]);
        imports.extend_from_slice(b"nusa");
        imports.extend_from_slice(&[10]);
        imports.extend_from_slice(b"input_read");
        imports.extend_from_slice(&[0, 1]);
        wasm.extend(section(2, &imports));
        // Function section: one function, type 2 (index 2 overall).
        wasm.extend(section(3, &[1, 2]));
        // Memory section: one memory, min 1 page.
        wasm.extend(section(5, &[1, 0, 1]));
        // Exports: memory, run.
        let mut exports = vec![2];
        exports.extend_from_slice(&[6]);
        exports.extend_from_slice(b"memory");
        exports.extend_from_slice(&[2, 0]);
        exports.extend_from_slice(&[3]);
        exports.extend_from_slice(b"run");
        exports.extend_from_slice(&[0, 2]);
        wasm.extend(section(7, &exports));
        // Code section.
        let body: &[u8] = &[
            0, // no locals
            0x10, 0, // call input_len
            0x41, 26,   // i32.const 26
            0x47, // i32.ne
            0x04, 0x40, // if
            0x00, // unreachable
            0x0b, // end if
            0x41, 0, // i32.const 0
            0x10, 1,    // call input_read
            0x1a, // drop
            0x41, 0x80, 0x08, // i32.const 1024
            0x41, 1, // i32.const 1 (format version)
            0x3a, 0, 0, // i32.store8
            0x41, 0x81, 0x08, // i32.const 1025
            0x41, 1, // i32.const 1 (u64 tag)
            0x3a, 0, 0, // i32.store8
            0x41, 0x82, 0x08, // i32.const 1026
            0x41, 9, // i32.const 9
            0x29, 0, 0, // i64.load
            0x41, 18, // i32.const 18
            0x29, 0, 0,    // i64.load
            0x7c, // i64.add
            0x37, 0, 0, // i64.store
            0x41, 0x80, 0x08, // i32.const 1024
            0x41, 10,   // i32.const 10
            0x0b, // end
        ];
        let mut code = vec![1, body.len() as u8];
        code.extend_from_slice(body);
        wasm.extend(section(10, &code));
        wasm
    }

    fn add_abi() -> ContractAbi {
        use crate::core::abi::{AbiParam, AbiType, MethodAbi};
        ContractAbi::new(vec![MethodAbi::new(
            "add",
            vec![
                AbiParam::new("a", AbiType::U64),
                AbiParam::new("b", AbiType::U64),
            ],
            Some(AbiType::U64),
        )])
    }

    #[tokio::test]
    async fn typed_call_end_to_end_through_wasm_input_imports() {
        let engine = ContractEngine::new();
        let addr = engine
            .deploy_with_abi(add_contract_module(), add_abi())
            .await
            .unwrap();

        // Typed values in, typed value out, computed by the WASM.
        assert_eq!(
            engine
                .call_typed(&addr, "add", vec![AbiValue::U64(40), AbiValue::U64(2)])
                .await
                .unwrap(),
            Some(AbiValue::U64(42))
        );
        assert_eq!(
            engine
                .call_typed_json(
                    &addr,
                    "add",
                    &[serde_json::json!(100), serde_json::json!(23)]
                )
                .await
                .unwrap(),
            serde_json::json!(123)
        );
        // Legacy raw path: hex-style calldata params, raw return blob.
        let method = add_abi().methods[0].clone();
        let calldata = encode_call(&method, &[AbiValue::U64(7), AbiValue::U64(8)]).unwrap();
        let raw = engine.call(&addr, "add", calldata.clone()).await.unwrap();
        assert_eq!(
            decode_return(method.returns, &raw).unwrap(),
            Some(AbiValue::U64(15))
        );
        assert_eq!(engine.call(&addr, "call", calldata).await.unwrap(), raw);
        // Garbage params against a registered ABI are rejected
        // before execution, not passed through.
        assert!(matches!(
            engine.call(&addr, "add", vec![1, 2, 3]).await,
            Err(ContractError::Abi(_))
        ));
    }

    #[tokio::test]
    async fn typed_call_rejects_unknown_method_mismatch_and_bad_count() {
        let engine = ContractEngine::new();
        let addr = engine
            .deploy_with_abi(add_contract_module(), add_abi())
            .await
            .unwrap();
        assert_eq!(
            engine
                .call_typed(&addr, "sub", vec![AbiValue::U64(1), AbiValue::U64(2)])
                .await,
            Err(ContractError::Abi(AbiError::UnknownMethod(
                "sub".to_string()
            )))
        );
        assert!(matches!(
            engine
                .call_typed(&addr, "add", vec![AbiValue::Bool(true), AbiValue::U64(2)])
                .await,
            Err(ContractError::Abi(AbiError::TypeMismatch { .. }))
        ));
        assert!(matches!(
            engine
                .call_typed(&addr, "add", vec![AbiValue::U64(1)])
                .await,
            Err(ContractError::Abi(AbiError::ArgCount {
                expected: 2,
                got: 1,
                ..
            }))
        ));
        assert!(matches!(
            engine
                .call_typed_json(
                    &addr,
                    "add",
                    &[serde_json::json!("nope"), serde_json::json!(2)]
                )
                .await,
            Err(ContractError::Abi(AbiError::TypeMismatch { .. }))
        ));
        assert_eq!(
            engine.call_typed("0xContract999", "add", vec![]).await,
            Err(ContractError::NotFound("0xContract999".to_string()))
        );
    }

    #[tokio::test]
    async fn deploy_with_abi_validates_abi_against_module() {
        use crate::core::abi::{AbiType, MethodAbi};
        let engine = ContractEngine::new();
        // Duplicate method names.
        let dup = ContractAbi::new(vec![
            MethodAbi::new("add", vec![], None),
            MethodAbi::new("add", vec![], None),
        ]);
        assert!(matches!(
            engine.deploy_with_abi(add_contract_module(), dup).await,
            Err(ContractError::Abi(AbiError::InvalidAbi(_)))
        ));
        // Declared return value but only _start exported.
        let returning = ContractAbi::new(vec![MethodAbi::new("get", vec![], Some(AbiType::U64))]);
        assert!(matches!(
            engine
                .deploy_with_abi(module_returning(&[("_start", 1)]), returning)
                .await,
            Err(ContractError::Abi(AbiError::InvalidAbi(_)))
        ));
        assert_eq!(engine.contract_count().await, 0);
    }

    #[tokio::test]
    async fn shadowed_entrypoint_is_rejected_not_silently_substituted() {
        let engine = ContractEngine::new();
        let addr = engine
            .deploy(module_returning(&[("nusa_execute", 9), ("run", 7)]))
            .await
            .unwrap();
        // Resolution runs nusa_execute; asking for "run" must not
        // quietly return nusa_execute's result.
        assert_eq!(
            engine.call(&addr, "run", vec![]).await,
            Err(ContractError::ShadowedMethod {
                method: "run".to_string(),
                resolved: "nusa_execute".to_string(),
            })
        );
        assert_eq!(
            engine.call(&addr, "nusa_execute", vec![]).await.unwrap(),
            b"ok:9"
        );
        assert_eq!(engine.call(&addr, "call", vec![]).await.unwrap(), b"ok:9");
    }

    /// Unique temp store path per test (no tempfile dependency in
    /// this crate); caller removes the directory when done.
    fn temp_store(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nusa-contract-registry-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        dir.join("nested").join("contracts.json")
    }

    #[tokio::test]
    async fn deployed_contracts_and_abi_survive_restart_via_file_store() {
        let path = temp_store("restart");
        let (add_addr, legacy_addr) = {
            let engine = ContractEngine::open_store(&path).unwrap();
            assert_eq!(engine.store_path(), Some(path.as_path()));
            let add_addr = engine
                .deploy_with_abi(add_contract_module(), add_abi())
                .await
                .unwrap();
            let legacy_addr = engine
                .deploy(module_returning(&[("run", 7)]))
                .await
                .unwrap();
            assert_eq!(engine.contract_count().await, 2);
            (add_addr, legacy_addr)
            // engine dropped: simulated node restart
        };

        let engine = ContractEngine::open_store(&path).unwrap();
        assert_eq!(engine.contract_count().await, 2);
        // ABI retrievable and identical after restart.
        assert_eq!(engine.get_abi(&add_addr).await, Some(add_abi()));
        assert_eq!(
            engine.get_abi(&legacy_addr).await,
            Some(ContractAbi::default())
        );
        // Typed and legacy calls execute the restored bytecode.
        assert_eq!(
            engine
                .call_typed(&add_addr, "add", vec![AbiValue::U64(40), AbiValue::U64(2)])
                .await
                .unwrap(),
            Some(AbiValue::U64(42))
        );
        assert_eq!(
            engine.call(&legacy_addr, "call", vec![]).await.unwrap(),
            b"ok:7"
        );
        // Address counter survived too: no collision with restored
        // contracts, and the new deploy is itself persisted.
        let third = engine
            .deploy(module_returning(&[("run", 42)]))
            .await
            .unwrap();
        assert_ne!(third, add_addr);
        assert_ne!(third, legacy_addr);
        drop(engine);

        let engine = ContractEngine::open_store(&path).unwrap();
        assert_eq!(engine.contract_count().await, 3);
        assert_eq!(engine.call(&third, "call", vec![]).await.unwrap(), b"ok:42");
        drop(engine);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn corrupted_store_fails_closed_and_is_left_untouched() {
        let path = temp_store("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();

        for garbage in [
            "not json at all",
            "",
            "{\"v\":99,\"next_id\":0,\"contracts\":[]}",
        ] {
            std::fs::write(&path, garbage).unwrap();
            let err = ContractEngine::open_store(&path).err().unwrap();
            assert!(err.contains("corrupted"), "unexpected error: {err}");
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                garbage,
                "corrupted store must not be overwritten/reset"
            );
        }

        // Valid JSON, tampered bytecode (not WASM): re-validation
        // on load must reject it instead of serving the contract.
        let tampered = serde_json::json!({
            "v": 1,
            "next_id": 1,
            "contracts": [{
                "address": "0xContract0",
                "code_hex": hex::encode(b"not wasm"),
                "abi": {"methods": []},
                "storage": {},
            }],
        });
        std::fs::write(&path, tampered.to_string()).unwrap();
        assert!(ContractEngine::open_store(&path).is_err());

        // next_id behind an issued address would allow a future
        // deploy to overwrite that contract: rejected.
        let engine = ContractEngine::new();
        let addr = engine
            .deploy(module_returning(&[("run", 7)]))
            .await
            .unwrap();
        let mut snap = engine.snapshot().await;
        snap["next_id"] = serde_json::json!(0);
        std::fs::write(&path, snap.to_string()).unwrap();
        assert!(ContractEngine::open_store(&path).is_err());
        assert_eq!(addr, "0xContract0");

        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip_and_bad_snapshot_leaves_state() {
        let engine = ContractEngine::new();
        let add_addr = engine
            .deploy_with_abi(add_contract_module(), add_abi())
            .await
            .unwrap();
        let snap = engine.snapshot().await;

        let restored = ContractEngine::new();
        restored.restore(snap.clone()).await.unwrap();
        assert_eq!(restored.contract_count().await, 1);
        assert_eq!(restored.get_abi(&add_addr).await, Some(add_abi()));
        assert_eq!(
            restored
                .call_typed(&add_addr, "add", vec![AbiValue::U64(1), AbiValue::U64(2)])
                .await
                .unwrap(),
            Some(AbiValue::U64(3))
        );
        assert_eq!(restored.snapshot().await, snap);

        // Bad snapshots are rejected without touching live state.
        assert!(restored
            .restore(serde_json::json!({"v": 99}))
            .await
            .is_err());
        let mut dup = snap.clone();
        let entry = dup["contracts"][0].clone();
        dup["contracts"].as_array_mut().unwrap().push(entry);
        assert!(restored.restore(dup).await.is_err());
        assert_eq!(restored.snapshot().await, snap);

        // A restored counter with a gap is honoured: the next
        // deploy must not reuse an existing address.
        let mut gapped = snap;
        gapped["next_id"] = serde_json::json!(10);
        restored.restore(gapped).await.unwrap();
        let addr = restored
            .deploy(module_returning(&[("run", 7)]))
            .await
            .unwrap();
        assert_eq!(addr, "0xContract10");
        assert_eq!(restored.contract_count().await, 2);
    }

    #[tokio::test]
    async fn deploy_rolls_back_when_persisting_fails() {
        let path = temp_store("rollback");
        let engine = ContractEngine::open_store(&path).unwrap();
        let first = engine
            .deploy(module_returning(&[("run", 7)]))
            .await
            .unwrap();

        // Replace the store file with a directory so the atomic
        // rename onto it fails (works even running as root).
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = engine
            .deploy(module_returning(&[("run", 42)]))
            .await
            .unwrap_err();
        assert!(matches!(err, ContractError::Persistence(_)), "got {err:?}");
        assert_eq!(
            engine.contract_count().await,
            1,
            "failed deploy must roll back"
        );

        // Store writable again: the rolled-back id is reused, the
        // first contract is still there, and both persist.
        std::fs::remove_dir(&path).unwrap();
        let second = engine
            .deploy(module_returning(&[("run", 42)]))
            .await
            .unwrap();
        assert_eq!(second, "0xContract1");
        drop(engine);
        let engine = ContractEngine::open_store(&path).unwrap();
        assert_eq!(engine.contract_count().await, 2);
        assert_eq!(engine.call(&first, "call", vec![]).await.unwrap(), b"ok:7");
        drop(engine);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[tokio::test]
    async fn trapping_contract_returns_execution_error() {
        // (module (func (export "run") (result i32) unreachable))
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
        wasm.extend_from_slice(&[3, 2, 1, 0]);
        wasm.extend_from_slice(&[7, 7, 1, 3, b'r', b'u', b'n', 0, 0]);
        // Code section: 1 body of 3 bytes (no locals, unreachable, end).
        wasm.extend_from_slice(&[10, 5, 1, 3, 0, 0x00, 0x0b]);
        let engine = ContractEngine::new();
        let addr = engine.deploy(wasm).await.unwrap();
        assert!(matches!(
            engine.call(&addr, "run", vec![]).await,
            Err(ContractError::Execution(_))
        ));
    }
    #[tokio::test]
    async fn storage_writes_commit_on_success_and_roll_back_on_trap() {
        use crate::vm::wasm::test_support::*;
        let engine = ContractEngine::new();
        let writer = engine.deploy(storage_module(&set_body())).await.unwrap();
        let other = engine
            .deploy(storage_module(&get_byte_body()))
            .await
            .unwrap();
        assert_eq!(engine.call(&writer, "call", vec![]).await.unwrap(), b"ok:0");
        assert_eq!(
            engine
                .get_storage(&writer)
                .await
                .unwrap()
                .get(b"counter".as_slice()),
            Some(&b"abc".to_vec())
        );
        // Isolation: the other contract sees nothing.
        assert_eq!(engine.call(&other, "call", vec![]).await.unwrap(), b"ok:0");
        assert!(engine.get_storage(&other).await.unwrap().is_empty());

        // Trap after set: error, and no write commits.
        let trapper = engine
            .deploy(storage_module(&trap_after_set_body()))
            .await
            .unwrap();
        assert!(matches!(
            engine.call(&trapper, "call", vec![]).await,
            Err(ContractError::Execution(_))
        ));
        assert!(engine.get_storage(&trapper).await.unwrap().is_empty());

        // Storage survives snapshot/restore (v2) exactly.
        let snap = engine.snapshot().await;
        assert_eq!(snap["v"], 2);
        let restored = ContractEngine::new();
        restored.restore(snap.clone()).await.unwrap();
        assert_eq!(
            restored.get_storage(&writer).await,
            engine.get_storage(&writer).await
        );
        assert_eq!(restored.snapshot().await, snap);

        // v1 snapshot (plain-string storage keys) still restores.
        let mut v1 = snap.clone();
        v1["v"] = serde_json::json!(1);
        for entry in v1["contracts"].as_array_mut().unwrap() {
            entry["storage"] = serde_json::json!({});
        }
        v1["contracts"][0]["storage"] = serde_json::json!({"counter": "616263"});
        let restored_v1 = ContractEngine::new();
        restored_v1.restore(v1).await.unwrap();
        assert_eq!(
            restored_v1
                .get_storage(&writer)
                .await
                .unwrap()
                .get(b"counter".as_slice()),
            Some(&b"abc".to_vec())
        );
    }

    #[tokio::test]
    async fn typed_call_return_mismatch_rolls_back_storage() {
        use crate::core::abi::{AbiType, MethodAbi};
        use crate::vm::wasm::test_support::*;
        // Module writes storage and returns i32 0 ("ok:0" bytes),
        // which is not a valid U64 return blob: the typed call
        // fails, so the write must not commit.
        let engine = ContractEngine::new();
        let abi = ContractAbi::new(vec![MethodAbi::new("set", vec![], Some(AbiType::U64))]);
        let addr = engine
            .deploy_with_abi(storage_module(&set_body()), abi)
            .await
            .unwrap();
        assert!(matches!(
            engine.call_typed(&addr, "set", vec![]).await,
            Err(ContractError::Abi(_))
        ));
        assert!(engine.get_storage(&addr).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn storage_survives_file_store_restart_and_persist_failure_rolls_back() {
        use crate::vm::wasm::test_support::*;
        let path = temp_store("storage");
        let engine = ContractEngine::open_store(&path).unwrap();
        let addr = engine.deploy(storage_module(&set_body())).await.unwrap();
        engine.call(&addr, "call", vec![]).await.unwrap();
        drop(engine);

        let engine = ContractEngine::open_store(&path).unwrap();
        assert_eq!(
            engine
                .get_storage(&addr)
                .await
                .unwrap()
                .get(b"counter".as_slice()),
            Some(&b"abc".to_vec()),
            "storage must survive restart via the file store"
        );
        // Break the store, then delete via a second contract is
        // not possible (code fixed) — instead verify a write
        // that cannot persist reports Persistence and rolls back:
        // deploy a fresh writer first while store works.
        let writer2 = engine.deploy(storage_module(&set_body())).await.unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = engine.call(&writer2, "call", vec![]).await.unwrap_err();
        assert!(matches!(err, ContractError::Persistence(_)), "got {err:?}");
        assert!(
            engine.get_storage(&writer2).await.unwrap().is_empty(),
            "unpersistable write must roll back in memory too"
        );
        std::fs::remove_dir(&path).unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
