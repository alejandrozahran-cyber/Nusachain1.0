//! ZaraX L2 VM - Deterministic WebAssembly Runtime & State Helpers

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use lru::LruCache;
use serde::{Deserialize, Serialize};
use wasmtime::{
    Config, Engine, Func, Instance, Module, Store, StoreLimits, StoreLimitsBuilder, Val,
};

/// Default per-transaction execution fuel budget to prevent infinite loops.
pub const DEFAULT_FUEL_LIMIT: u64 = 1_000_000;
/// Default LRU capacity of compiled Wasmtime modules keyed by BLAKE3 bytecode hash.
pub const DEFAULT_MODULE_CACHE_CAPACITY: usize = 256;
/// Maximum linear memory a single L2 WASM execution may allocate (16 MiB).
pub const MAX_L2_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted WASM module bytecode size (512 KiB).
pub const MAX_L2_BYTECODE_BYTES: usize = 512 * 1024;
/// Maximum string output returned from a WASM entrypoint (64 KiB).
pub const MAX_L2_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum KV storage mutations extracted per WASM execution.
pub const MAX_L2_STORAGE_WRITES: usize = 1_024;

struct StoreState {
    limits: StoreLimits,
}

/// Isolated deterministic Layer-2 state for a single rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct L2State {
    pub balances: BTreeMap<String, u128>,
    pub storage: BTreeMap<String, String>,
}

/// Snapshot representation of [`L2State`] with string-encoded `u128` balances
/// so `serde_json::Value` round-trips cleanly even for balances above `u64::MAX`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct L2StateSnapshot {
    #[serde(default)]
    pub balances: BTreeMap<String, String>,
    #[serde(default)]
    pub storage: BTreeMap<String, String>,
}

impl L2State {
    pub fn to_snapshot(&self) -> L2StateSnapshot {
        L2StateSnapshot {
            balances: self
                .balances
                .iter()
                .map(|(addr, amt)| (addr.clone(), amt.to_string()))
                .collect(),
            storage: self.storage.clone(),
        }
    }

    pub fn from_snapshot(snap: &L2StateSnapshot) -> Result<Self, String> {
        let mut balances = BTreeMap::new();
        for (addr, raw_amt) in &snap.balances {
            let parsed = raw_amt
                .parse::<u128>()
                .map_err(|_| format!("Invalid L2 balance for {}", addr))?;
            if parsed > 0 {
                balances.insert(addr.clone(), parsed);
            }
        }
        Ok(Self {
            balances,
            storage: snap.storage.clone(),
        })
    }
}

/// Result of executing a single WASM payload with fuel metering.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WasmExecutionResult {
    pub output: String,
    pub fuel_consumed: u64,
    pub storage_writes: BTreeMap<String, String>,
}

/// Returns `true` when `data` begins with the standard WASM binary magic header (`\0asm`).
pub fn is_wasm_bytecode(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"\0asm"
}

/// Deterministic WebAssembly runtime for ZRAX Layer-2 rollups.
pub struct NusaVM {
    engine: Engine,
    default_fuel: u64,
    module_cache: Mutex<LruCache<[u8; 32], Module>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
}

impl Default for NusaVM {
    fn default() -> Self {
        Self::new()
    }
}

impl NusaVM {
    pub fn new() -> Self {
        Self::with_fuel_limit(DEFAULT_FUEL_LIMIT)
    }

    pub fn with_fuel_limit(fuel_limit: u64) -> Self {
        Self::with_fuel_limit_and_cache(fuel_limit, DEFAULT_MODULE_CACHE_CAPACITY)
    }

    pub fn with_fuel_limit_and_cache(fuel_limit: u64, cache_capacity: usize) -> Self {
        let mut config = Config::new();
        config.consume_fuel(true);
        // Canonicalize NaN payloads across CPU architectures for consensus determinism.
        config.cranelift_nan_canonicalization(true);
        let engine =
            Engine::new(&config).expect("failed to initialize wasmtime engine with fuel metering");
        let cap = NonZeroUsize::new(cache_capacity.max(1)).expect("non-zero cache capacity");
        Self {
            engine,
            default_fuel: fuel_limit,
            module_cache: Mutex::new(LruCache::new(cap)),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
        }
    }

    pub fn default_fuel(&self) -> u64 {
        self.default_fuel
    }

    /// Returns `(hits, misses, current_entries)` for the compiled WASM module cache.
    pub fn cache_stats(&self) -> (u64, u64, usize) {
        let len = self.module_cache.lock().unwrap().len();
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
            len,
        )
    }

    fn get_or_compile_module(&self, wasm_bytes: &[u8]) -> Result<Module, String> {
        let key: [u8; 32] = *blake3::hash(wasm_bytes).as_bytes();
        {
            let mut cache = self.module_cache.lock().unwrap();
            if let Some(module) = cache.get(&key) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(module.clone());
            }
        }
        let compiled = Module::from_binary(&self.engine, wasm_bytes)
            .map_err(|e| format!("wasm module error: {e}"))?;
        let mut cache = self.module_cache.lock().unwrap();
        // Check again in case another thread compiled the same bytecode concurrently.
        if let Some(existing) = cache.get(&key) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(existing.clone());
        }
        cache.put(key, compiled.clone());
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        Ok(compiled)
    }

    /// Execute a WASM binary using the runtime's default fuel budget.
    pub fn execute(&self, wasm_bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
        self.execute_with_fuel(wasm_bytes, self.default_fuel)
            .map(|res| res.output)
            .map_err(|err| err.into())
    }

    /// Execute a WASM binary with an explicit fuel budget for deterministic metering.
    pub fn execute_with_fuel(
        &self,
        wasm_bytes: &[u8],
        fuel_limit: u64,
    ) -> Result<WasmExecutionResult, String> {
        if wasm_bytes.len() > MAX_L2_BYTECODE_BYTES {
            return Err(format!(
                "WASM bytecode exceeds maximum size ({} > {} bytes)",
                wasm_bytes.len(),
                MAX_L2_BYTECODE_BYTES
            ));
        }
        if !is_wasm_bytecode(wasm_bytes) {
            return Err("Invalid WASM bytecode: missing magic header".to_string());
        }

        let module = self.get_or_compile_module(wasm_bytes)?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_L2_MEMORY_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(10_000)
            .instances(10)
            .build();
        let mut store = Store::new(&self.engine, StoreState { limits });
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(fuel_limit)
            .map_err(|e| format!("wasm fuel setup error: {e}"))?;

        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|e| format!("wasm instantiate error: {e}"))?;

        let output = if let Some(func) = instance
            .get_func(&mut store, "nusa_execute")
            .or_else(|| instance.get_func(&mut store, "run"))
        {
            execute_entry(&mut store, &instance, func)?
        } else if let Some(func) = instance.get_func(&mut store, "_start") {
            let ty = func.ty(&store);
            if ty.params().len() != 0 || ty.results().len() != 0 {
                return Err("_start entrypoint must have signature () -> ()".to_string());
            }
            func.call(&mut store, &[], &mut [])
                .map_err(|e| format!("wasm execution failed: {e}"))?;
            "ok".to_string()
        } else {
            return Err("No entrypoint found (expected nusa_execute, run, or _start)".to_string());
        };

        let remaining_fuel = store
            .get_fuel()
            .map_err(|e| format!("wasm fuel read error: {e}"))?;
        let fuel_consumed = fuel_limit
            .checked_sub(remaining_fuel)
            .ok_or_else(|| "wasm remaining fuel exceeded the initial budget".to_string())?;
        let storage_writes = extract_storage_writes(&output);

        Ok(WasmExecutionResult {
            output,
            fuel_consumed,
            storage_writes,
        })
    }
}

fn execute_entry(
    store: &mut Store<StoreState>,
    instance: &Instance,
    func: Func,
) -> Result<String, String> {
    let ty = func.ty(&*store);
    if ty.params().len() != 0 {
        return Err("Entrypoint must take zero params".to_string());
    }

    let mut results = vec![Val::I32(0); ty.results().len()];
    func.call(&mut *store, &[], &mut results)
        .map_err(|e| format!("wasm execution failed: {e}"))?;

    match results.as_slice() {
        [] => Ok("ok".to_string()),
        [Val::I32(code)] => Ok(format!("ok:{code}")),
        [Val::I64(code)] => Ok(format!("ok:{code}")),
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
            if len > MAX_L2_OUTPUT_BYTES {
                return Err(format!(
                    "Output exceeds maximum {} bytes",
                    MAX_L2_OUTPUT_BYTES
                ));
            }
            if ptr.checked_add(len).is_none_or(|end| end > data.len()) {
                return Err("Result pointer out of bounds".to_string());
            }
            let bytes = &data[ptr..ptr + len];
            Ok(String::from_utf8_lossy(bytes).to_string())
        }
        _ => Err("Unsupported entrypoint return type".to_string()),
    }
}

fn extract_storage_writes(output: &str) -> BTreeMap<String, String> {
    let mut writes = BTreeMap::new();
    let trimmed = output.trim();

    if let Some(rest) = trimmed.strip_prefix("kv:") {
        if let Some((key, value)) = rest.split_once('=') {
            let key = key.trim();
            if !key.is_empty() {
                writes.insert(key.to_string(), value.trim().to_string());
            }
        }
        return writes;
    }

    if trimmed.starts_with('{') {
        if let Ok(serde_json::Value::Object(root)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if let Some(serde_json::Value::Object(kv)) = root.get("kv") {
                for (key, value) in kv {
                    if key.is_empty() || writes.len() >= MAX_L2_STORAGE_WRITES {
                        continue;
                    }
                    let rendered = match value {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    writes.insert(key.clone(), rendered);
                }
            }
        }
    }

    writes
}

/// Apply one transaction to an exclusively owned speculative L2 state.
/// This is the shared existing transition used by the L1 adjudicator and
/// the offline replay worker. On any error the caller must discard the
/// working state; it must never publish a partially updated state.
pub fn execute_l2_transaction(
    vm: &NusaVM,
    working: &mut L2State,
    tx_hash: &str,
    from: &str,
    to: &str,
    value: u128,
    data: &[u8],
) -> Result<(String, u64), String> {
    if value > 0 {
        let from_bal = working.balances.get(from).copied().unwrap_or(0);
        if value > from_bal {
            return Err(format!(
                "Insufficient L2 balance in batch for {}: has {}, needs {}",
                from, from_bal, value
            ));
        }
        let remaining = from_bal - value;
        if remaining == 0 {
            working.balances.remove(from);
        } else {
            working.balances.insert(from.to_string(), remaining);
        }
        let to_bal = working.balances.get(to).copied().unwrap_or(0);
        let updated_to = to_bal
            .checked_add(value)
            .ok_or("Recipient L2 balance overflow")?;
        working.balances.insert(to.to_string(), updated_to);
    }
    if is_wasm_bytecode(data) {
        let exec = vm.execute_with_fuel(data, DEFAULT_FUEL_LIMIT)?;
        for (k, v) in exec.storage_writes {
            working
                .storage
                .insert(format!("ns:{}:{}:{}", to, from, k), v);
        }
        working
            .storage
            .insert(format!("tx:{}:output", tx_hash), exec.output.clone());
        Ok((exec.output, exec.fuel_consumed))
    } else if !data.is_empty() {
        let data_hash = blake3::hash(data).to_hex().to_string();
        let out = format!("data:{}", data_hash);
        working
            .storage
            .insert(format!("tx:{}:data", tx_hash), data_hash);
        Ok((out, 0))
    } else {
        Ok((format!("transfer:{}", value), 0))
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Deterministically compute the post-batch BLAKE3 state root over the previous
/// root, sorted L2 account balances, sorted KV storage, and ordered batch tx outputs.
pub fn compute_state_root(
    prev_state_root: &str,
    state: &L2State,
    tx_outputs: &[(String, String)],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"nusa-l2-state-root:v1");
    update_len_prefixed(&mut hasher, prev_state_root.as_bytes());

    hasher.update(&(state.balances.len() as u64).to_be_bytes());
    for (addr, amount) in &state.balances {
        update_len_prefixed(&mut hasher, addr.as_bytes());
        hasher.update(&amount.to_be_bytes());
    }

    hasher.update(&(state.storage.len() as u64).to_be_bytes());
    for (key, value) in &state.storage {
        update_len_prefixed(&mut hasher, key.as_bytes());
        update_len_prefixed(&mut hasher, value.as_bytes());
    }

    hasher.update(&(tx_outputs.len() as u64).to_be_bytes());
    for (tx_hash, output) in tx_outputs {
        update_len_prefixed(&mut hasher, tx_hash.as_bytes());
        update_len_prefixed(&mut hasher, output.as_bytes());
    }

    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const WASM_RETURN_42: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type section: () -> i32
        0x03, 0x02, 0x01, 0x00, // function section
        0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run"
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b, // code: i32.const 42; end
    ];

    const WASM_INFINITE_LOOP: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
        0x03, 0x02, 0x01, 0x00, // function section
        0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run"
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b, // loop { br 0 }
    ];

    #[test]
    fn test_vm_creation() {
        let vm = NusaVM::new();
        assert_eq!(vm.default_fuel(), DEFAULT_FUEL_LIMIT);
    }

    #[test]
    fn test_execute_wasm_with_fuel() {
        let vm = NusaVM::new();
        let res = vm.execute_with_fuel(WASM_RETURN_42, 10_000).unwrap();
        assert_eq!(res.output, "ok:42");
        assert!(res.fuel_consumed > 0);
        assert!(res.storage_writes.is_empty());
    }

    #[test]
    fn test_infinite_loop_traps_out_of_fuel() {
        let vm = NusaVM::new();
        let err = vm.execute_with_fuel(WASM_INFINITE_LOOP, 100).unwrap_err();
        assert!(
            err.contains("wasm execution failed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_compute_state_root_is_deterministic() {
        let mut state = L2State::default();
        state.balances.insert("alice".to_string(), 500);
        state.storage.insert("counter".to_string(), "1".to_string());
        let outputs = vec![("tx_1".to_string(), "ok:42".to_string())];

        let root_a = compute_state_root("genesis_root", &state, &outputs);
        let root_b = compute_state_root("genesis_root", &state, &outputs);
        assert_eq!(root_a.len(), 64);
        assert_eq!(root_a, root_b);

        let mut modified = state.clone();
        modified.balances.insert("alice".to_string(), 501);
        assert_ne!(
            root_a,
            compute_state_root("genesis_root", &modified, &outputs)
        );

        let mut modified_storage = state.clone();
        modified_storage
            .storage
            .insert("counter".to_string(), "2".to_string());
        assert_ne!(
            root_a,
            compute_state_root("genesis_root", &modified_storage, &outputs)
        );

        assert_ne!(root_a, compute_state_root("other_root", &state, &outputs));
    }

    #[test]
    fn test_storage_writes_extraction_and_snapshot_roundtrip() {
        let kv_plain = extract_storage_writes("kv:owner=alice");
        assert_eq!(kv_plain.get("owner").map(String::as_str), Some("alice"));

        let kv_json = extract_storage_writes(r#"{"kv":{"score":"100","active":true}}"#);
        assert_eq!(kv_json.get("score").map(String::as_str), Some("100"));
        assert_eq!(kv_json.get("active").map(String::as_str), Some("true"));

        let mut state = L2State::default();
        state.balances.insert("alice".to_string(), u128::MAX);
        state.storage.insert("k".to_string(), "v".to_string());
        let snap = state.to_snapshot();
        let restored = L2State::from_snapshot(&snap).unwrap();
        assert_eq!(state, restored);
    }

    #[test]
    fn c3_15_memory_limit_and_bytecode_caps_enforced() {
        let vm = NusaVM::new();

        // Oversized bytecode rejected before module compilation.
        let mut too_big = b"\0asm\x01\x00\x00\x00".to_vec();
        too_big.resize(MAX_L2_BYTECODE_BYTES + 1, 0);
        assert!(vm.execute_with_fuel(&too_big, 10_000).is_err());

        // WASM requesting 300 initial pages (19.2 MiB > 16 MiB cap) fails instantiation.
        // Memory section: 1 memory, flag 0x00 (min only), LEB128(300) = 0xac 0x02.
        let excessive_mem: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type () -> ()
            0x03, 0x02, 0x01, 0x00, // func 0
            0x05, 0x04, 0x01, 0x00, 0xac, 0x02, // memory min=300 pages
            0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run"
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // empty func
        ];
        assert!(vm.execute_with_fuel(excessive_mem, 10_000).is_err());
    }

    #[test]
    fn wasm_module_cache_hits_and_lru_eviction() {
        let vm = NusaVM::new();
        let baseline = vm.execute_with_fuel(WASM_RETURN_42, 10_000).unwrap();
        for _ in 0..9 {
            let res = vm.execute_with_fuel(WASM_RETURN_42, 10_000).unwrap();
            assert_eq!(res.output, baseline.output);
            assert_eq!(res.fuel_consumed, baseline.fuel_consumed);
        }
        let (hits, misses, len) = vm.cache_stats();
        assert_eq!(misses, 1);
        assert_eq!(hits, 9);
        assert_eq!(len, 1);

        // Bounded capacity=2 evicts LRU when 3 distinct modules execute.
        let bounded = NusaVM::with_fuel_limit_and_cache(DEFAULT_FUEL_LIMIT, 2);
        let mk_const = |val: u8| -> Vec<u8> {
            vec![
                0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01,
                0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
                0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, val, 0x0b,
            ]
        };
        let m1 = mk_const(10);
        let m2 = mk_const(20);
        let m3 = mk_const(30);
        assert_eq!(
            bounded.execute_with_fuel(&m1, 10_000).unwrap().output,
            "ok:10"
        );
        assert_eq!(
            bounded.execute_with_fuel(&m2, 10_000).unwrap().output,
            "ok:20"
        );
        // Touch m1 so m2 is LRU.
        assert_eq!(
            bounded.execute_with_fuel(&m1, 10_000).unwrap().output,
            "ok:10"
        );
        // Inserting m3 evicts m2; capacity remains 2.
        assert_eq!(
            bounded.execute_with_fuel(&m3, 10_000).unwrap().output,
            "ok:30"
        );
        let (b_hits, b_misses, b_len) = bounded.cache_stats();
        assert_eq!(b_len, 2);
        assert_eq!(b_misses, 3);
        assert_eq!(b_hits, 1);
    }
}
