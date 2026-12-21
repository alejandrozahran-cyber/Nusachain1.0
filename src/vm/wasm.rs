use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::PrimeField;
use ark_poly::univariate::DensePolynomial;
use ark_poly::{DenseUVPolynomial, Polynomial};
use ark_poly_commit::kzg10::{KZG10, Powers, UniversalParams};
use ark_serialize::CanonicalSerialize;
use ark_std::borrow::Cow;
use ark_std::rand::rngs::StdRng;
use ark_std::rand::SeedableRng;
use wasmtime::{
    Caller, Config, Engine, ExternType, Func, Instance, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, Val, ValType,
};

pub const MAX_WASM_BYTECODE_BYTES: usize = 512 * 1024;
pub const MAX_WASM_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_WASM_FUEL: u64 = 1_000_000;

struct WasmStoreState {
    limits: StoreLimits,
    /// Calldata blob for this execution, exposed to the contract
    /// through the `nusa.input_len` / `nusa.input_read` host
    /// imports (typed ABI calldata, see `core::abi`; empty for
    /// legacy zero-parameter calls).
    input: Vec<u8>,
}

/// Host imports a regular contract may use to receive its calldata:
///   input_len() -> i32    byte length of the calldata blob
///   input_read(ptr) -> i32 copies the blob into the exported
///                          "memory" at ptr; returns bytes written
///                          or -1 if out of bounds / no memory
/// Same shape as the flash-loan `callback_data` imports below.
/// Any other import is rejected before instantiation.
fn input_import_signature(name: &str) -> Option<(Vec<ValType>, Vec<ValType>)> {
    match name {
        "input_len" => Some((vec![], vec![ValType::I32])),
        "input_read" => Some((vec![ValType::I32], vec![ValType::I32])),
        _ => None,
    }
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
        let (params, results) = input_import_signature(import.name()).ok_or_else(|| {
            format!("unsupported contract host import nusa.{}", import.name())
        })?;
        match import.ty() {
            ExternType::Func(ft)
                if ft.params().collect::<Vec<_>>() == params
                    && ft.results().collect::<Vec<_>>() == results => {}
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

pub struct WasmVM {
    engine: Engine,
    instances: HashMap<String, Vec<u8>>,
    commitments: HashMap<String, Vec<u8>>,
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
            gas_limit: if gas_limit == 0 { DEFAULT_WASM_FUEL } else { gas_limit },
        }
    }

    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }

    pub fn deploy_contract(&mut self, code: Vec<u8>) -> String {
        let contract_id = format!("wasm_{}", self.instances.len());
        let commitment = kzg_commitment(&code).unwrap_or_default();
        self.instances.insert(contract_id.clone(), code);
        self.commitments.insert(contract_id.clone(), commitment.clone());
        let commit_preview = if commitment.is_empty() {
            "kzg_unavailable".to_string()
        } else {
            let hex_commit = hex::encode(commitment);
            format!("kzg_{}...", &hex_commit[..hex_commit.len().min(12)])
        };
        println!("📦 WASM contract deployed: {} ({})", contract_id, commit_preview);
        contract_id
    }

    pub fn load_contract(&mut self, contract_id: String, code: Vec<u8>, commitment: Vec<u8>) {
        let commit = if commitment.is_empty() {
            kzg_commitment(&code).unwrap_or_default()
        } else {
            commitment
        };
        self.instances.insert(contract_id.clone(), code);
        self.commitments.insert(contract_id.clone(), commit);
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
    pub fn execute_code_with_fuel(
        engine: &Engine,
        contract_id: &str,
        code: &[u8],
        method: &str,
        params: Vec<u8>,
        fuel_limit: u64,
    ) -> Result<Vec<u8>, String> {
        if code.len() > MAX_WASM_BYTECODE_BYTES {
            return Err(format!(
                "WASM bytecode exceeds maximum size ({} > {} bytes)",
                code.len(),
                MAX_WASM_BYTECODE_BYTES
            ));
        }
        println!("⚡ Executing WASM: {}::{} (fuel={})", contract_id, method, fuel_limit);

        let module = Module::from_binary(engine, code)
            .map_err(|err| format!("wasm module error: {err}"))?;
        validate_contract_imports(&module)?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_WASM_MEMORY_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(10_000)
            .instances(10)
            .build();
        let mut store = Store::new(engine, WasmStoreState { limits, input: params });
        store.limiter(|state| &mut state.limits);
        store
            .add_fuel(fuel_limit)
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
                    let Some(memory) =
                        caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -1;
                    };
                    let mem = memory.data_mut(&mut caller);
                    let ptr = ptr as usize;
                    if ptr.checked_add(data.len()).map_or(true, |end| end > mem.len()) {
                        return -1;
                    }
                    mem[ptr..ptr + data.len()].copy_from_slice(&data);
                    data.len().min(i32::MAX as usize) as i32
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
            return execute_entry(&mut store, &instance, func);
        }

        if let Some(func) = instance.get_func(&mut store, "_start") {
            func.call(&mut store, &[], &mut [])
                .map_err(|err| format!("wasm _start error: {err}"))?;
            return Ok(b"ok".to_vec());
        }

        Err("No entrypoint found (expected nusa_execute, run, or _start)".to_string())
    }

    pub fn execute(&self, contract_id: &str, method: &str, params: Vec<u8>) -> Result<Vec<u8>, String> {
        let code = self
            .instances
            .get(contract_id)
            .ok_or_else(|| "Contract not found".to_string())?;
        Self::execute_code_with_fuel(&self.engine, contract_id, code, method, params, self.gas_limit)
    }

    pub fn get_contract_count(&self) -> usize {
        self.instances.len()
    }

    pub fn get_contract_commitment(&self, contract_id: &str) -> Option<&[u8]> {
        self.commitments.get(contract_id).map(|bytes| bytes.as_slice())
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
        let (params, results) = flash_import_signature(import.name()).ok_or_else(|| {
            format!("unsupported flash-loan host import nusa.{}", import.name())
        })?;
        match import.ty() {
            ExternType::Func(ft)
                if ft.params().collect::<Vec<_>>() == params
                    && ft.results().collect::<Vec<_>>() == results => {}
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
            if ft.params().len() == 0
                && ft.results().collect::<Vec<_>>() == vec![ValType::I32] => {}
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
    if needs_memory
        && !matches!(
            module.get_export("memory"),
            Some(ExternType::Memory(_))
        )
    {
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
        .add_fuel(if fuel_limit == 0 {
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
            |caller: Caller<'_, FlashStoreState>| -> i64 {
                cap_i64(caller.data().host.fee_amount)
            },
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
                let Some(memory) =
                    caller.get_export("memory").and_then(|e| e.into_memory())
                else {
                    return -1;
                };
                let mem = memory.data_mut(&mut caller);
                let ptr = ptr as usize;
                if ptr
                    .checked_add(data.len())
                    .map_or(true, |end| end > mem.len())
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
            |mut caller: Caller<'_, FlashStoreState>,
             ptr: i32,
             len: i32,
             amount: i64|
             -> i32 {
                if amount <= 0 || ptr < 0 || len <= 0 || len as usize > MAX_FLASH_RECIPIENT_BYTES
                {
                    return FLASH_TRANSFER_INVALID;
                }
                let Some(memory) =
                    caller.get_export("memory").and_then(|e| e.into_memory())
                else {
                    return FLASH_TRANSFER_INVALID;
                };
                let recipient_bytes = {
                    let mem = memory.data(&caller);
                    let (ptr, len) = (ptr as usize, len as usize);
                    if ptr.checked_add(len).map_or(true, |end| end > mem.len()) {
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
            |_caller: Caller<'_, FlashStoreState>, _amount: i64| -> i32 {
                FLASH_LOAN_REENTRANT
            },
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
                return Err(format!("Result output exceeds max {} bytes", MAX_WASM_OUTPUT_BYTES));
            }
            if ptr.checked_add(len).map_or(true, |end| end > data.len()) {
                return Err("Result pointer out of bounds".to_string());
            }
            Ok(data[ptr..ptr + len].to_vec())
        }
        _ => Err("Unsupported entrypoint return type".to_string()),
    }
}

struct KzgParams {
    max_degree: usize,
    params: UniversalParams<Bls12_381>,
}

static KZG_PARAMS: OnceLock<Mutex<Option<KzgParams>>> = OnceLock::new();

fn kzg_commitment(data: &[u8]) -> Result<Vec<u8>, String> {
    let polynomial = data_to_polynomial(data);
    let degree = polynomial.degree();
    let supported_degree = degree.max(1);

    let params = get_kzg_params(supported_degree)?;
    let powers = kzg_powers(&params, supported_degree)?;

    let (commitment, _) = KZG10::<Bls12_381, DensePolynomial<Fr>>::commit(
        &powers,
        &polynomial,
        None,
        None,
    )
    .map_err(|err| format!("kzg commit failed: {err}"))?;

    let mut bytes = Vec::new();
    commitment
        .0
        .serialize_compressed(&mut bytes)
        .map_err(|err| format!("kzg serialize failed: {err}"))?;
    Ok(bytes)
}

fn get_kzg_params(required_degree: usize) -> Result<UniversalParams<Bls12_381>, String> {
    let cache = KZG_PARAMS.get_or_init(|| Mutex::new(None));
    let mut guard = cache
        .lock()
        .map_err(|_| "kzg params lock poisoned".to_string())?;

    let needs_refresh = match guard.as_ref() {
        Some(existing) => existing.max_degree < required_degree,
        None => true,
    };

    if needs_refresh {
        let mut rng = StdRng::from_seed([42u8; 32]);
        let params = KZG10::<Bls12_381, DensePolynomial<Fr>>::setup(
            required_degree,
            false,
            &mut rng,
        )
        .map_err(|err| format!("kzg setup failed: {err}"))?;
        *guard = Some(KzgParams {
            max_degree: required_degree,
            params,
        });
    }

    Ok(guard
        .as_ref()
        .expect("kzg params missing after setup")
        .params
        .clone())
}

fn kzg_powers(
    params: &UniversalParams<Bls12_381>,
    supported_degree: usize,
) -> Result<Powers<'_, Bls12_381>, String> {
    if supported_degree >= params.powers_of_g.len() {
        return Err("kzg params too small for degree".to_string());
    }

    let powers_of_g = params.powers_of_g[..=supported_degree].to_vec();
    let powers_of_gamma_g = (0..=supported_degree)
        .map(|i| params.powers_of_gamma_g[&i])
        .collect();

    Ok(Powers {
        powers_of_g: Cow::Owned(powers_of_g),
        powers_of_gamma_g: Cow::Owned(powers_of_gamma_g),
    })
}

fn data_to_polynomial(data: &[u8]) -> DensePolynomial<Fr> {
    if data.is_empty() {
        return DensePolynomial::from_coefficients_vec(vec![Fr::from(0u64), Fr::from(0u64)]);
    }

    const CHUNK_SIZE: usize = 32;
    let mut coeffs = Vec::with_capacity((data.len() + CHUNK_SIZE - 1) / CHUNK_SIZE);

    for chunk in data.chunks(CHUNK_SIZE) {
        let coeff = Fr::from_le_bytes_mod_order(chunk);
        coeffs.push(coeff);
    }

    if coeffs.len() < 2 {
        coeffs.push(Fr::from(0u64));
    }

    DensePolynomial::from_coefficients_vec(coeffs)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
            0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
        ];
        let cid = vm.deploy_contract(inf_loop_wasm);
        let err = vm.execute(&cid, "run", vec![]).unwrap_err();
        assert!(err.contains("wasm call error"), "expected fuel trap, got: {}", err);

        // Oversized bytecode rejected cleanly.
        let oversized = vec![0x00u8; MAX_WASM_BYTECODE_BYTES + 1];
        let size_err = WasmVM::execute_code_with_fuel(&vm.engine, "oversized", &oversized, "run", vec![], 1_000).unwrap_err();
        assert!(size_err.contains("exceeds maximum size"));
    }
}
