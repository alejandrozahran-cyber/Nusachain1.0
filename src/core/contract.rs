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
//! Note: this registry is in-memory only (unlike `/v1/wasm/deploy`,
//! which also persists via `WorldState`); contracts do not survive a
//! node restart. That persistence gap is pre-existing and unchanged.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use tokio::sync::RwLock;
use wasmtime::{Config, Engine, Module};

use crate::core::abi::{
    decode_call, decode_return, encode_call, AbiError, AbiValue, ContractAbi,
};
use crate::vm::wasm::{
    validate_contract_imports, WasmVM, DEFAULT_WASM_FUEL, MAX_WASM_BYTECODE_BYTES,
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
    ShadowedMethod { method: String, resolved: String },
    /// No ABI is registered for this contract, so raw params
    /// cannot be interpreted and would be ignored.
    UnsupportedParams,
    /// Typed ABI problem: invalid ABI at deploy, unknown method,
    /// argument count/type mismatch, or malformed calldata/return.
    Abi(AbiError),
    /// Execution trapped / ran out of fuel / bad return shape.
    Execution(String),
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
        }
    }
}

impl std::error::Error for ContractError {}

pub struct Contract {
    pub address: String,
    pub code: Vec<u8>,
    pub storage: HashMap<String, Vec<u8>>,
    /// ABI registered at deploy time; empty = legacy
    /// zero-parameter behaviour.
    pub abi: ContractAbi,
}

pub struct ContractEngine {
    contracts: Arc<RwLock<HashMap<String, Contract>>>,
    engine: Engine,
    fuel_limit: u64,
}

impl Default for ContractEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ContractEngine {
    pub fn new() -> Self {
        Self::with_fuel(DEFAULT_WASM_FUEL)
    }

    pub fn with_fuel(fuel_limit: u64) -> Self {
        // Same engine configuration as WasmVM::new, so bytecode that
        // validates here executes under identical sandbox rules.
        let mut config = Config::new();
        config.consume_fuel(true);
        config.cranelift_nan_canonicalization(true);
        let engine = Engine::new(&config).expect("failed to initialize contract WASM engine");
        ContractEngine {
            contracts: Arc::new(RwLock::new(HashMap::new())),
            engine,
            fuel_limit: if fuel_limit == 0 { DEFAULT_WASM_FUEL } else { fuel_limit },
        }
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
        let mut contracts = self.contracts.write().await;
        let address = format!("0xContract{}", contracts.len());
        contracts.insert(
            address.clone(),
            Contract {
                address: address.clone(),
                code,
                storage: HashMap::new(),
                abi,
            },
        );
        Ok(address)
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
        // Only the nusa.input_* host imports exist; reject other
        // imports at deploy instead of failing every call.
        validate_contract_imports(&module).map_err(ContractError::UnsupportedCode)?;
        let exports: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
        if !ENTRYPOINTS.iter().any(|entry| exports.iter().any(|e| e == entry)) {
            return Err(ContractError::UnsupportedCode(
                "no supported entrypoint exported (expected nusa_execute, run, or _start)"
                    .to_string(),
            ));
        }
        Ok(exports)
    }

    async fn lookup(&self, address: &str) -> Result<(Vec<u8>, ContractAbi), ContractError> {
        let contracts = self.contracts.read().await;
        contracts
            .get(address)
            .map(|c| (c.code.clone(), c.abi.clone()))
            .ok_or_else(|| ContractError::NotFound(address.to_string()))
    }

    async fn execute(
        &self,
        address: &str,
        code: Vec<u8>,
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, ContractError> {
        // WASM execution is CPU-bound; keep it off the async workers
        // (same pattern as the /v1/wasm/execute route).
        let engine = self.engine.clone();
        let address_owned = address.to_string();
        let method_owned = method.to_string();
        let fuel = self.fuel_limit;
        tokio::task::spawn_blocking(move || {
            WasmVM::execute_code_with_fuel(&engine, &address_owned, &code, &method_owned, params, fuel)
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
        let (code, abi) = self.lookup(address).await?;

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
            return self.execute(address, code, &abi_method.name.clone(), params).await;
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

        self.execute(address, code, method, params).await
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
        let (code, abi) = self.lookup(address).await?;
        let abi_method = abi
            .method(method)
            .ok_or_else(|| ContractError::Abi(AbiError::UnknownMethod(method.to_string())))?
            .clone();
        let calldata = encode_call(&abi_method, &args)?;
        let raw = self.execute(address, code, method, calldata).await?;
        Ok(decode_return(abi_method.returns, &raw)?)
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
        let (_code, abi) = self.lookup(address).await?;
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
        let result = self.call_typed(address, method, typed).await?;
        Ok(result.map(|v| v.to_json()).unwrap_or(serde_json::Value::Null))
    }

    /// The ABI registered for a contract, if the contract exists
    /// (empty ABI = legacy zero-parameter contract).
    pub async fn get_abi(&self, address: &str) -> Option<ContractAbi> {
        let contracts = self.contracts.read().await;
        contracts.get(address).map(|c| c.abi.clone())
    }

    pub async fn get_code(&self, address: &str) -> Option<Vec<u8>> {
        let contracts = self.contracts.read().await;
        contracts.get(address).map(|c| c.code.clone())
    }

    pub async fn contract_count(&self) -> usize {
        self.contracts.read().await.len()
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
            assert!((0..64).contains(value), "test helper only encodes small consts");
            code_payload.extend_from_slice(&[4, 0, 0x41, *value as u8, 0x0b]);
        }
        wasm.extend(section(10, &code_payload));
        wasm
    }

    #[tokio::test]
    async fn call_returns_real_execution_result_that_differs_by_code() {
        let engine = ContractEngine::new();
        let seven = engine.deploy(module_returning(&[("run", 7)])).await.unwrap();
        let forty_two = engine.deploy(module_returning(&[("run", 42)])).await.unwrap();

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
        assert_eq!(engine.contract_count().await, 0, "rejected code must not be stored");
    }

    #[tokio::test]
    async fn call_rejects_unknown_contract_method_and_params() {
        let engine = ContractEngine::new();
        let addr = engine.deploy(module_returning(&[("run", 7)])).await.unwrap();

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
            Err(ContractError::Abi(AbiError::UnknownMethod("add".to_string())))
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
            &[3, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 2, 0x7f, 0x7f],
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
            0x41, 26, // i32.const 26
            0x47, // i32.ne
            0x04, 0x40, // if
            0x00, // unreachable
            0x0b, // end if
            0x41, 0, // i32.const 0
            0x10, 1, // call input_read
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
            0x29, 0, 0, // i64.load
            0x7c, // i64.add
            0x37, 0, 0, // i64.store
            0x41, 0x80, 0x08, // i32.const 1024
            0x41, 10, // i32.const 10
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
                .call_typed_json(&addr, "add", &[serde_json::json!(100), serde_json::json!(23)])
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
            Err(ContractError::Abi(AbiError::UnknownMethod("sub".to_string())))
        );
        assert!(matches!(
            engine
                .call_typed(&addr, "add", vec![AbiValue::Bool(true), AbiValue::U64(2)])
                .await,
            Err(ContractError::Abi(AbiError::TypeMismatch { .. }))
        ));
        assert!(matches!(
            engine.call_typed(&addr, "add", vec![AbiValue::U64(1)]).await,
            Err(ContractError::Abi(AbiError::ArgCount { expected: 2, got: 1, .. }))
        ));
        assert!(matches!(
            engine
                .call_typed_json(&addr, "add", &[serde_json::json!("nope"), serde_json::json!(2)])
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
        assert_eq!(engine.call(&addr, "nusa_execute", vec![]).await.unwrap(), b"ok:9");
        assert_eq!(engine.call(&addr, "call", vec![]).await.unwrap(), b"ok:9");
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
}
