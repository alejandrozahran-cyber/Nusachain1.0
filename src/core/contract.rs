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
//! - The current WASM ABI is zero-parameter entrypoints
//!   (`nusa_execute`, else `run`, else `_start` — that resolution
//!   order lives in `src/vm/wasm.rs`). Non-empty `params` are
//!   therefore rejected with [`ContractError::UnsupportedParams`]
//!   rather than silently ignored, and a `method` naming an
//!   entrypoint that resolution would shadow (e.g. `run` when
//!   `nusa_execute` is also exported) is rejected instead of
//!   quietly running a different function. `method = "call"` means
//!   "default entrypoint resolution".
//!
//! Note: this registry is in-memory only (unlike `/v1/wasm/deploy`,
//! which also persists via `WorldState`); contracts do not survive a
//! node restart. That persistence gap is pre-existing and unchanged.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use tokio::sync::RwLock;
use wasmtime::{Config, Engine, Module};

use crate::vm::wasm::{WasmVM, DEFAULT_WASM_FUEL, MAX_WASM_BYTECODE_BYTES};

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
    /// The WASM ABI takes zero parameters; params would be ignored.
    UnsupportedParams,
    /// Execution trapped / ran out of fuel / bad return shape.
    Execution(String),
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
                "params are not supported by the current zero-parameter WASM entrypoint ABI"
            ),
            ContractError::Execution(msg) => write!(f, "contract execution failed: {msg}"),
        }
    }
}

impl std::error::Error for ContractError {}

pub struct Contract {
    pub address: String,
    pub code: Vec<u8>,
    pub storage: HashMap<String, Vec<u8>>,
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
    pub async fn deploy(&self, code: Vec<u8>) -> Result<String, ContractError> {
        self.validate(&code)?;
        let mut contracts = self.contracts.write().await;
        let address = format!("0xContract{}", contracts.len());
        contracts.insert(
            address.clone(),
            Contract {
                address: address.clone(),
                code,
                storage: HashMap::new(),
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
        let exports: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
        if !ENTRYPOINTS.iter().any(|entry| exports.iter().any(|e| e == entry)) {
            return Err(ContractError::UnsupportedCode(
                "no supported entrypoint exported (expected nusa_execute, run, or _start)"
                    .to_string(),
            ));
        }
        Ok(exports)
    }

    /// Execute the contract at `address` in the sandboxed WASM VM
    /// and return its actual return bytes.
    pub async fn call(
        &self,
        address: &str,
        method: &str,
        params: Vec<u8>,
    ) -> Result<Vec<u8>, ContractError> {
        if !params.is_empty() {
            return Err(ContractError::UnsupportedParams);
        }
        let code = {
            let contracts = self.contracts.read().await;
            contracts
                .get(address)
                .map(|c| c.code.clone())
                .ok_or_else(|| ContractError::NotFound(address.to_string()))?
        };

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
        // Params would be silently ignored by the zero-param ABI;
        // they are rejected instead of faked.
        assert_eq!(
            engine.call(&addr, "run", vec![1, 2, 3]).await,
            Err(ContractError::UnsupportedParams)
        );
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
