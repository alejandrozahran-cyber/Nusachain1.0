use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::state::WorldState;
use crate::vm::wasm::{WasmVM, MAX_WASM_BYTECODE_BYTES, MAX_WASM_PARAMS_BYTES};

/// `module_state` key holding this route's registry snapshot
/// (bytecode + commitment + per-contract host storage).
pub const WASM_RPC_REGISTRY_KEY: &str = crate::core::state::WASM_RPC_REGISTRY_STATE_KEY;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    pub code: String, // Base64 or hex encoded WASM bytecode
    #[serde(default)]
    pub fee: Option<String>,
    #[serde(default)]
    pub deployer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteRequest {
    pub contract_id: String,
    pub method: String,
    pub params: Option<String>, // Base64 or hex encoded params
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallRequest {
    pub contract_id: String,
    pub method: String,
    pub params: Option<String>,
}

#[derive(Clone)]
pub struct WasmRpc {
    vm: Arc<RwLock<WasmVM>>,
    /// When set, the registry (bytecode + host storage) is
    /// persisted to `module_state` after every deploy and every
    /// storage-changing execute, and restored at boot via
    /// `load_persisted`. `None` = in-memory only (tests).
    state: Option<Arc<WorldState>>,
}

impl WasmRpc {
    pub fn new(gas_limit: u64) -> Self {
        WasmRpc {
            vm: Arc::new(RwLock::new(WasmVM::new(gas_limit))),
            state: None,
        }
    }

    pub fn with_state(gas_limit: u64, state: Arc<WorldState>) -> Self {
        WasmRpc {
            vm: Arc::new(RwLock::new(WasmVM::new(gas_limit))),
            state: Some(state),
        }
    }

    /// Restore the persisted registry, if any. Fail-closed: a
    /// malformed snapshot is an error and changes nothing, so
    /// the node never serves (and then overwrites) empty state
    /// over real contracts/storage.
    pub async fn load_persisted(&self) -> Result<usize, String> {
        let Some(state) = &self.state else {
            return Ok(0);
        };
        // Batch 81: per-contract rows (legacy blob still loads).
        let Some(value) =
            crate::core::module_rows::load_module_snapshot(state, WASM_RPC_REGISTRY_KEY).await?
        else {
            return Ok(0);
        };
        let mut vm = self.vm.write().await;
        vm.restore_registry(&value)
            .map_err(|e| format!("restore {WASM_RPC_REGISTRY_KEY} failed: {e}"))?;
        Ok(vm.get_contract_count())
    }

    /// Persist the registry snapshot. Caller holds the vm write
    /// lock so concurrent deploys/executes cannot persist out
    /// of order.
    async fn persist_locked(&self, vm: &WasmVM) -> Result<(), String> {
        match &self.state {
            Some(state) => crate::core::module_rows::save_module_snapshot(
                state,
                WASM_RPC_REGISTRY_KEY,
                &vm.registry_snapshot(),
            )
            .await
            .map(|_| ()),
            None => Ok(()),
        }
    }

    /// Decode + validate a deploy payload (hex or base64, size
    /// cap, magic) without mutating anything. Shared by the
    /// deploy itself and the route's pre-fee duplicate check, so
    /// an invalid payload is rejected before any fee is charged
    /// and a duplicate is never charged twice.
    pub fn decode_deploy_code(code_hex: &str) -> Result<Vec<u8>, String> {
        let code = hex::decode(code_hex).or_else(|_| {
            base64::decode(code_hex)
                .map_err(|_| "Invalid code encoding (expected hex or base64)".to_string())
        })?;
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
        Ok(code)
    }

    /// `(contract_id, already_deployed)` for a payload, without
    /// mutating. The id is content-derived (batch 19), so this
    /// is identical on every replica. Batch 23: this is full
    /// validation (compile + import allowlist + collision), run
    /// before any deploy fee is charged.
    pub async fn deploy_preview(&self, code_hex: &str) -> Result<(String, bool), String> {
        let code = Self::decode_deploy_code(code_hex)?;
        let vm = self.vm.read().await;
        vm.preview_deploy(&code)
    }

    /// Current registry snapshot (rollback restore hook / tests).
    pub async fn registry_snapshot(&self) -> serde_json::Value {
        self.vm.read().await.registry_snapshot()
    }

    /// Replace the in-memory registry from a snapshot value
    /// WITHOUT persisting (speculative-execution rollback: the
    /// DB row already holds / will roll back to this state).
    pub async fn restore_from_snapshot(&self, v: &serde_json::Value) -> Result<(), String> {
        self.vm.write().await.restore_registry(v)
    }

    /// Deploy a new WASM contract. Batch 19: replicated module
    /// op (`wasm/deploy`); deterministic content id, duplicate
    /// deploy idempotent (`already_deployed: true`, storage and
    /// registry untouched).
    pub async fn deploy_contract(&self, code_hex: String) -> Result<serde_json::Value, String> {
        let code = Self::decode_deploy_code(&code_hex)?;
        let mut vm = self.vm.write().await;
        // Batch 23: never store bytecode that does not compile /
        // import only nusa.* (execute would reject it anyway).
        vm.preview_deploy(&code)?;
        let (contract_id, already_deployed) = vm.deploy_contract_checked(code)?;
        if !already_deployed {
            if let Err(e) = self.persist_locked(&vm).await {
                vm.remove_contract(&contract_id);
                return Err(format!("failed to persist WASM contract deploy: {e}"));
            }
        }

        let commitment = vm
            .get_contract_commitment(&contract_id)
            .map(hex::encode)
            .unwrap_or_else(|| "none".to_string());

        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "commitment": commitment,
            "already_deployed": already_deployed,
            "message": if already_deployed {
                "WASM contract already deployed (idempotent)"
            } else {
                "WASM contract deployed successfully"
            }
        }))
    }

    /// Decode execute/call params strictly (batch 53): invalid
    /// hex/base64 is an error, never silently empty params (the
    /// old `unwrap_or_default` executed the contract with empty
    /// calldata on a typo), and the blob is size-capped.
    pub fn decode_params(params: Option<String>) -> Result<Vec<u8>, String> {
        let Some(p) = params else { return Ok(vec![]) };
        let trimmed = p.trim();
        if trimmed.is_empty() {
            return Ok(vec![]);
        }
        // An explicit 0x prefix means hex, full stop: "0xzz" must
        // not fall through to base64 (where "zz" is valid) and
        // execute with unintended calldata.
        let bytes = if let Some(hex_part) = trimmed.strip_prefix("0x") {
            hex::decode(hex_part).map_err(|_| "Invalid params hex".to_string())?
        } else {
            hex::decode(trimmed)
                .or_else(|_| base64::decode(trimmed))
                .map_err(|_| "Invalid params encoding (expected hex or base64)".to_string())?
        };
        if bytes.len() > MAX_WASM_PARAMS_BYTES {
            return Err(format!(
                "WASM params exceed maximum size ({} > {} bytes)",
                bytes.len(),
                MAX_WASM_PARAMS_BYTES
            ));
        }
        Ok(bytes)
    }

    /// Execute a WASM contract method (state-changing)
    pub async fn execute_contract(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
    ) -> Result<serde_json::Value, String> {
        self.execute_contract_with_caller(contract_id, method, params, None)
            .await
    }

    /// [`Self::execute_contract`] with the verified signer
    /// threaded to the contract as `nusa.caller_*` (batch 53).
    pub async fn execute_contract_with_caller(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
        caller: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let params_bytes = Self::decode_params(params)?;

        // Hold the write lock across execution + commit +
        // persist: storage writes are atomic w.r.t. other
        // executes/deploys, and a persistence failure rolls the
        // in-memory commit back instead of reporting a durable
        // write that would vanish on restart. Fuel-bounded, so
        // the lock is never held unboundedly.
        let mut vm = self.vm.write().await;
        let (engine, code) = vm.get_contract_code_and_engine(&contract_id)?;
        let gas_limit = vm.gas_limit();
        let previous = vm.get_contract_storage(&contract_id).unwrap_or_default();
        let working = previous.clone();
        let cid_exec = contract_id.clone();
        let method_exec = method.clone();
        let (result, updated) = tokio::task::spawn_blocking(move || {
            WasmVM::execute_code_with_storage_caller(
                &engine,
                &cid_exec,
                &code,
                &method_exec,
                params_bytes,
                gas_limit,
                working,
                caller.as_deref(),
            )
        })
        .await
        .map_err(|e| format!("wasm execution task failed: {e}"))??;
        if updated != previous {
            vm.commit_storage(&contract_id, updated)?;
            if let Err(e) = self.persist_locked(&vm).await {
                let _ = vm.commit_storage(&contract_id, previous);
                return Err(format!("failed to persist WASM contract storage: {e}"));
            }
        }

        // Try to interpret result as string, otherwise return hex
        let result_str = String::from_utf8(result.clone()).unwrap_or_else(|_| hex::encode(&result));

        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "method": method,
            "result": result_str,
            "result_hex": hex::encode(&result),
        }))
    }

    /// Call a WASM contract method (read-only, no state change).
    /// Runs against committed storage but discards any writes —
    /// previously this silently executed statefully.
    pub async fn call_contract(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
    ) -> Result<serde_json::Value, String> {
        self.call_contract_with_caller(contract_id, method, params, None)
            .await
    }

    /// [`Self::call_contract`] with a verified caller identity.
    pub async fn call_contract_with_caller(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
        caller: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let params_bytes = Self::decode_params(params)?;
        let (engine, code, gas_limit, storage) = {
            let vm = self.vm.read().await;
            let (engine, code) = vm.get_contract_code_and_engine(&contract_id)?;
            let storage = vm.get_contract_storage(&contract_id).unwrap_or_default();
            (engine, code, vm.gas_limit(), storage)
        };
        let cid_exec = contract_id.clone();
        let method_exec = method.clone();
        let (result, _discarded) = tokio::task::spawn_blocking(move || {
            WasmVM::execute_code_with_storage_caller(
                &engine,
                &cid_exec,
                &code,
                &method_exec,
                params_bytes,
                gas_limit,
                storage,
                caller.as_deref(),
            )
        })
        .await
        .map_err(|e| format!("wasm execution task failed: {e}"))??;
        let result_str = String::from_utf8(result.clone()).unwrap_or_else(|_| hex::encode(&result));
        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "method": method,
            "result": result_str,
            "result_hex": hex::encode(&result),
        }))
    }

    /// Get contract information
    pub async fn get_contract(&self, contract_id: String) -> Result<serde_json::Value, String> {
        let vm = self.vm.read().await;

        let commitment = vm
            .get_contract_commitment(&contract_id)
            .map(hex::encode)
            .unwrap_or_else(|| "none".to_string());

        if commitment == "none" {
            return Err(format!("Contract {} not found", contract_id));
        }

        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "commitment": commitment,
            "exists": true,
        }))
    }

    /// List all deployed contracts
    pub async fn list_contracts(&self) -> Result<serde_json::Value, String> {
        let vm = self.vm.read().await;
        let count = vm.get_contract_count();

        Ok(json!({
            "success": true,
            "total_contracts": count,
            "message": format!("{} WASM contracts deployed", count),
        }))
    }

    /// Get WASM VM statistics
    pub async fn get_stats(&self) -> Result<serde_json::Value, String> {
        let vm = self.vm.read().await;
        let contract_count = vm.get_contract_count();

        Ok(json!({
            "success": true,
            "total_contracts": contract_count,
            "vm_status": "operational",
            "features": {
                "bytecode_hash_commitment": "blake3",
                "kzg_commitments": false,
                "gas_metering": true,
                "sandboxing": true,
                "host_storage": true,
            }
        }))
    }
}

// Base64 decode helper (batch 12B: was a stub returning
// "Base64 not implemented" even though DeployRequest /
// ExecuteRequest advertise "Base64 or hex"). Strict RFC 4648
// standard alphabet with canonical padding; no new dependency.
// Note callers try hex first, so a string that is valid hex
// decodes as hex even if it is also valid base64 (pre-existing
// behaviour, unchanged).
mod base64 {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 character: {:?}", c as char)),
        }
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        let bytes = s.trim().as_bytes();
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if !bytes.len().is_multiple_of(4) {
            return Err("invalid base64 length (must be a multiple of 4)".to_string());
        }
        let padding = bytes.iter().rev().take_while(|&&c| c == b'=').count();
        if padding > 2 {
            return Err("invalid base64 padding".to_string());
        }
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
        for (i, chunk) in bytes.chunks(4).enumerate() {
            let last = (i + 1) * 4 == bytes.len();
            let pad = if last { padding } else { 0 };
            if chunk.contains(&b'=') && pad == 0 {
                return Err("base64 padding only allowed at the end".to_string());
            }
            let mut acc: u32 = 0;
            for (j, &c) in chunk.iter().enumerate() {
                acc <<= 6;
                if j < 4 - pad {
                    acc |= val(c)?;
                } else if c != b'=' {
                    return Err("invalid base64 padding".to_string());
                }
            }
            out.push((acc >> 16) as u8);
            if pad < 2 {
                out.push((acc >> 8) as u8);
            }
            if pad < 1 {
                out.push(acc as u8);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_wasm_rpc_deploy() {
        let rpc = WasmRpc::new(1_000_000);

        // WASM magic number in hex
        let code_hex = "0061736d01000000".to_string();

        let result = rpc.deploy_contract(code_hex).await;
        assert!(result.is_ok());

        let json = result.unwrap();
        assert_eq!(json["success"], true);
        assert!(json["contract_id"].as_str().unwrap().starts_with("wasm_"));
    }

    #[test]
    fn batch53_params_invalid_is_error_not_empty() {
        assert_eq!(WasmRpc::decode_params(None).unwrap(), Vec::<u8>::new());
        assert_eq!(
            WasmRpc::decode_params(Some("0x0102".into())).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            WasmRpc::decode_params(Some("AQI=".into())).unwrap(),
            vec![1, 2]
        );
        // Garbage must not silently become empty calldata.
        assert!(WasmRpc::decode_params(Some("not-hex!!".into())).is_err());
        assert!(WasmRpc::decode_params(Some("0xzz".into())).is_err());
        let big = "ab".repeat(MAX_WASM_PARAMS_BYTES + 1);
        assert!(WasmRpc::decode_params(Some(big))
            .unwrap_err()
            .contains("params exceed"));
    }

    #[tokio::test]
    async fn test_wasm_rpc_list() {
        let rpc = WasmRpc::new(1_000_000);

        let result = rpc.list_contracts().await;
        assert!(result.is_ok());

        let json = result.unwrap();
        assert_eq!(json["success"], true);
    }

    #[test]
    fn test_base64_decode_vectors_and_rejects() {
        // RFC 4648 vectors.
        assert_eq!(base64::decode("").unwrap(), b"");
        assert_eq!(base64::decode("Zg==").unwrap(), b"f");
        assert_eq!(base64::decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64::decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64::decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(base64::decode("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(base64::decode("Zm9vYmFy").unwrap(), b"foobar");
        // WASM magic + version, as a deploy payload would arrive.
        assert_eq!(
            base64::decode("AGFzbQEAAAA=").unwrap(),
            vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
        );
        for bad in [
            "Zg",
            "Zg=",
            "Z===",
            "====",
            "Zm9v====",
            "Zm=v",
            "Zm9*",
            "Zm9v Yg==",
        ] {
            assert!(base64::decode(bad).is_err(), "must reject {:?}", bad);
        }
    }

    #[tokio::test]
    async fn test_wasm_rpc_deploy_base64() {
        let rpc = WasmRpc::new(1_000_000);
        // "\0asm" + version in base64 (not valid hex: contains 'G').
        let result = rpc.deploy_contract("AGFzbQEAAAA=".to_string()).await;
        assert!(result.is_ok(), "base64 deploy failed: {:?}", result.err());
    }

    #[tokio::test]
    async fn test_wasm_rpc_stats() {
        let rpc = WasmRpc::new(1_000_000);

        let result = rpc.get_stats().await;
        assert!(result.is_ok());

        let json = result.unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["vm_status"], "operational");
    }
    #[tokio::test]
    async fn host_storage_persists_across_restart_and_call_is_readonly() {
        use crate::vm::wasm::test_support::*;
        let state = Arc::new(WorldState::new_in_memory());
        let rpc = WasmRpc::with_state(1_000_000, state.clone());
        let deployed = rpc
            .deploy_contract(hex::encode(storage_module(&set_body())))
            .await
            .unwrap();
        let cid = deployed["contract_id"].as_str().unwrap().to_string();

        // Read-only call runs the set but must not commit it.
        let called = rpc
            .call_contract(cid.clone(), "run".into(), None)
            .await
            .unwrap();
        assert_eq!(called["result"], "ok:0");
        let snap = crate::core::module_rows::load_module_snapshot(&state, WASM_RPC_REGISTRY_KEY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            snap["contracts"][0]["storage"],
            json!([]),
            "call must not write"
        );

        // Stateful execute commits + persists.
        let executed = rpc
            .execute_contract(cid.clone(), "run".into(), None)
            .await
            .unwrap();
        assert_eq!(executed["result"], "ok:0");
        let snap = crate::core::module_rows::load_module_snapshot(&state, WASM_RPC_REGISTRY_KEY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            snap["contracts"][0]["storage"],
            json!([[hex::encode(b"counter"), hex::encode(b"abc")]])
        );

        // Restart: fresh RPC over the same state restores code+storage.
        let rpc2 = WasmRpc::with_state(1_000_000, state.clone());
        assert_eq!(rpc2.load_persisted().await.unwrap(), 1);
        let info = rpc2.get_contract(cid.clone()).await.unwrap();
        assert_eq!(info["exists"], true);
        // Trap-after-set contract: execute errors, storage stays empty.
        let trap = rpc2
            .deploy_contract(hex::encode(storage_module(&trap_after_set_body())))
            .await
            .unwrap();
        let trap_id = trap["contract_id"].as_str().unwrap().to_string();
        assert!(rpc2
            .execute_contract(trap_id.clone(), "run".into(), None)
            .await
            .is_err());
        let snap = crate::core::module_rows::load_module_snapshot(&state, WASM_RPC_REGISTRY_KEY)
            .await
            .unwrap()
            .unwrap();
        let storage_of = |id: &str| {
            snap["contracts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["contract_id"] == id)
                .unwrap()["storage"]
                .clone()
        };
        assert_eq!(storage_of(&trap_id), json!([]), "trap writes roll back");
        // First contract's storage untouched by the second.
        assert_eq!(
            storage_of(&cid),
            json!([[hex::encode(b"counter"), hex::encode(b"abc")]])
        );
    }

    // ---- Batch 19: replicated deploy/execute convergence ----

    fn signed_op(
        path: &str,
        body: String,
        seed: u8,
        nonce: u64,
    ) -> crate::core::module_log::ModuleOp {
        use crate::core::{auth, module_log::ModuleOp};
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let headers: std::collections::HashMap<String, String> =
            auth::sign_request(&key, "POST", path, body.as_bytes(), nonce, 1_700_000_000)
                .into_iter()
                .collect();
        ModuleOp {
            path: path.to_string(),
            query: String::new(),
            body,
            signer: headers[auth::HEADER_SIGNER].clone(),
            pubkey: headers[auth::HEADER_PUBKEY].clone(),
            nonce,
            timestamp: 1_700_000_000,
            signature: headers[auth::HEADER_SIGNATURE].clone(),
            chain_id: crate::core::nusa_tx::active_chain_id(),
            pq_pubkey: None,
            pq_signature: None,
        }
    }

    /// Loopback-equivalent dispatch: route the op body to this
    /// replica's WasmRpc exactly as the warp handler does.
    fn dispatch_for(rpc: WasmRpc) -> crate::core::module_log::ModuleDispatch {
        Arc::new(move |op, _ts| {
            let rpc = rpc.clone();
            Box::pin(async move {
                let body: serde_json::Value = serde_json::from_str(&op.body).unwrap_or(json!({}));
                let result = match op.path.as_str() {
                    "/wasm/deploy" => {
                        rpc.deploy_contract(body["code"].as_str().unwrap_or_default().to_string())
                            .await
                    }
                    "/wasm/execute" => {
                        rpc.execute_contract(
                            body["contract_id"].as_str().unwrap_or_default().to_string(),
                            body["method"].as_str().unwrap_or("run").to_string(),
                            body["params"].as_str().map(|s| s.to_string()),
                        )
                        .await
                    }
                    other => Err(format!("unexpected path {other}")),
                };
                Ok(match result {
                    Ok(v) => (200, v),
                    Err(e) => (400, json!({"success": false, "error": e})),
                })
            })
        })
    }

    #[tokio::test]
    async fn replicated_deploy_execute_two_replicas_converge() {
        use crate::core::module_log::execute_module_ops;
        use crate::vm::wasm::test_support::*;
        let code_hex = hex::encode(storage_module(&set_body()));
        let deploy = signed_op("/wasm/deploy", json!({"code": code_hex}).to_string(), 42, 1);
        // Two independent replicas, same log.
        let mut hashes = Vec::new();
        let mut registries = Vec::new();
        for _ in 0..2 {
            let state = Arc::new(WorldState::new_in_memory());
            let rpc = WasmRpc::with_state(1_000_000, state.clone());
            let dispatch = dispatch_for(rpc.clone());
            let receipts = execute_module_ops(
                &state,
                &dispatch,
                std::slice::from_ref(&deploy),
                1,
                1_700_000_000,
            )
            .await
            .unwrap();
            assert!(receipts[0].success, "{:?}", receipts[0].response);
            let cid = receipts[0].response["contract_id"]
                .as_str()
                .unwrap()
                .to_string();
            assert_eq!(
                cid,
                WasmVM::contract_id_for_code(&storage_module(&set_body())),
                "id derived from payload, not local history"
            );
            // Execute (storage write) replicates too.
            let exec = signed_op(
                "/wasm/execute",
                json!({"contract_id": cid, "method": "run"}).to_string(),
                42,
                2,
            );
            let receipts = execute_module_ops(&state, &dispatch, &[exec], 2, 1_700_000_060)
                .await
                .unwrap();
            assert!(receipts[0].success, "{:?}", receipts[0].response);
            registries.push(rpc.registry_snapshot().await);
            hashes.push(state.module_state_hash().await.unwrap());

            // Restart persistence: fresh RPC over same state.
            let rpc2 = WasmRpc::with_state(1_000_000, state.clone());
            assert_eq!(rpc2.load_persisted().await.unwrap(), 1);
            assert_eq!(rpc2.registry_snapshot().await, registries[0]);
        }
        assert_eq!(registries[0], registries[1], "identical registry");
        assert_eq!(hashes[0], hashes[1], "identical module_state_hash");
        assert_eq!(
            registries[0]["contracts"][0]["storage"],
            json!([[hex::encode(b"counter"), hex::encode(b"abc")]]),
            "execute storage replicated"
        );
    }

    #[tokio::test]
    async fn replicated_deploy_tamper_duplicate_and_unauthorized() {
        use crate::core::module_log::execute_module_ops;
        use crate::vm::wasm::test_support::*;
        let code_hex = hex::encode(storage_module(&set_body()));
        let state = Arc::new(WorldState::new_in_memory());
        let rpc = WasmRpc::with_state(1_000_000, state.clone());
        let dispatch = dispatch_for(rpc.clone());

        // Tampered payload after signing: verification fails,
        // nothing deploys.
        let mut tampered = signed_op("/wasm/deploy", json!({"code": code_hex}).to_string(), 7, 1);
        tampered.body = json!({"code": hex::encode(storage_module(&get_byte_body()))}).to_string();
        let receipts = execute_module_ops(&state, &dispatch, &[tampered], 1, 1_700_000_000)
            .await
            .unwrap();
        assert!(!receipts[0].success);
        assert_eq!(rpc.list_contracts().await.unwrap()["total_contracts"], 0);

        // Unauthorized: named deployer != signer is rejected at
        // op verification (fee cannot be charged to another).
        let evil = signed_op(
            "/wasm/deploy",
            json!({"code": code_hex, "deployer": "nusa1victim", "fee": "100"}).to_string(),
            7,
            2,
        );
        assert!(evil.verify(None).is_err(), "deployer binding must reject");

        // Honest deploy, then duplicate with fresh nonce:
        // idempotent, same id, still one contract.
        let deploy = signed_op("/wasm/deploy", json!({"code": code_hex}).to_string(), 7, 3);
        let r = execute_module_ops(
            &state,
            &dispatch,
            std::slice::from_ref(&deploy),
            2,
            1_700_000_000,
        )
        .await
        .unwrap();
        assert!(r[0].success);
        assert_eq!(r[0].response["already_deployed"], false);
        let dup = signed_op("/wasm/deploy", json!({"code": code_hex}).to_string(), 9, 1);
        let r = execute_module_ops(&state, &dispatch, &[dup], 3, 1_700_000_000)
            .await
            .unwrap();
        assert!(r[0].success, "{:?}", r[0].response);
        assert_eq!(r[0].response["already_deployed"], true);
        assert_eq!(
            r[0].response["contract_id"],
            json!(WasmVM::contract_id_for_code(&storage_module(&set_body())))
        );
        assert_eq!(rpc.list_contracts().await.unwrap()["total_contracts"], 1);

        // Exact replay (same signer+nonce) cannot double-execute.
        let r = execute_module_ops(&state, &dispatch, &[deploy], 4, 1_700_000_000)
            .await
            .unwrap();
        assert!(!r[0].success, "replayed nonce rejected");
        assert_eq!(rpc.list_contracts().await.unwrap()["total_contracts"], 1);
    }

    #[tokio::test]
    async fn legacy_registry_loads_and_new_deploy_coexists() {
        use crate::vm::wasm::test_support::*;
        let state = Arc::new(WorldState::new_in_memory());
        // Pre-batch-19 local registry with a counter id.
        let legacy = json!({"v": 1, "contracts": [{
            "contract_id": "wasm_5",
            "code_hex": hex::encode(storage_module(&set_body())),
            "commitment_hex": "",
            "storage": [[hex::encode(b"counter"), hex::encode(b"abc")]],
        }]});
        state
            .save_module_state(WASM_RPC_REGISTRY_KEY, &legacy)
            .await
            .unwrap();
        let rpc = WasmRpc::with_state(1_000_000, state.clone());
        assert_eq!(rpc.load_persisted().await.unwrap(), 1, "legacy loads");
        let deployed = rpc
            .deploy_contract(hex::encode(storage_module(&get_byte_body())))
            .await
            .unwrap();
        assert_ne!(deployed["contract_id"], "wasm_5");
        assert_eq!(rpc.list_contracts().await.unwrap()["total_contracts"], 2);
        assert!(rpc.get_contract("wasm_5".into()).await.is_ok());
    }
}
