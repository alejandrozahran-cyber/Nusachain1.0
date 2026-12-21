use std::sync::Arc;
use tokio::sync::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::vm::wasm::{WasmVM, MAX_WASM_BYTECODE_BYTES};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    pub code: String,  // Base64 or hex encoded WASM bytecode
    #[serde(default)]
    pub fee: Option<String>,
    #[serde(default)]
    pub deployer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteRequest {
    pub contract_id: String,
    pub method: String,
    pub params: Option<String>,  // Base64 or hex encoded params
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
}

impl WasmRpc {
    pub fn new(gas_limit: u64) -> Self {
        WasmRpc {
            vm: Arc::new(RwLock::new(WasmVM::new(gas_limit))),
        }
    }

    /// Deploy a new WASM contract
    pub async fn deploy_contract(&self, code_hex: String) -> Result<serde_json::Value, String> {
        // Decode hex string to bytes
        let code = hex::decode(&code_hex)
            .or_else(|_| {
                // Try base64 if hex fails
                base64::decode(&code_hex)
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

        // Check WASM magic number (0x00 0x61 0x73 0x6d)
        if &code[0..4] != b"\x00asm" {
            return Err("Invalid WASM magic number".to_string());
        }

        let mut vm = self.vm.write().await;
        let contract_id = vm.deploy_contract(code);
        
        let commitment = vm.get_contract_commitment(&contract_id)
            .map(hex::encode)
            .unwrap_or_else(|| "none".to_string());

        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "commitment": commitment,
            "message": "WASM contract deployed successfully"
        }))
    }

    /// Execute a WASM contract method (state-changing)
    pub async fn execute_contract(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
    ) -> Result<serde_json::Value, String> {
        let params_bytes = if let Some(p) = params {
            hex::decode(&p)
                .or_else(|_| base64::decode(&p))
                .unwrap_or_default()
        } else {
            vec![]
        };

        let (engine, code, gas_limit) = {
            let vm = self.vm.read().await;
            let (engine, code) = vm.get_contract_code_and_engine(&contract_id)?;
            (engine, code, vm.gas_limit())
        };
        let cid_exec = contract_id.clone();
        let method_exec = method.clone();
        let result = tokio::task::spawn_blocking(move || {
            WasmVM::execute_code_with_fuel(&engine, &cid_exec, &code, &method_exec, params_bytes, gas_limit)
        })
        .await
        .map_err(|e| format!("wasm execution task failed: {e}"))??;

        // Try to interpret result as string, otherwise return hex
        let result_str = String::from_utf8(result.clone())
            .unwrap_or_else(|_| hex::encode(&result));

        Ok(json!({
            "success": true,
            "contract_id": contract_id,
            "method": method,
            "result": result_str,
            "result_hex": hex::encode(&result),
        }))
    }

    /// Call a WASM contract method (read-only, no state change)
    pub async fn call_contract(
        &self,
        contract_id: String,
        method: String,
        params: Option<String>,
    ) -> Result<serde_json::Value, String> {
        // For read-only calls, we use the same execution but don't persist state
        self.execute_contract(contract_id, method, params).await
    }

    /// Get contract information
    pub async fn get_contract(&self, contract_id: String) -> Result<serde_json::Value, String> {
        let vm = self.vm.read().await;
        
        let commitment = vm.get_contract_commitment(&contract_id)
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
                "kzg_commitments": true,
                "gas_metering": true,
                "sandboxing": true,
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
        if bytes.len() % 4 != 0 {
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
        for bad in ["Zg", "Zg=", "Z===", "====", "Zm9v====", "Zm=v", "Zm9*", "Zm9v Yg=="] {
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
}
