//! zkVM RPC service (phase 5): real STARK proofs over the minimal
//! accumulator VM in [`crate::rpc::zkvm_real`] (winterfell). The old
//! stub — placeholder proof bytes `vec![0u8; 256]`, verify =
//! "non-empty" — is gone; there is no mock/dev mode.
//!
//! Endpoint shapes (all values are Goldilocks field elements,
//! JSON number or decimal string):
//!
//! - `POST /zkvm/execute`
//!   `{"program":[{"op":"SQUARE","operand":0},{"op":"ADDR","operand":0}],
//!     "initial_acc":42,"public_inputs":[11,13,17,19]}`
//!   -> `{"success":true,"program_id":"<sha256 hex>","output":"...",
//!        "proof_system":"STARK (winterfell 0.13)"}` (no proof)
//! - `POST /zkvm/prove` — same body plus `"initial_acc_public":false`
//!   (default false: initial acc is a private witness)
//!   -> adds `"proof_hex":"0x...","proof_size":N,"prove_time_ms":N`
//!   Proving on-node is for dev convenience; for a genuinely private
//!   witness prove locally with `examples/zkvm_prove.rs` and submit
//!   only the proof to `/zkvm/verify`.
//! - `POST /zkvm/verify`
//!   `{"program":[...],"program_id":"<hex>","initial_acc":null,
//!     "public_inputs":[11,13,17,19],"output":"...","proof_hex":"0x..."}`
//!   (`initial_acc: null` = private witness; a number binds it
//!   publicly) -> `{"success":true,"valid":true,"verify_time_ms":N}`
//!   or `{"success":false,"valid":false,"error":"..."}` for fake,
//!   tampered, wrong-program, or wrong-public-input proofs.
//! - `POST /zkvm/compress` — 501, block compression is not
//!   implemented (not faked).
//! - `GET /zkvm/stats` — ISA/proof-system info and counters.
//!
//! Phase 6 v2 (control flow + 32-cell memory, see
//! `zkvm_real` v2 section): same endpoints with `"version":2` in
//! the body (absent version + v2-only opcodes also routes to v2).
//! Execute/prove accept `"initial_mem":[32 values]` and prove
//! accepts `"public_mem_mask":[32 bools]` (default all public;
//! private cells are witness). Prove returns the CLI-compatible
//! verify-ready shape: `{"success":true,"version":2,"program":
//! [{"op":"LOAD","operand":"2"},...],"program_id":hex,
//! "initial_acc":null|"42","public_inputs":["..",x4],
//! "output":"..","initial_mem":["..",x32] (private cells "0"),
//! "public_mem_mask":[bool x32],"proof_hex":"0x..",
//! "proof_size":N,"prove_time_ms":N,...}`. Verify accepts that
//! shape verbatim. Values are JSON numbers or decimal strings.

use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::rpc::zkvm_real::{self, InstructionJson};

#[derive(Debug, Deserialize)]
pub struct ExecuteZkVmRequest {
    /// 1 (default) or 2. Absent + v2-only opcodes routes to v2.
    #[serde(default)]
    pub version: Option<u64>,
    pub program: Vec<InstructionJson>,
    /// Initial accumulator (witness value for prove; plain input
    /// for execute). Defaults to 0.
    #[serde(default)]
    pub initial_acc: Option<serde_json::Value>,
    /// Alias for a private initial accumulator.
    #[serde(default)]
    pub private_input: Option<serde_json::Value>,
    #[serde(default)]
    pub public_inputs: Vec<serde_json::Value>,
    /// Prove only: bind initial_acc as a public input.
    #[serde(default)]
    pub initial_acc_public: bool,
    /// v2 only: initial memory cells (<=32 values, padded with 0).
    #[serde(default)]
    pub initial_mem: Vec<serde_json::Value>,
    /// v2 prove only: which initial_mem cells are public
    /// (32 bools; absent = all public).
    #[serde(default)]
    pub public_mem_mask: Option<Vec<bool>>,
}

#[derive(Debug, Deserialize)]
pub struct VerifyZkProofRequest {
    /// 1 (default) or 2. Absent + v2-only opcodes routes to v2.
    #[serde(default)]
    pub version: Option<u64>,
    pub program: Vec<InstructionJson>,
    #[serde(default)]
    pub program_id: Option<String>,
    /// null/absent = private witness; number/string = public.
    #[serde(default)]
    pub initial_acc: Option<serde_json::Value>,
    #[serde(default)]
    pub public_inputs: Vec<serde_json::Value>,
    pub output: serde_json::Value,
    pub proof_hex: String,
    /// v2 only: initial memory cells (private cells ignored).
    #[serde(default)]
    pub initial_mem: Vec<serde_json::Value>,
    /// v2 only: public memory mask (32 bools; absent = all public).
    #[serde(default)]
    pub public_mem_mask: Option<Vec<bool>>,
}

fn parse_u64(value: &serde_json::Value, name: &str) -> Result<u64, String> {
    match value {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("{} must be a u64 field element", name)),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{} string is not a u64", name)),
        _ => Err(format!("{} must be a number or decimal string", name)),
    }
}

fn parse_inputs(values: &[serde_json::Value]) -> Result<[u64; 4], String> {
    if values.len() > 4 {
        return Err(format!(
            "public_inputs has {} entries; the VM has 4 input registers",
            values.len()
        ));
    }
    let mut inputs = [0u64; 4];
    for (i, v) in values.iter().enumerate() {
        inputs[i] = parse_u64(v, &format!("public_inputs[{}]", i))?;
    }
    Ok(inputs)
}

fn parse_initial_mem(
    values: &[serde_json::Value],
) -> Result<[u64; zkvm_real::MEM_CELLS], String> {
    if values.len() > zkvm_real::MEM_CELLS {
        return Err(format!(
            "initial_mem has {} entries; v2 memory has {} cells",
            values.len(),
            zkvm_real::MEM_CELLS
        ));
    }
    let mut mem = [0u64; zkvm_real::MEM_CELLS];
    for (i, v) in values.iter().enumerate() {
        mem[i] = parse_u64(v, &format!("initial_mem[{}]", i))?;
    }
    Ok(mem)
}

fn parse_public_mem_mask(
    mask: &Option<Vec<bool>>,
) -> Result<[bool; zkvm_real::MEM_CELLS], String> {
    match mask {
        None => Ok([true; zkvm_real::MEM_CELLS]),
        Some(values) => {
            if values.len() != zkvm_real::MEM_CELLS {
                return Err(format!(
                    "public_mem_mask has {} entries; must be {}",
                    values.len(),
                    zkvm_real::MEM_CELLS
                ));
            }
            let mut out = [false; zkvm_real::MEM_CELLS];
            out.copy_from_slice(values);
            Ok(out)
        }
    }
}

/// Resolve request version: explicit 1/2 wins; absent infers v2
/// only when the program uses v2-only opcodes (a v1-opcode program
/// with HALT/memory semantics must say `"version":2` explicitly).
fn resolve_version(
    version: Option<u64>,
    program: &[zkvm_real::Instruction],
) -> Result<u64, String> {
    match version {
        Some(1) => Ok(1),
        Some(2) => Ok(2),
        Some(other) => Err(format!("unsupported zkvm version {}; use 1 or 2", other)),
        None => Ok(if zkvm_real::uses_v2_opcodes(program) {
            2
        } else {
            1
        }),
    }
}

/// Program back to JSON instruction form (operand as decimal
/// string, matching the CLI verify shape).
fn program_json(program: &[zkvm_real::Instruction]) -> serde_json::Value {
    json!(program
        .iter()
        .map(|ins| json!({
            "op": zkvm_real::opcode_name(ins.opcode).unwrap_or("NOP"),
            "operand": ins.operand.to_string(),
        }))
        .collect::<Vec<_>>())
}

#[derive(Clone, Default)]
pub struct ZkVmService {
    proofs_generated: Arc<AtomicU64>,
    proofs_verified: Arc<AtomicU64>,
    proofs_rejected: Arc<AtomicU64>,
}

impl ZkVmService {
    pub fn new() -> Self {
        Self::default()
    }

    fn initial_acc(req: &ExecuteZkVmRequest) -> Result<u64, String> {
        match req.private_input.as_ref().or(req.initial_acc.as_ref()) {
            Some(v) => parse_u64(v, "initial_acc"),
            None => Ok(0),
        }
    }

    pub async fn execute(&self, req: ExecuteZkVmRequest) -> Result<serde_json::Value, String> {
        let program = zkvm_real::parse_program(&req.program)?;
        let version = resolve_version(req.version, &program)?;
        let inputs = parse_inputs(&req.public_inputs)?;
        let initial_acc = Self::initial_acc(&req)?;
        if version == 2 {
            let mem = parse_initial_mem(&req.initial_mem)?;
            let exec = zkvm_real::execute_v2(&program, initial_acc, inputs, mem)?;
            return Ok(json!({
                "success": true,
                "version": 2,
                "program_id": zkvm_real::program_id_v2(&program),
                "output": exec.output.to_string(),
                "steps": exec.steps,
                "final_mem": exec.final_mem.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "proof_system": "STARK (winterfell 0.13)",
            }));
        }
        let output = zkvm_real::execute(&program, initial_acc, inputs)?;
        Ok(json!({
            "success": true,
            "version": 1,
            "program_id": zkvm_real::program_id(&program),
            "output": output.to_string(),
            "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "proof_system": "STARK (winterfell 0.13)",
        }))
    }

    pub async fn prove(&self, req: ExecuteZkVmRequest) -> Result<serde_json::Value, String> {
        let program = zkvm_real::parse_program(&req.program)?;
        let version = resolve_version(req.version, &program)?;
        let inputs = parse_inputs(&req.public_inputs)?;
        let initial_acc = Self::initial_acc(&req)?;
        let initial_acc_public = req.initial_acc_public;
        if version == 2 {
            let mem = parse_initial_mem(&req.initial_mem)?;
            let mask = parse_public_mem_mask(&req.public_mem_mask)?;
            let program_for_prove = program.clone();
            // Proving is CPU work; keep it off the async runtime.
            let outcome = tokio::task::spawn_blocking(move || {
                zkvm_real::prove_v2(
                    &program_for_prove,
                    initial_acc,
                    initial_acc_public,
                    inputs,
                    mem,
                    mask,
                )
            })
            .await
            .map_err(|e| format!("prover task failed: {}", e))??;
            self.proofs_generated.fetch_add(1, Ordering::Relaxed);
            // CLI-compatible verify-ready shape (private memory
            // cells zeroed, as zkvm_prove emits).
            return Ok(json!({
                "success": true,
                "version": 2,
                "program": program_json(&program),
                "program_id": outcome.program_id,
                "initial_acc": if initial_acc_public {
                    json!(initial_acc.to_string())
                } else {
                    serde_json::Value::Null
                },
                "initial_acc_public": initial_acc_public,
                "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "output": outcome.output.to_string(),
                "initial_mem": (0..zkvm_real::MEM_CELLS)
                    .map(|i| if mask[i] { mem[i].to_string() } else { "0".to_string() })
                    .collect::<Vec<_>>(),
                "public_mem_mask": mask.to_vec(),
                "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
                "proof_size": outcome.proof_bytes.len(),
                "prove_time_ms": outcome.prove_time_ms,
                "proof_system": "STARK (winterfell 0.13)",
            }));
        }
        let outcome = tokio::task::spawn_blocking(move || {
            zkvm_real::prove(&program, initial_acc, initial_acc_public, inputs)
        })
        .await
        .map_err(|e| format!("prover task failed: {}", e))??;
        self.proofs_generated.fetch_add(1, Ordering::Relaxed);
        Ok(json!({
            "success": true,
            "version": 1,
            "program_id": outcome.program_id,
            "output": outcome.output.to_string(),
            "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "initial_acc_public": initial_acc_public,
            "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
            "proof_size": outcome.proof_bytes.len(),
            "prove_time_ms": outcome.prove_time_ms,
            "proof_system": "STARK (winterfell 0.13)",
        }))
    }

    pub async fn verify(&self, req: VerifyZkProofRequest) -> serde_json::Value {
        let version = req.version.unwrap_or(1);
        match self.verify_inner(req).await {
            Ok((verify_ms, version)) => {
                self.proofs_verified.fetch_add(1, Ordering::Relaxed);
                json!({
                    "success": true,
                    "valid": true,
                    "version": version,
                    "verify_time_ms": verify_ms,
                    "proof_system": "STARK (winterfell 0.13)",
                })
            }
            Err(e) => {
                self.proofs_rejected.fetch_add(1, Ordering::Relaxed);
                json!({
                    "success": false,
                    "valid": false,
                    "version": version,
                    "error": e,
                    "proof_system": "STARK (winterfell 0.13)",
                })
            }
        }
    }

    async fn verify_inner(
        &self,
        req: VerifyZkProofRequest,
    ) -> Result<(u128, u64), String> {
        let program = zkvm_real::parse_program(&req.program)?;
        let version = resolve_version(req.version, &program)?;
        let inputs = parse_inputs(&req.public_inputs)?;
        let output = parse_u64(&req.output, "output")?;
        let initial_acc = match &req.initial_acc {
            Some(v) if !v.is_null() => Some(parse_u64(v, "initial_acc")?),
            _ => None,
        };
        let proof_bytes = hex::decode(req.proof_hex.trim().trim_start_matches("0x"))
            .map_err(|_| "proof_hex is not valid hex".to_string())?;
        let program_id = req.program_id.clone();
        if version == 2 {
            let mem = parse_initial_mem(&req.initial_mem)?;
            let mask = parse_public_mem_mask(&req.public_mem_mask)?;
            let verify_ms = tokio::task::spawn_blocking(move || {
                zkvm_real::verify_proof_v2(
                    &program,
                    program_id.as_deref(),
                    initial_acc,
                    inputs,
                    output,
                    mem,
                    mask,
                    &proof_bytes,
                )
            })
            .await
            .map_err(|e| format!("verifier task failed: {}", e))??;
            return Ok((verify_ms, 2));
        }
        let verify_ms = tokio::task::spawn_blocking(move || {
            zkvm_real::verify_proof(
                &program,
                program_id.as_deref(),
                initial_acc,
                inputs,
                output,
                &proof_bytes,
            )
        })
        .await
        .map_err(|e| format!("verifier task failed: {}", e))??;
        Ok((verify_ms, 1))
    }

    pub async fn get_stats(&self) -> serde_json::Value {
        let isa_v1: Vec<&str> = (0..=zkvm_real::OP_INV)
            .filter_map(zkvm_real::opcode_name)
            .collect();
        let isa_v2: Vec<&str> = (0..=zkvm_real::OP_STOREIND)
            .filter_map(zkvm_real::opcode_name)
            .collect();
        json!({
            "proof_system": "STARK (winterfell 0.13, Blake3, FRI)",
            "field": "Goldilocks (2^64 - 2^32 + 1)",
            "versions": [1, 2],
            "isa": isa_v1,
            "isa_v2": isa_v2,
            "max_program_len": zkvm_real::MAX_PROGRAM_LEN,
            "max_v2_program_len": zkvm_real::MAX_V2_PROGRAM_LEN,
            "mem_cells": zkvm_real::MEM_CELLS,
            "max_v2_steps": zkvm_real::MAX_V2_STEPS,
            "input_registers": 4,
            "proofs_generated": self.proofs_generated.load(Ordering::Relaxed),
            "proofs_verified": self.proofs_verified.load(Ordering::Relaxed),
            "proofs_rejected": self.proofs_rejected.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(value: serde_json::Value) -> ExecuteZkVmRequest {
        serde_json::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn v2_execute_prove_verify_round_trip() {
        let svc = ZkVmService::new();
        // acc = mem[0] + 5, private mem[0]=37 -> output 42.
        let program = json!([
            {"op": "LOAD", "operand": 0},
            {"op": "ADDI", "operand": 5},
            {"op": "HALT", "operand": 0},
        ]);
        let mut mem = vec![json!("0"); 32];
        mem[0] = json!("37");
        let mut mask = vec![true; 32];
        mask[0] = false;
        let exec = svc
            .execute(req(json!({
                "version": 2,
                "program": program,
                "initial_acc": 0,
                "public_inputs": ["0", "0", "0", "0"],
                "initial_mem": mem,
            })))
            .await
            .unwrap();
        assert_eq!(exec["version"], 2);
        assert_eq!(exec["output"], "42");
        let proven = svc
            .prove(req(json!({
                "version": 2,
                "program": program,
                "initial_acc": 0,
                "public_inputs": ["0", "0", "0", "0"],
                "initial_mem": mem,
                "public_mem_mask": mask,
            })))
            .await
            .unwrap();
        assert_eq!(proven["success"], true);
        assert_eq!(proven["version"], 2);
        assert_eq!(proven["output"], "42");
        // Private cell zeroed in the verify-ready shape.
        assert_eq!(proven["initial_mem"][0], "0");
        assert_eq!(proven["public_mem_mask"][0], false);
        // Verify accepts the prove response shape verbatim.
        let verify_req: VerifyZkProofRequest =
            serde_json::from_value(proven.clone()).unwrap();
        let verified = svc.verify(verify_req).await;
        assert_eq!(verified["valid"], true, "{:?}", verified);
        assert_eq!(verified["version"], 2);
        // Tampered output rejected.
        let mut bad = proven.clone();
        bad["output"] = json!("43");
        let bad_req: VerifyZkProofRequest = serde_json::from_value(bad).unwrap();
        assert_eq!(svc.verify(bad_req).await["valid"], false);
        // v1 still works and reports version 1.
        let exec1 = svc
            .execute(req(json!({
                "program": [{"op": "LOADI", "operand": 5}, {"op": "ADDI", "operand": 3}],
                "initial_acc": 0,
                "public_inputs": [0, 0, 0, 0],
            })))
            .await
            .unwrap();
        assert_eq!(exec1["version"], 1);
        assert_eq!(exec1["output"], "8");
        let stats = svc.get_stats().await;
        assert_eq!(stats["versions"], json!([1, 2]));
        assert_eq!(stats["isa_v2"].as_array().unwrap().len(), 24);
        assert_eq!(stats["mem_cells"], 32);
    }
}
