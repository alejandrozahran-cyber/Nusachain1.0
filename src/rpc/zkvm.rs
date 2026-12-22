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
//! - `POST /zkvm/compress` — batch proof compression (see the
//!   compress section below): 2..=5 v1 executions are translated
//!   into ONE v2 program and proved with ONE winterfell STARK, so a
//!   single aggregate proof replaces the per-item proofs. This is
//!   NOT block compression and NOT recursive aggregation of
//!   pre-existing proof bytes (no recursion circuit exists here);
//!   the input is the executions (program + witness) to batch-prove,
//!   exactly as `/zkvm/prove` takes a witness. For a genuinely
//!   private witness, batch-prove locally instead of sending the
//!   witness to a node. `POST /zkvm/compress/verify` verifies the
//!   returned artifact verbatim: it reconstructs the combined
//!   program/public memory from the statements, checks the
//!   aggregate output fold, and runs the winterfell verifier — the
//!   compressor is not trusted.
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

/// One v1 execution to batch-prove via `/zkvm/compress`. Same
/// witness shape as `/zkvm/prove` v1; `output` is optional and, if
/// given, must match the executed output.
#[derive(Debug, Deserialize)]
pub struct CompressItemRequest {
    /// Must be absent or 1: only v1 programs can be batch-compressed
    /// (v2 programs have memory/control flow the translator does
    /// not embed; prove those individually).
    #[serde(default)]
    pub version: Option<u64>,
    pub program: Vec<InstructionJson>,
    #[serde(default)]
    pub initial_acc: Option<serde_json::Value>,
    #[serde(default)]
    pub private_input: Option<serde_json::Value>,
    #[serde(default)]
    pub public_inputs: Vec<serde_json::Value>,
    /// Bind initial_acc as a public statement value (default
    /// false: private witness, masked out of the aggregate proof).
    #[serde(default)]
    pub initial_acc_public: bool,
    #[serde(default)]
    pub output: Option<serde_json::Value>,
    /// Rejected if non-empty (v1 items have no memory).
    #[serde(default)]
    pub initial_mem: Vec<serde_json::Value>,
    #[serde(default)]
    pub public_mem_mask: Option<Vec<bool>>,
}

#[derive(Debug, Deserialize)]
pub struct CompressZkVmRequest {
    pub items: Vec<CompressItemRequest>,
}

/// A public statement inside a compressed artifact: everything a
/// verifier needs, no witness (`initial_acc: null` = private).
#[derive(Debug, Deserialize)]
pub struct CompressStatement {
    pub program: Vec<InstructionJson>,
    #[serde(default)]
    pub program_id: Option<String>,
    #[serde(default)]
    pub initial_acc: Option<serde_json::Value>,
    #[serde(default)]
    pub public_inputs: Vec<serde_json::Value>,
    pub output: serde_json::Value,
}

/// The aggregate half of a compressed artifact: a v2 verify-ready
/// shape (same fields `/zkvm/verify` accepts) for the combined
/// program. `/zkvm/compress/verify` additionally checks it is
/// exactly the combined program/memory derived from the
/// statements, which plain `/zkvm/verify` cannot know.
#[derive(Debug, Deserialize)]
pub struct CompressAggregate {
    pub program: Vec<InstructionJson>,
    #[serde(default)]
    pub program_id: Option<String>,
    #[serde(default)]
    pub initial_acc: Option<serde_json::Value>,
    #[serde(default)]
    pub public_inputs: Vec<serde_json::Value>,
    pub output: serde_json::Value,
    #[serde(default)]
    pub initial_mem: Vec<serde_json::Value>,
    #[serde(default)]
    pub public_mem_mask: Option<Vec<bool>>,
    pub proof_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyCompressedRequest {
    pub statements: Vec<CompressStatement>,
    pub aggregate: CompressAggregate,
}

/// Max v1 executions per compressed batch: each item needs 6 of
/// the 32 v2 memory cells (initial acc, 4 public inputs, expected
/// output); cell 30 is the running output fold, cell 31 unused.
pub const MAX_COMPRESS_ITEMS: usize = 5;
const COMPRESS_FOLD_CELL: u64 = 30;
const COMPRESS_FOLD_K: u64 = 1_000_003;

/// Normalized statement used by both compress and verify.
/// `initial_acc_value` is the witness (compress) or the public
/// value (verify, `None` when private).
struct BatchStatement {
    program: Vec<zkvm_real::Instruction>,
    inputs: [u64; 4],
    output: u64,
    initial_acc_public: bool,
    initial_acc_value: Option<u64>,
}

struct BuiltBatch {
    program: Vec<zkvm_real::Instruction>,
    /// Initial memory for proving (private initial-acc cells hold
    /// the witness; masked out of the proof's public inputs).
    prove_mem: [u64; zkvm_real::MEM_CELLS],
    /// Initial memory as published in the artifact (private cells
    /// zeroed). Verification must see exactly this.
    public_mem: [u64; zkvm_real::MEM_CELLS],
    mask: [bool; zkvm_real::MEM_CELLS],
    fold_output: u64,
}

/// Translate N v1 executions into one v2 program.
///
/// Cell layout per item i (base = 6*i): `[initial_acc, in0..in3,
/// expected_output]`, all public except a private initial_acc
/// (masked). Register ops become memory ops against the item's
/// input cells; `MIXR r` becomes `SQUARE; ADDM cell`; an
/// `ASSERT_EQR r` (and the per-item output check) becomes
/// `SUBM cell; JNZ trap; ADDM cell` — a failed assertion loops in
/// the trap, so proving fails on the step limit and no valid proof
/// can exist for a false statement. After each item the output is
/// folded into cell 30 (`fold = output*K + fold`); the combined
/// program ends `LOAD 30; HALT`, so the aggregate STARK output is
/// that fold over the claimed outputs, in order.
fn build_batch(statements: &[BatchStatement]) -> Result<BuiltBatch, String> {
    use zkvm_real::*;
    if statements.len() < 2 || statements.len() > MAX_COMPRESS_ITEMS {
        return Err(format!(
            "compress batch must contain 2..={} items, got {}",
            MAX_COMPRESS_ITEMS,
            statements.len()
        ));
    }
    let mut program: Vec<Instruction> = Vec::new();
    let mut trap_patches: Vec<usize> = Vec::new();
    let mut prove_mem = [0u64; MEM_CELLS];
    let mut public_mem = [0u64; MEM_CELLS];
    let mut mask = [true; MEM_CELLS];
    let mut fold = 0u64;
    let push = |program: &mut Vec<Instruction>, opcode: u8, operand: u64| {
        program.push(Instruction { opcode, operand });
    };
    for (i, st) in statements.iter().enumerate() {
        if uses_v2_opcodes(&st.program) {
            return Err(format!(
                "item {}: only v1 programs can be batch-compressed; \
                 prove v2 programs individually",
                i
            ));
        }
        let base = (6 * i) as u64;
        let init = st.initial_acc_value.unwrap_or(0);
        prove_mem[base as usize] = init;
        if st.initial_acc_public {
            public_mem[base as usize] = init;
        } else {
            mask[base as usize] = false;
        }
        for r in 0..4 {
            prove_mem[base as usize + 1 + r] = st.inputs[r];
            public_mem[base as usize + 1 + r] = st.inputs[r];
        }
        prove_mem[base as usize + 5] = st.output;
        public_mem[base as usize + 5] = st.output;

        push(&mut program, OP_LOAD, base);
        for ins in &st.program {
            let cell = base + 1 + ins.operand; // register ops only
            match ins.opcode {
                OP_MOVR => push(&mut program, OP_LOAD, cell),
                OP_ADDR => push(&mut program, OP_ADDM, cell),
                OP_SUBR => push(&mut program, OP_SUBM, cell),
                OP_MULR => push(&mut program, OP_MULM, cell),
                OP_MIXR => {
                    push(&mut program, OP_SQUARE, 0);
                    push(&mut program, OP_ADDM, cell);
                }
                OP_ASSERT_EQR => {
                    push(&mut program, OP_SUBM, cell);
                    trap_patches.push(program.len());
                    push(&mut program, OP_JNZ, 0); // patched to trap
                    push(&mut program, OP_ADDM, cell);
                }
                // NOP/LOADI/ADDI/MULI/SQUARE/INV mean the same in v2.
                OP_NOP | OP_LOADI | OP_ADDI | OP_MULI | OP_SQUARE | OP_INV => {
                    push(&mut program, ins.opcode, ins.operand)
                }
                other => {
                    return Err(format!(
                        "item {}: opcode {} cannot be batch-compressed",
                        i,
                        opcode_name(other).unwrap_or("?")
                    ))
                }
            }
        }
        // Assert acc == claimed output, then fold it in.
        push(&mut program, OP_SUBM, base + 5);
        trap_patches.push(program.len());
        push(&mut program, OP_JNZ, 0); // patched to trap
        push(&mut program, OP_ADDM, base + 5);
        push(&mut program, OP_MULI, COMPRESS_FOLD_K);
        push(&mut program, OP_ADDM, COMPRESS_FOLD_CELL);
        push(&mut program, OP_STORE, COMPRESS_FOLD_CELL);
        fold = fe_add(fe_mul(st.output, COMPRESS_FOLD_K), fold);
    }
    push(&mut program, OP_LOAD, COMPRESS_FOLD_CELL);
    push(&mut program, OP_HALT, 0);
    let trap = program.len() as u64;
    push(&mut program, OP_JMP, trap);
    for at in trap_patches {
        program[at].operand = trap;
    }
    if program.len() > MAX_V2_PROGRAM_LEN - 1 {
        return Err(format!(
            "combined program is {} instructions; batch compression \
             supports at most {} (shorten the item programs or split \
             the batch)",
            program.len(),
            MAX_V2_PROGRAM_LEN - 1
        ));
    }
    validate_program_v2(&program)?;
    Ok(BuiltBatch {
        program,
        prove_mem,
        public_mem,
        mask,
        fold_output: fold,
    })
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

fn parse_initial_mem(values: &[serde_json::Value]) -> Result<[u64; zkvm_real::MEM_CELLS], String> {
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

fn parse_public_mem_mask(mask: &Option<Vec<bool>>) -> Result<[bool; zkvm_real::MEM_CELLS], String> {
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
    batches_compressed: Arc<AtomicU64>,
    statements_compressed: Arc<AtomicU64>,
    compressed_batches_verified: Arc<AtomicU64>,
    compressed_batches_rejected: Arc<AtomicU64>,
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

    async fn verify_inner(&self, req: VerifyZkProofRequest) -> Result<(u128, u64), String> {
        let program = zkvm_real::parse_program(&req.program)?;
        let version = resolve_version(req.version, &program)?;
        let inputs = parse_inputs(&req.public_inputs)?;
        let output = parse_u64(&req.output, "output")?;
        let initial_acc = match &req.initial_acc {
            Some(v) if !v.is_null() => Some(parse_u64(v, "initial_acc")?),
            _ => None,
        };
        // Batch 64: reject oversized proofs before hex decoding
        // allocates (verifier cap is MAX_STARK_PROOF_BYTES).
        if req.proof_hex.trim().len() > 2 * zkvm_real::MAX_STARK_PROOF_BYTES + 2 {
            return Err(format!(
                "proof_hex exceeds maximum {} proof bytes",
                zkvm_real::MAX_STARK_PROOF_BYTES
            ));
        }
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

    /// Batch-prove 2..=5 v1 executions into one aggregate STARK
    /// (see module docs / `build_batch`). The returned artifact is
    /// accepted verbatim by `verify_compressed`.
    pub async fn compress(&self, req: CompressZkVmRequest) -> Result<serde_json::Value, String> {
        if req.items.len() < 2 || req.items.len() > MAX_COMPRESS_ITEMS {
            return Err(format!(
                "compress batch must contain 2..={} items, got {}",
                MAX_COMPRESS_ITEMS,
                req.items.len()
            ));
        }
        let mut statements: Vec<BatchStatement> = Vec::with_capacity(req.items.len());
        for (i, item) in req.items.iter().enumerate() {
            match item.version {
                None | Some(1) => {}
                Some(other) => {
                    return Err(format!(
                        "item {}: compress supports v1 programs only, got version {}",
                        i, other
                    ))
                }
            }
            if !item.initial_mem.is_empty() || item.public_mem_mask.is_some() {
                return Err(format!(
                    "item {}: initial_mem/public_mem_mask are v2-only; \
                     compress items are v1 executions",
                    i
                ));
            }
            let program = zkvm_real::parse_program(&item.program)
                .map_err(|e| format!("item {}: {}", i, e))?;
            let inputs =
                parse_inputs(&item.public_inputs).map_err(|e| format!("item {}: {}", i, e))?;
            let initial_acc = match item.private_input.as_ref().or(item.initial_acc.as_ref()) {
                Some(v) => parse_u64(v, "initial_acc").map_err(|e| format!("item {}: {}", i, e))?,
                None => 0,
            };
            let output = zkvm_real::execute(&program, initial_acc, inputs)
                .map_err(|e| format!("item {}: execution failed: {}", i, e))?;
            if let Some(claimed) = &item.output {
                let claimed =
                    parse_u64(claimed, "output").map_err(|e| format!("item {}: {}", i, e))?;
                if claimed != output {
                    return Err(format!(
                        "item {}: claimed output {} != executed output {}",
                        i, claimed, output
                    ));
                }
            }
            statements.push(BatchStatement {
                program,
                inputs,
                output,
                initial_acc_public: item.initial_acc_public,
                initial_acc_value: Some(initial_acc),
            });
        }
        let built = build_batch(&statements)?;
        let count = statements.len();
        let aggregate_inputs = [count as u64, 0, 0, 0];
        let program_for_prove = built.program.clone();
        let prove_mem = built.prove_mem;
        let mask = built.mask;
        let outcome = tokio::task::spawn_blocking(move || {
            zkvm_real::prove_v2(
                &program_for_prove,
                0,
                true,
                aggregate_inputs,
                prove_mem,
                mask,
            )
        })
        .await
        .map_err(|e| format!("prover task failed: {}", e))??;
        if outcome.output != built.fold_output {
            return Err("internal error: aggregate fold mismatch".to_string());
        }
        self.batches_compressed.fetch_add(1, Ordering::Relaxed);
        self.statements_compressed
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(json!({
            "success": true,
            "kind": "zkvm-batch-compression-v1",
            "statement_count": count,
            "statements": statements.iter().map(|st| json!({
                "version": 1,
                "program": program_json(&st.program),
                "program_id": zkvm_real::program_id(&st.program),
                "initial_acc": if st.initial_acc_public {
                    json!(st.initial_acc_value.unwrap_or(0).to_string())
                } else {
                    serde_json::Value::Null
                },
                "public_inputs": st.inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "output": st.output.to_string(),
            })).collect::<Vec<_>>(),
            "aggregate": {
                "version": 2,
                "program": program_json(&built.program),
                "program_id": outcome.program_id,
                "initial_acc": "0",
                "public_inputs": aggregate_inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "output": outcome.output.to_string(),
                "initial_mem": built.public_mem.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "public_mem_mask": built.mask.to_vec(),
                "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
                "proof_size": outcome.proof_bytes.len(),
                "prove_time_ms": outcome.prove_time_ms,
            },
            "proof_system": "STARK (winterfell 0.13)",
            "note": "One aggregate STARK replaces the per-item proofs. \
                     Verify with POST /zkvm/compress/verify (artifact verbatim). \
                     Not block compression, not recursive proof aggregation.",
        }))
    }

    pub async fn verify_compressed(&self, req: VerifyCompressedRequest) -> serde_json::Value {
        match self.verify_compressed_inner(req).await {
            Ok((verify_ms, count)) => {
                self.compressed_batches_verified
                    .fetch_add(1, Ordering::Relaxed);
                json!({
                    "success": true,
                    "valid": true,
                    "statement_count": count,
                    "verify_time_ms": verify_ms,
                    "proof_system": "STARK (winterfell 0.13)",
                })
            }
            Err(e) => {
                self.compressed_batches_rejected
                    .fetch_add(1, Ordering::Relaxed);
                json!({
                    "success": false,
                    "valid": false,
                    "error": e,
                    "proof_system": "STARK (winterfell 0.13)",
                })
            }
        }
    }

    async fn verify_compressed_inner(
        &self,
        req: VerifyCompressedRequest,
    ) -> Result<(u128, usize), String> {
        let mut statements: Vec<BatchStatement> = Vec::with_capacity(req.statements.len());
        for (i, st) in req.statements.iter().enumerate() {
            let program = zkvm_real::parse_program(&st.program)
                .map_err(|e| format!("statement {}: {}", i, e))?;
            if let Some(expected) = &st.program_id {
                let actual = zkvm_real::program_id(&program);
                if expected.trim().trim_start_matches("0x").to_lowercase() != actual {
                    return Err(format!(
                        "statement {}: program_id mismatch (program hashes to {})",
                        i, actual
                    ));
                }
            }
            let (initial_acc_public, initial_acc_value) = match &st.initial_acc {
                Some(v) if !v.is_null() => (
                    true,
                    Some(
                        parse_u64(v, "initial_acc")
                            .map_err(|e| format!("statement {}: {}", i, e))?,
                    ),
                ),
                _ => (false, None),
            };
            statements.push(BatchStatement {
                program,
                inputs: parse_inputs(&st.public_inputs)
                    .map_err(|e| format!("statement {}: {}", i, e))?,
                output: parse_u64(&st.output, "output")
                    .map_err(|e| format!("statement {}: {}", i, e))?,
                initial_acc_public,
                initial_acc_value,
            });
        }
        // Reconstruct exactly what the aggregate must be; any
        // deviation means the proof attests to other statements.
        let built = build_batch(&statements)?;
        let agg = &req.aggregate;
        let agg_program = zkvm_real::parse_program(&agg.program)?;
        if agg_program != built.program {
            return Err(
                "aggregate program is not the combined program for these statements".to_string(),
            );
        }
        let agg_inputs = parse_inputs(&agg.public_inputs)?;
        if agg_inputs != [statements.len() as u64, 0, 0, 0] {
            return Err("aggregate public_inputs must be [statement_count, 0, 0, 0]".to_string());
        }
        if parse_u64(&agg.output, "aggregate output")? != built.fold_output {
            return Err("aggregate output is not the fold of the statement outputs".to_string());
        }
        let agg_mem = parse_initial_mem(&agg.initial_mem)?;
        if agg_mem != built.public_mem {
            return Err("aggregate initial_mem does not match the statements \
                 (private cells must be zeroed)"
                .to_string());
        }
        let agg_mask = parse_public_mem_mask(&agg.public_mem_mask)?;
        if agg_mask != built.mask {
            return Err("aggregate public_mem_mask does not match the statements".to_string());
        }
        let agg_initial_acc = match &agg.initial_acc {
            Some(v) if !v.is_null() => Some(parse_u64(v, "aggregate initial_acc")?),
            _ => None,
        };
        if agg_initial_acc != Some(0) {
            return Err("aggregate initial_acc must be public 0".to_string());
        }
        if agg.proof_hex.trim().len() > 2 * zkvm_real::MAX_STARK_PROOF_BYTES + 2 {
            return Err(format!(
                "aggregate proof_hex exceeds maximum {} proof bytes",
                zkvm_real::MAX_STARK_PROOF_BYTES
            ));
        }
        let proof_bytes = hex::decode(agg.proof_hex.trim().trim_start_matches("0x"))
            .map_err(|_| "aggregate proof_hex is not valid hex".to_string())?;
        let program_id = agg.program_id.clone();
        let count = statements.len();
        let verify_ms = tokio::task::spawn_blocking(move || {
            zkvm_real::verify_proof_v2(
                &built.program,
                program_id.as_deref(),
                Some(0),
                agg_inputs,
                built.fold_output,
                built.public_mem,
                built.mask,
                &proof_bytes,
            )
        })
        .await
        .map_err(|e| format!("verifier task failed: {}", e))??;
        Ok((verify_ms, count))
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
            "compress_max_items": MAX_COMPRESS_ITEMS,
            "batches_compressed": self.batches_compressed.load(Ordering::Relaxed),
            "statements_compressed": self.statements_compressed.load(Ordering::Relaxed),
            "compressed_batches_verified": self.compressed_batches_verified.load(Ordering::Relaxed),
            "compressed_batches_rejected": self.compressed_batches_rejected.load(Ordering::Relaxed),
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
        let verify_req: VerifyZkProofRequest = serde_json::from_value(proven.clone()).unwrap();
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
    #[tokio::test]
    async fn compress_batch_proves_many_statements_with_one_proof() {
        let svc = ZkVmService::new();
        // Item 0: private witness x=42, ((x^2+in0)^2+in1)*3+7.
        // Item 1: public initial acc, MIXR + ASSERT_EQR checkpoint.
        // Item 2: private witness, INV/MULR.
        let items = json!([
            {"program": [
                {"op": "SQUARE", "operand": 0}, {"op": "ADDR", "operand": 0},
                {"op": "SQUARE", "operand": 0}, {"op": "ADDR", "operand": 1},
                {"op": "MULI", "operand": 3}, {"op": "ADDI", "operand": 7}],
             "initial_acc": 42, "public_inputs": [11, 13, 17, 19]},
            {"program": [
                {"op": "MOVR", "operand": 0}, {"op": "ASSERT_EQR", "operand": 0},
                {"op": "MIXR", "operand": 1}, {"op": "SUBR", "operand": 2}],
             "initial_acc": 5, "initial_acc_public": true,
             "public_inputs": [9, 4, 1, 0]},
            {"program": [
                {"op": "INV", "operand": 0}, {"op": "MULR", "operand": 3},
                {"op": "ADDI", "operand": 100}],
             "initial_acc": 7, "public_inputs": [0, 0, 0, 21]},
        ]);
        let artifact = svc
            .compress(serde_json::from_value(json!({"items": items.clone()})).unwrap())
            .await
            .unwrap();
        assert_eq!(artifact["success"], true);
        assert_eq!(artifact["statement_count"], 3);
        // Private witnesses are not in the artifact; public one is.
        assert_eq!(
            artifact["statements"][0]["initial_acc"],
            serde_json::Value::Null
        );
        assert_eq!(artifact["statements"][1]["initial_acc"], "5");
        assert_eq!(artifact["aggregate"]["initial_mem"][0], "0");
        assert_eq!(artifact["aggregate"]["public_mem_mask"][0], false);
        assert_eq!(artifact["aggregate"]["public_mem_mask"][6], true);
        // Outputs match plain execution.
        for (i, item) in items.as_array().unwrap().iter().enumerate() {
            let exec = svc.execute(req(item.clone())).await.unwrap();
            assert_eq!(artifact["statements"][i]["output"], exec["output"]);
        }
        // One aggregate proof is smaller than the three individual
        // proofs it replaces.
        let mut individual_total = 0usize;
        for item in items.as_array().unwrap() {
            let proven = svc.prove(req(item.clone())).await.unwrap();
            individual_total += proven["proof_size"].as_u64().unwrap() as usize;
        }
        let aggregate_size = artifact["aggregate"]["proof_size"].as_u64().unwrap() as usize;
        println!(
            "compress: aggregate {}B vs individual total {}B",
            aggregate_size, individual_total
        );
        assert!(aggregate_size < individual_total);
        // Artifact verifies verbatim.
        let verified = svc
            .verify_compressed(serde_json::from_value(artifact.clone()).unwrap())
            .await;
        assert_eq!(verified["valid"], true, "{:?}", verified);
        assert_eq!(verified["statement_count"], 3);
        // Tampered statement output / public input / proof rejected.
        for mutate in [
            |a: &mut serde_json::Value| a["statements"][0]["output"] = json!("1"),
            |a: &mut serde_json::Value| a["statements"][1]["public_inputs"][0] = json!("10"),
            |a: &mut serde_json::Value| {
                let mut hex = a["aggregate"]["proof_hex"].as_str().unwrap().to_string();
                let mid = hex.len() / 2;
                hex.replace_range(mid..mid + 2, "ff");
                a["aggregate"]["proof_hex"] = json!(hex);
            },
            |a: &mut serde_json::Value| a["aggregate"]["output"] = json!("1"),
        ] {
            let mut bad = artifact.clone();
            mutate(&mut bad);
            let rejected = svc
                .verify_compressed(serde_json::from_value(bad).unwrap())
                .await;
            assert_eq!(rejected["valid"], false, "{:?}", rejected);
        }
        let stats = svc.get_stats().await;
        assert_eq!(stats["compress_max_items"], MAX_COMPRESS_ITEMS);
        assert_eq!(stats["batches_compressed"], 1);
        assert_eq!(stats["statements_compressed"], 3);
        assert_eq!(stats["compressed_batches_verified"], 1);
        assert_eq!(stats["compressed_batches_rejected"], 4);
    }

    #[tokio::test]
    async fn compress_rejects_bad_batches() {
        let svc = ZkVmService::new();
        let item = json!({"program": [{"op": "ADDI", "operand": 1}],
                          "initial_acc": 1, "public_inputs": [0, 0, 0, 0]});
        // Too few / too many items.
        assert!(svc
            .compress(serde_json::from_value(json!({"items": [item.clone()]})).unwrap())
            .await
            .is_err());
        assert!(svc
            .compress(serde_json::from_value(json!({"items": vec![item.clone(); 6]})).unwrap())
            .await
            .is_err());
        // v2 item, claimed-output mismatch, failing assertion.
        let v2_item = json!({"version": 2,
            "program": [{"op": "LOAD", "operand": 0}, {"op": "HALT", "operand": 0}],
            "initial_acc": 0, "public_inputs": [0, 0, 0, 0]});
        assert!(svc
            .compress(serde_json::from_value(json!({"items": [item.clone(), v2_item]})).unwrap())
            .await
            .is_err());
        let mut wrong_output = item.clone();
        wrong_output["output"] = json!("999");
        assert!(svc
            .compress(
                serde_json::from_value(json!({"items": [item.clone(), wrong_output]})).unwrap(),
            )
            .await
            .is_err());
        let assert_fail = json!({"program": [{"op": "ASSERT_EQR", "operand": 0}],
            "initial_acc": 3, "public_inputs": [4, 0, 0, 0]});
        assert!(svc
            .compress(serde_json::from_value(json!({"items": [item, assert_fail]})).unwrap())
            .await
            .is_err());
    }
}
