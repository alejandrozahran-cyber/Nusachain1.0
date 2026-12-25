//! Phase 5 real zkVM: a minimal accumulator VM proved with a genuine
//! STARK (winterfell 0.13, Blake3 commitments, FRI). No mock/dev
//! mode, no simulated proofs: `prove` runs the winterfell prover,
//! `verify` runs the winterfell verifier in the node, and tampered /
//! wrong-program / wrong-public-input proofs are rejected by the
//! cryptography, not by a flag.
//!
//! ## Program model (honest scope)
//!
//! Straight-line programs (no jumps/branches/memory) over the
//! Goldilocks field `p = 2^64 - 2^32 + 1`. State is one accumulator
//! plus four read-only input registers `in[0..4]`. The initial
//! accumulator may be public or private (witness); inputs and the
//! final accumulator (output) are public. This is enough for
//! arithmetic relations and preimage-style statements
//! ("I know x such that P(x) = y" for a polynomial P built from the
//! ops below). It is **not** RISC-V/EVM compatible, has no memory,
//! no control flow, and the mixing op is algebraic, not a
//! cryptographic hash function — preimage resistance of a specific
//! program depends on the polynomial chosen, so do not treat
//! `MIXR` chains as a hash commitment scheme without analysis.
//!
//! Instruction set (`operand` is a u64; register ops take an input
//! index 0..3, immediate ops take a field element < p):
//!
//! | op | name       | semantics                        |
//! |----|------------|----------------------------------|
//! | 0  | NOP        | acc unchanged                    |
//! | 1  | LOADI imm  | acc = imm                        |
//! | 2  | MOVR i     | acc = in[i]                      |
//! | 3  | ADDR i     | acc = acc + in[i]                |
//! | 4  | SUBR i     | acc = acc - in[i]                |
//! | 5  | MULR i     | acc = acc * in[i]                |
//! | 6  | ADDI imm   | acc = acc + imm                  |
//! | 7  | MULI imm   | acc = acc * imm                  |
//! | 8  | SQUARE     | acc = acc^2                      |
//! | 9  | MIXR i     | acc = acc^2 + in[i]              |
//! | 10 | ASSERT_EQR i | constraint acc == in[i]        |
//! | 11 | INV        | acc = acc^-1 (acc != 0)          |
//!
//! ## AIR
//!
//! Trace columns: `acc, in0..in3, opcode, operand, s0..s3` where
//! `s0..s3` are the opcode bits (boolean + reconstruction
//! constraints). Row i holds the state *before* instruction i;
//! padding rows are NOP. The program is bound by boundary
//! assertions on opcode/operand at every row (verifier knows the
//! program; `program_id` is its sha256), inputs are asserted at
//! row 0, output at the last row, initial acc at row 0 iff public.
//! Transition constraints select the executed op via bit selectors
//! (degree <= 9 overall; blowup 16, 32 queries, grinding 16,
//! quadratic field extension — verifier requires >= 95 bits
//! conjectured security via `AcceptableOptions`).
//!
//! Programs are capped at 512 instructions (trace <= 1024 rows) so
//! proving stays interactive; proof size/time are reported by the
//! endpoints and the `examples/zkvm_prove.rs` host tool.
//!
//! Phase 6 adds program format **version 2** below (branches,
//! bounded loops, 32-cell memory, private initial memory) with its
//! own AIR, program id domain, and `prove_v2`/`verify_proof_v2`/
//! `execute_v2` API. v1 programs and proofs are unchanged. Local
//! proving for both versions: `src/bin/zkvm_prove.rs`.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::time::Instant;

use winterfell::crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree};
use winterfell::math::{fields::f64::BaseElement, FieldElement, ToElements};
use winterfell::matrix::ColMatrix;
use winterfell::{
    verify, AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod,
    CompositionPoly, CompositionPolyTrace, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions, Proof, ProofOptions,
    Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable, TransitionConstraintDegree,
};

/// Phase 7: run a winterfell prove/verify call converting any panic
/// into a graceful `Err`. Winterfell's debug-build exact-degree
/// check can panic on degenerate traces (e.g. constant accumulator);
/// a node RPC handler must never panic on a user-supplied program.
/// Requires panic=unwind (the default; a panic=abort build would
/// still abort — documented in CHANGES-PHASE7-HARDENING.md).
fn guarded<T>(what: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(payload) => {
            let detail = if let Some(msg) = payload.downcast_ref::<&str>() {
                msg.to_string()
            } else if let Some(msg) = payload.downcast_ref::<String>() {
                msg.clone()
            } else {
                "unknown panic".to_string()
            };
            Err(format!(
                "{} failed: prover/verifier panicked on this program/trace                  (degenerate trace degree check): {}",
                what, detail
            ))
        }
    }
}

pub const MODULUS: u64 = 0xffff_ffff_0000_0001; // 2^64 - 2^32 + 1
pub const MAX_PROGRAM_LEN: usize = 512;
const TRACE_WIDTH: usize = 11;
const COL_ACC: usize = 0;
const COL_IN0: usize = 1;
const COL_OPCODE: usize = 5;
const COL_OPERAND: usize = 6;
const COL_BITS: usize = 7;

pub const OP_NOP: u8 = 0;
pub const OP_LOADI: u8 = 1;
pub const OP_MOVR: u8 = 2;
pub const OP_ADDR: u8 = 3;
pub const OP_SUBR: u8 = 4;
pub const OP_MULR: u8 = 5;
pub const OP_ADDI: u8 = 6;
pub const OP_MULI: u8 = 7;
pub const OP_SQUARE: u8 = 8;
pub const OP_MIXR: u8 = 9;
pub const OP_ASSERT_EQR: u8 = 10;
pub const OP_INV: u8 = 11;
// Phase 6 (v2) opcodes. v1 programs/proofs are unchanged; a program
// using any opcode > 11 is a v2 program (see the v2 section below).
pub const OP_JMP: u8 = 12; // pc = operand
pub const OP_JZ: u8 = 13; // if acc == 0 { pc = operand } else { pc += 1 }
pub const OP_JNZ: u8 = 14; // if acc != 0 { pc = operand } else { pc += 1 }
pub const OP_LOAD: u8 = 15; // acc = mem[operand]
pub const OP_STORE: u8 = 16; // mem[operand] = acc
pub const OP_HALT: u8 = 17; // stop; output = acc
pub const OP_ADDM: u8 = 18; // acc += mem[operand]
pub const OP_SUBM: u8 = 19; // acc -= mem[operand]
pub const OP_MULM: u8 = 20; // acc *= mem[operand]
pub const OP_SETADDR: u8 = 21; // addr = acc (must be < MEM_CELLS to use)
pub const OP_LOADIND: u8 = 22; // acc = mem[addr]
pub const OP_STOREIND: u8 = 23; // mem[addr] = acc

pub fn opcode_name(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        OP_NOP => "NOP",
        OP_LOADI => "LOADI",
        OP_MOVR => "MOVR",
        OP_ADDR => "ADDR",
        OP_SUBR => "SUBR",
        OP_MULR => "MULR",
        OP_ADDI => "ADDI",
        OP_MULI => "MULI",
        OP_SQUARE => "SQUARE",
        OP_MIXR => "MIXR",
        OP_ASSERT_EQR => "ASSERT_EQR",
        OP_INV => "INV",
        OP_JMP => "JMP",
        OP_JZ => "JZ",
        OP_JNZ => "JNZ",
        OP_LOAD => "LOAD",
        OP_STORE => "STORE",
        OP_HALT => "HALT",
        OP_ADDM => "ADDM",
        OP_SUBM => "SUBM",
        OP_MULM => "MULM",
        OP_SETADDR => "SETADDR",
        OP_LOADIND => "LOADIND",
        OP_STOREIND => "STOREIND",
        _ => return None,
    })
}

pub fn opcode_from_name(name: &str) -> Option<u8> {
    (0..=23).find(|op| opcode_name(*op) == Some(name.to_ascii_uppercase().as_str()))
}

pub fn is_mem_op(opcode: u8) -> bool {
    matches!(opcode, OP_LOAD | OP_STORE | OP_ADDM | OP_SUBM | OP_MULM)
}

pub fn is_jump_op(opcode: u8) -> bool {
    matches!(opcode, OP_JMP | OP_JZ | OP_JNZ)
}

/// True if the program uses any v2-only opcode. Note a v2 program
/// may also use only v1 opcodes plus HALT; callers that know the
/// intended version should pass it explicitly rather than infer.
pub fn uses_v2_opcodes(program: &[Instruction]) -> bool {
    program.iter().any(|i| i.opcode > OP_INV)
}

fn is_register_op(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_MOVR | OP_ADDR | OP_SUBR | OP_MULR | OP_MIXR | OP_ASSERT_EQR
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    pub opcode: u8,
    pub operand: u64,
}

/// JSON instruction form: `{"op":"ADDI","operand":5}` (operand may
/// also be a decimal string for values above 2^53).
#[derive(Debug, Clone, Deserialize)]
pub struct InstructionJson {
    pub op: String,
    #[serde(default)]
    pub operand: serde_json::Value,
}

pub fn parse_program(json: &[InstructionJson]) -> Result<Vec<Instruction>, String> {
    if json.is_empty() {
        return Err("program must contain at least one instruction".to_string());
    }
    if json.len() > MAX_PROGRAM_LEN {
        return Err(format!(
            "program too long: {} instructions (max {})",
            json.len(),
            MAX_PROGRAM_LEN
        ));
    }
    let mut program = Vec::with_capacity(json.len());
    for (i, ins) in json.iter().enumerate() {
        let opcode = opcode_from_name(&ins.op)
            .ok_or_else(|| format!("instruction {}: unknown op {:?}", i, ins.op))?;
        let operand = match &ins.operand {
            serde_json::Value::Null => 0,
            serde_json::Value::Number(n) => n
                .as_u64()
                .ok_or_else(|| format!("instruction {}: operand must be a u64", i))?,
            serde_json::Value::String(s) => s
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("instruction {}: operand string is not a u64", i))?,
            _ => {
                return Err(format!(
                    "instruction {}: operand must be a number/string",
                    i
                ))
            }
        };
        validate_instruction(opcode, operand).map_err(|e| format!("instruction {}: {}", i, e))?;
        program.push(Instruction { opcode, operand });
    }
    Ok(program)
}

fn validate_instruction(opcode: u8, operand: u64) -> Result<(), String> {
    if opcode_name(opcode).is_none() {
        return Err(format!("unknown opcode {}", opcode));
    }
    if is_register_op(opcode) && operand >= 4 {
        return Err(format!(
            "{} operand is an input register index 0..3, got {}",
            opcode_name(opcode).unwrap(),
            operand
        ));
    }
    if is_mem_op(opcode) && operand >= MEM_CELLS as u64 {
        return Err(format!(
            "{} operand is a memory address 0..{}, got {}",
            opcode_name(opcode).unwrap(),
            MEM_CELLS - 1,
            operand
        ));
    }
    if is_jump_op(opcode) && operand >= MAX_V2_PROGRAM_LEN as u64 {
        return Err(format!(
            "{} operand is a jump target 0..{}, got {}",
            opcode_name(opcode).unwrap(),
            MAX_V2_PROGRAM_LEN - 1,
            operand
        ));
    }
    if operand >= MODULUS {
        return Err(format!(
            "operand {} is not a field element (< {})",
            operand, MODULUS
        ));
    }
    Ok(())
}

fn validate_field_value(name: &str, value: u64) -> Result<(), String> {
    if value >= MODULUS {
        return Err(format!(
            "{} {} is not a field element (< {})",
            name, value, MODULUS
        ));
    }
    Ok(())
}

/// Canonical program id: hex sha256 over
/// `"nusa-zkvm-program:v1" || (opcode:u8 || operand:u64le)*`.
pub fn program_id(program: &[Instruction]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-zkvm-program:v1");
    for ins in program {
        hasher.update([ins.opcode]);
        hasher.update(ins.operand.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

fn fe(value: u64) -> BaseElement {
    BaseElement::new(value)
}

/// Execute the VM (no proof). Returns the final accumulator.
pub fn execute(program: &[Instruction], initial_acc: u64, inputs: [u64; 4]) -> Result<u64, String> {
    validate_field_value("initial_acc", initial_acc)?;
    for (i, v) in inputs.iter().enumerate() {
        validate_field_value(&format!("public_inputs[{}]", i), *v)?;
    }
    if uses_v2_opcodes(program) {
        return Err("program uses v2 opcodes; use execute_v2/prove_v2".to_string());
    }
    let mut acc = fe(initial_acc);
    let ins: [BaseElement; 4] = inputs.map(fe);
    for (i, instr) in program.iter().enumerate() {
        validate_instruction(instr.opcode, instr.operand)?;
        let reg = if is_register_op(instr.opcode) {
            ins[instr.operand as usize]
        } else {
            BaseElement::ZERO
        };
        acc = match instr.opcode {
            OP_NOP => acc,
            OP_LOADI => fe(instr.operand),
            OP_MOVR => reg,
            OP_ADDR => acc + reg,
            OP_SUBR => acc - reg,
            OP_MULR => acc * reg,
            OP_ADDI => acc + fe(instr.operand),
            OP_MULI => acc * fe(instr.operand),
            OP_SQUARE => acc * acc,
            OP_MIXR => acc * acc + reg,
            OP_ASSERT_EQR => {
                if acc != reg {
                    return Err(format!(
                        "instruction {}: ASSERT_EQR failed (acc != in[{}])",
                        i, instr.operand
                    ));
                }
                acc
            }
            OP_INV => {
                if acc == BaseElement::ZERO {
                    return Err(format!("instruction {}: INV of zero", i));
                }
                acc.inv()
            }
            _ => unreachable!(),
        };
    }
    Ok(acc.as_int())
}

/// Fixed epilogue appended to every user program in the trace
/// (after the row where acc == public output is asserted). It
/// exercises every opcode with varied operands/accumulator values
/// so the AIR transition-constraint polynomial degrees are the
/// same for every program — winterfell requires declared degrees
/// to match the evaluated trace exactly, and a program using only
/// e.g. ADDI would otherwise produce lower-degree constraints.
/// The epilogue cannot fail: INV only follows LOADI of a nonzero
/// constant, ASSERT_EQR only follows MOVR of the same register.
/// It does not affect the public output (asserted before it).
const EPILOGUE: &[(u8, u64)] = &[
    (OP_LOADI, 5),
    (OP_INV, 0),
    (OP_SQUARE, 0),
    (OP_ADDR, 0),
    (OP_SUBR, 1),
    (OP_MULR, 2),
    (OP_ADDI, 9),
    (OP_MULI, 7),
    (OP_MIXR, 3),
    (OP_MOVR, 0),
    (OP_ASSERT_EQR, 0),
    (OP_LOADI, 7),
    (OP_INV, 0),
    (OP_MIXR, 1),
    (OP_MULR, 3),
    (OP_MOVR, 2),
    (OP_ASSERT_EQR, 2),
    (OP_NOP, 0),
];

fn extended_program(program: &[Instruction]) -> Vec<Instruction> {
    let mut extended = program.to_vec();
    extended.extend(EPILOGUE.iter().map(|(opcode, operand)| Instruction {
        opcode: *opcode,
        operand: *operand,
    }));
    extended
}

fn trace_length(program_len: usize) -> usize {
    // Row per instruction + final state row, padded with NOPs.
    let needed = program_len + 1;
    let mut len = 64usize;
    while len < needed {
        len *= 2;
    }
    len
}

fn build_trace(
    program: &[Instruction],
    initial_acc: u64,
    inputs: [u64; 4],
) -> Result<(TraceTable<BaseElement>, u64), String> {
    let output = execute(program, initial_acc, inputs)?;
    let extended = extended_program(program);
    let len = trace_length(extended.len());
    let mut trace = TraceTable::new(TRACE_WIDTH, len);
    let ins: [BaseElement; 4] = inputs.map(fe);
    let mut acc = fe(initial_acc);
    for row in 0..len {
        let instr = if row < extended.len() {
            extended[row]
        } else {
            Instruction {
                opcode: OP_NOP,
                operand: 0,
            }
        };
        trace.set(COL_ACC, row, acc);
        for i in 0..4 {
            trace.set(COL_IN0 + i, row, ins[i]);
        }
        trace.set(COL_OPCODE, row, fe(instr.opcode as u64));
        trace.set(COL_OPERAND, row, fe(instr.operand));
        for bit in 0..4 {
            trace.set(COL_BITS + bit, row, fe(((instr.opcode >> bit) & 1) as u64));
        }
        // Advance acc by this row's instruction (NOP padding: same).
        if row < extended.len() {
            let reg = if is_register_op(instr.opcode) {
                ins[instr.operand as usize]
            } else {
                BaseElement::ZERO
            };
            acc = match instr.opcode {
                OP_NOP | OP_ASSERT_EQR => acc,
                OP_LOADI => fe(instr.operand),
                OP_MOVR => reg,
                OP_ADDR => acc + reg,
                OP_SUBR => acc - reg,
                OP_MULR => acc * reg,
                OP_ADDI => acc + fe(instr.operand),
                OP_MULI => acc * fe(instr.operand),
                OP_SQUARE => acc * acc,
                OP_MIXR => acc * acc + reg,
                OP_INV => acc.inv(),
                _ => unreachable!(),
            };
        }
    }
    Ok((trace, output))
}

// ---------------------------------------------------------------------
// AIR
// ---------------------------------------------------------------------

#[derive(Clone)]
pub struct VmPublicInputs {
    pub program: Vec<Instruction>,
    /// Some = public initial accumulator; None = private witness.
    pub initial_acc: Option<u64>,
    pub inputs: [u64; 4],
    pub output: u64,
}

impl ToElements<BaseElement> for VmPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        // Bind program (via its sha256 id in 4 u64 chunks — each
        // chunk reduced mod p), inputs, output, and the
        // public/private initial-acc flag+value into Fiat-Shamir.
        let id_bytes = Sha256::digest(program_id(&self.program).as_bytes());
        let mut elements = Vec::new();
        for chunk in id_bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            elements.push(fe(u64::from_le_bytes(buf) % MODULUS));
        }
        elements.extend(self.inputs.iter().map(|v| fe(*v)));
        elements.push(fe(self.output));
        elements.push(fe(self.initial_acc.is_some() as u64));
        elements.push(fe(self.initial_acc.unwrap_or(0)));
        elements
    }
}

pub struct VmAir {
    context: AirContext<BaseElement>,
    pub_inputs: VmPublicInputs,
}

/// Number of transition constraints (see evaluate_transition).
const NUM_CONSTRAINTS: usize = 12;

impl Air for VmAir {
    type BaseField = BaseElement;
    type PublicInputs = VmPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: VmPublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        // Declared degrees (winterfell: new(d) => expected
        // evaluated degree (d-1) * (trace_len-1)). Main and
        // ASSERT_EQR degrees are fixed by the degree-stabilizer
        // terms in evaluate_transition (9 and 8 units measured); INV
        // measured 5 units with the fixed epilogue; bit boolean
        // 1, opcode reconstruction / input constancy 0.
        let degrees = vec![
            TransitionConstraintDegree::new(10),
            TransitionConstraintDegree::new(6),
            TransitionConstraintDegree::new(9),
            TransitionConstraintDegree::new(2),
            TransitionConstraintDegree::new(2),
            TransitionConstraintDegree::new(2),
            TransitionConstraintDegree::new(2),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
            TransitionConstraintDegree::new(1),
        ];
        debug_assert_eq!(degrees.len(), NUM_CONSTRAINTS);
        let len = trace_info.length();
        // opcode+operand per row, 4 inputs, output, maybe initial acc.
        let num_assertions = 2 * len + 4 + 1 + pub_inputs.initial_acc.is_some() as usize;
        VmAir {
            context: AirContext::new(trace_info, degrees, num_assertions, options),
            pub_inputs,
        }
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let next = frame.next();
        let acc = cur[COL_ACC];
        let operand = cur[COL_OPERAND];
        let bits = [
            cur[COL_BITS],
            cur[COL_BITS + 1],
            cur[COL_BITS + 2],
            cur[COL_BITS + 3],
        ];
        // Selector for opcode k from its bits.
        let sel = |opcode: u8| -> E {
            let mut s = E::ONE;
            for bit in 0..4 {
                if (opcode >> bit) & 1 == 1 {
                    s *= bits[bit];
                } else {
                    s *= E::ONE - bits[bit];
                }
            }
            s
        };
        // Register select: va = in[operand] via Lagrange basis at
        // x = operand over points 0..3 (exact when operand in 0..3,
        // which assertions guarantee for register ops).
        let x = operand;
        let l0 = (x - E::from(1u32)) * (x - E::from(2u32)) * (x - E::from(3u32)) / E::from(6u32);
        let l0 = -l0;
        let l1 = x * (x - E::from(2u32)) * (x - E::from(3u32)) / E::from(2u32);
        let l2 = x * (x - E::from(1u32)) * (x - E::from(3u32)) / E::from(2u32);
        let l2 = -l2;
        let l3 = x * (x - E::from(1u32)) * (x - E::from(2u32)) / E::from(6u32);
        let va = l0 * cur[COL_IN0]
            + l1 * cur[COL_IN0 + 1]
            + l2 * cur[COL_IN0 + 2]
            + l3 * cur[COL_IN0 + 3];

        let expected = sel(OP_NOP) * acc
            + sel(OP_LOADI) * operand
            + sel(OP_MOVR) * va
            + sel(OP_ADDR) * (acc + va)
            + sel(OP_SUBR) * (acc - va)
            + sel(OP_MULR) * acc * va
            + sel(OP_ADDI) * (acc + operand)
            + sel(OP_MULI) * acc * operand
            + sel(OP_SQUARE) * acc * acc
            + sel(OP_MIXR) * (acc * acc + va)
            + sel(OP_ASSERT_EQR) * acc
            // INV: next acc is the witness; constrained below.
            + sel(OP_INV) * next[COL_ACC];
        // Degree stabilizers: winterfell requires the declared
        // constraint degrees to match the evaluated trace exactly,
        // but the natural degrees drop when e.g. all public inputs
        // are zero (va == 0) or a program uses few opcodes. The
        // terms below vanish on every trace row — P(operand) =
        // operand*(operand-1)*(operand-2)*(operand-3) is zero
        // whenever operand is a register index 0..3, and the
        // selectors are zero on non-register rows — while giving
        // the constraint polynomials a fixed, program-independent
        // degree (selector 4 + P 4 + acc^2 2 = 10 units for the
        // main constraint, selector 4 + P 4 + acc 1 = 9 for
        // ASSERT_EQR). They do not change which traces satisfy
        // the constraints.
        let p_operand = x * (x - E::ONE) * (x - E::from(2u32)) * (x - E::from(3u32));
        let sel_register = sel(OP_MOVR)
            + sel(OP_ADDR)
            + sel(OP_SUBR)
            + sel(OP_MULR)
            + sel(OP_MIXR)
            + sel(OP_ASSERT_EQR);
        result[0] = next[COL_ACC] - expected + sel_register * p_operand * acc * acc;
        result[1] = sel(OP_INV) * (next[COL_ACC] * acc - E::ONE);
        result[2] = sel(OP_ASSERT_EQR) * (acc - va) + sel(OP_ASSERT_EQR) * p_operand * acc;
        for bit in 0..4 {
            result[3 + bit] = bits[bit] * (bits[bit] - E::ONE);
        }
        result[7] = cur[COL_OPCODE]
            - (bits[0]
                + E::from(2u32) * bits[1]
                + E::from(4u32) * bits[2]
                + E::from(8u32) * bits[3]);
        for i in 0..4 {
            result[8 + i] = next[COL_IN0 + i] - cur[COL_IN0 + i];
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        let len = self.trace_length();
        let mut assertions = Vec::with_capacity(2 * len + 6);
        let extended = extended_program(&self.pub_inputs.program);
        for row in 0..len {
            let instr = if row < extended.len() {
                extended[row]
            } else {
                Instruction {
                    opcode: OP_NOP,
                    operand: 0,
                }
            };
            assertions.push(Assertion::single(COL_OPCODE, row, fe(instr.opcode as u64)));
            assertions.push(Assertion::single(COL_OPERAND, row, fe(instr.operand)));
        }
        for i in 0..4 {
            assertions.push(Assertion::single(
                COL_IN0 + i,
                0,
                fe(self.pub_inputs.inputs[i]),
            ));
        }
        if let Some(initial) = self.pub_inputs.initial_acc {
            assertions.push(Assertion::single(COL_ACC, 0, fe(initial)));
        }
        // Output is acc after the last user instruction, i.e. at
        // the first epilogue row.
        assertions.push(Assertion::single(
            COL_ACC,
            self.pub_inputs.program.len(),
            fe(self.pub_inputs.output),
        ));
        assertions
    }

    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }
}

// ---------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------

struct VmProver {
    options: ProofOptions,
    pub_inputs: VmPublicInputs,
}

impl Prover for VmProver {
    type BaseField = BaseElement;
    type Air = VmAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> VmPublicInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<BaseElement>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: winterfell::ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

pub fn proof_options() -> ProofOptions {
    ProofOptions::new(
        32, // queries
        16, // blowup factor (>= max constraint degree 9)
        16, // grinding factor
        FieldExtension::Quadratic,
        8,  // FRI folding factor
        31, // FRI max remainder degree
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

#[derive(Debug)]
pub struct ProveOutcome {
    pub proof_bytes: Vec<u8>,
    pub output: u64,
    pub program_id: String,
    pub prove_time_ms: u128,
}

/// Prove execution of `program`. `initial_acc` is the witness value;
/// `initial_acc_public` controls whether it is bound as a public
/// input (false = private witness, e.g. preimage).
pub fn prove(
    program: &[Instruction],
    initial_acc: u64,
    initial_acc_public: bool,
    inputs: [u64; 4],
) -> Result<ProveOutcome, String> {
    if program.is_empty() || program.len() > MAX_PROGRAM_LEN {
        return Err(format!("program length must be 1..={}", MAX_PROGRAM_LEN));
    }
    if uses_v2_opcodes(program) {
        return Err("program uses v2 opcodes; use prove_v2 (version 2)".to_string());
    }
    let (trace, output) = build_trace(program, initial_acc, inputs)?;
    let pub_inputs = VmPublicInputs {
        program: program.to_vec(),
        initial_acc: if initial_acc_public {
            Some(initial_acc)
        } else {
            None
        },
        inputs,
        output,
    };
    let prover = VmProver {
        options: proof_options(),
        pub_inputs,
    };
    let start = Instant::now();
    let proof = guarded("STARK proving", || {
        prover
            .prove(trace)
            .map_err(|e| format!("STARK proving failed: {:?}", e))
    })?;
    Ok(ProveOutcome {
        proof_bytes: proof.to_bytes(),
        output,
        program_id: program_id(program),
        prove_time_ms: start.elapsed().as_millis(),
    })
}

pub const MAX_STARK_PROOF_BYTES: usize = 512 * 1024;
pub const MAX_STARK_TRACE_LEN: usize = 1 << 16;

fn validate_stark_proof_bounds(
    proof_bytes: &[u8],
    expected_width: usize,
    max_trace_len: usize,
) -> Result<Proof, String> {
    if proof_bytes.len() > MAX_STARK_PROOF_BYTES {
        return Err(format!(
            "invalid proof: {} bytes exceeds maximum {} bytes",
            proof_bytes.len(),
            MAX_STARK_PROOF_BYTES
        ));
    }
    if proof_bytes.len() < 1024 || proof_bytes.iter().all(|b| *b == 0) || proof_bytes == [1, 2, 3] {
        return Err("invalid proof: too short/placeholder bytes are not a STARK proof".to_string());
    }
    let proof = guarded("proof decoding", || {
        Proof::from_bytes(proof_bytes).map_err(|e| format!("invalid proof encoding: {:?}", e))
    })?;
    let info = proof.trace_info();
    if info.is_multi_segment() {
        return Err("invalid proof: multi-segment traces are not supported".to_string());
    }
    if info.width() != expected_width {
        return Err(format!(
            "invalid proof trace width: expected {}, got {}",
            expected_width,
            info.width()
        ));
    }
    let trace_len = info.length();
    if trace_len < 8 || trace_len > max_trace_len || !trace_len.is_power_of_two() {
        return Err(format!(
            "invalid proof trace length {}: must be power of two in 8..={}",
            trace_len, max_trace_len
        ));
    }
    Ok(proof)
}

/// Verify a proof in-node. Rejects fake/short proofs, tampered
/// bytes, proofs for a different program (program_id mismatch or
/// AIR assertion mismatch), and mismatched public inputs/output.
pub fn verify_proof(
    program: &[Instruction],
    expected_program_id: Option<&str>,
    initial_acc: Option<u64>,
    inputs: [u64; 4],
    output: u64,
    proof_bytes: &[u8],
) -> Result<u128, String> {
    if program.is_empty() || program.len() > MAX_PROGRAM_LEN {
        return Err(format!("program length must be 1..={}", MAX_PROGRAM_LEN));
    }
    if uses_v2_opcodes(program) {
        return Err("program uses v2 opcodes; use verify_proof_v2 (version 2)".to_string());
    }
    if let Some(expected) = expected_program_id {
        let actual = program_id(program);
        if expected.trim().trim_start_matches("0x").to_lowercase() != actual {
            return Err(format!(
                "program_id mismatch: proof is for a different program (expected {}, program hashes to {})",
                expected, actual
            ));
        }
    }
    for (i, v) in inputs.iter().enumerate() {
        validate_field_value(&format!("public_inputs[{}]", i), *v)?;
    }
    validate_field_value("output", output)?;
    if let Some(v) = initial_acc {
        validate_field_value("initial_acc", v)?;
    }
    let proof = validate_stark_proof_bounds(proof_bytes, TRACE_WIDTH, MAX_STARK_TRACE_LEN)?;
    let pub_inputs = VmPublicInputs {
        program: program.to_vec(),
        initial_acc,
        inputs,
        output,
    };
    let start = Instant::now();
    guarded("STARK verification", || {
        verify::<
            VmAir,
            Blake3_256<BaseElement>,
            DefaultRandomCoin<Blake3_256<BaseElement>>,
            MerkleTree<Blake3_256<BaseElement>>,
        >(
            proof,
            pub_inputs,
            &AcceptableOptions::MinConjecturedSecurity(95),
        )
        .map_err(|e| format!("STARK verification failed: {:?}", e))
    })?;
    Ok(start.elapsed().as_millis())
}

// ---------------------------------------------------------------------
// Phase 6: zkVM v2 — conditional branches, bounded loops, memory.
//
// ## ISA v2 (program format version 2)
//
// Same Goldilocks field, accumulator and 4 read-only input registers
// as v1, plus: a program counter, 32 memory cells, an address
// register for indirect memory access, and control flow. All v1
// opcodes keep their meaning; new opcodes:
//
// | op | name     | semantics                                  |
// |----|----------|--------------------------------------------|
// | 12 | JMP t    | pc = t                                     |
// | 13 | JZ t     | pc = if acc == 0 { t } else { pc + 1 }     |
// | 14 | JNZ t    | pc = if acc != 0 { t } else { pc + 1 }     |
// | 15 | LOAD a   | acc = mem[a]                               |
// | 16 | STORE a  | mem[a] = acc                               |
// | 17 | HALT     | stop; public output = acc                  |
// | 18 | ADDM a   | acc = acc + mem[a]                         |
// | 19 | SUBM a   | acc = acc - mem[a]                         |
// | 20 | MULM a   | acc = acc * mem[a]                         |
// | 21 | SETADDR  | addr = acc (must be < 32 for LOADIND/STOREIND) |
// | 22 | LOADIND  | acc = mem[addr]                            |
// | 23 | STOREIND | mem[addr] = acc                            |
//
// Limits (hard, enforced by validation / step cap): program
// <= 256 instructions (phase 7; phase 6 was 64), memory 32 cells,
// execution <= 4096 steps (trace padded to a power of two, min 64
// rows). Jump targets must be inside the program. Falling off the
// end (pc == program length, when length < 256) executes an
// implicit HALT; a 256-instruction program must end with HALT.
// Compatibility: programs of <= 64 instructions use the exact
// phase-6 AIR (6 pc bits, width 59, 65 constraints), so phase-6
// proofs still verify and new proofs for such programs are
// phase-6-format; 65..=256-instruction programs use the wide AIR
// (8 pc bits, width 61, 67 constraints) and need a phase-7+
// verifier. The v2 program-id domain is unchanged. Initial memory cells are individually
// public (asserted) or private (witness) via a mask — this is how
// multi-element witnesses (e.g. the shielded-pool secret + Merkle
// path) enter the proof without going to the node.
//
// ## AIR soundness sketch
//
// Trace columns: acc, in[0..4], pc, opcode, operand, pc bits
// (6 legacy / 8 wide),
// opcode bits (5), address bits (5), addr, is-zero flag z, inverse
// witness w, mem[0..32]. Row i is the state *before* instruction i;
// rows after HALT repeat the HALT state.
//
// * Program binding: opcode/operand must equal the multilinear
//   extension of the public program table (padded with HALT to the
//   table size, 64 legacy / 256 wide) evaluated at the pc bits, pc bits are boolean and
//   reconstruct pc — so the executed instruction is exactly
//   program[pc], for every row. A cheating trace cannot invent
//   instructions or jump to a non-program pc.
// * pc transition: next_pc is selected by opcode selectors from
//   {pc (HALT), operand (JMP), operand/pc+1 by z (JZ/JNZ), pc+1}.
// * Branch condition: z is forced to be (acc == 0) by the clean
//   constraints acc*z = 0 and acc*w + z = 1.
// * Memory consistency: every cell transitions as
//   mem_i' = mem_i + (STORE|STOREIND) * eq_i(address bits) *
//   (acc - mem_i), where address bits are pinned to the operand
//   (direct ops) or to addr (indirect ops), and addr only changes
//   via SETADDR. LOAD/ADDM/... read mv = sum_i eq_i * mem_i, so a
//   load returns the last stored value at that address — there is
//   no other way for a cell to change.
// * Boundary assertions: pc = 0, inputs, public initial memory and
//   (optionally) initial acc at row 0; opcode = HALT and
//   acc = public output at the last row, so a truncated/non-halting
//   execution cannot verify as a completed one.
// * Public inputs (program id v2, inputs, output, initial-acc
//   flag/value, public-memory mask+values, version tag) are bound
//   into Fiat-Shamir.
//
// Degree stabilization: most constraints carry an added term
// W * acc^k where W = acc*z. W is zero on every valid row by the
// clean constraint acc*z = 0 (which itself has no stabilizer), so
// the added term does not change the satisfying traces; it only
// fixes the evaluated polynomial degree, which winterfell checks
// exactly in debug builds. Declared degrees are upper bounds on the
// natural constraint degrees, so soundness does not depend on the
// stabilizer: for a degenerate trace (e.g. acc never zero and
// constant) a *debug* prover may panic on the degree check, while
// release proving and verification are unaffected. Guest programs
// shipped here (Fibonacci, shielded withdraw) exercise acc = 0 and
// varying acc/pc so debug proving works for them.
//
// v1 programs, program ids and proofs are unchanged (version 1).
// v2 program id: sha256("nusa-zkvm-program:v2" ||
// (opcode:u8 || operand:u64le)*).

pub const MAX_V2_PROGRAM_LEN: usize = 256;
/// Phase 6 limit; programs up to this length keep the legacy AIR.
pub const LEGACY_V2_PROGRAM_LEN: usize = 64;
pub const MEM_CELLS: usize = 32;
pub const MAX_V2_STEPS: usize = 4096;

/// pc bits for a v2 program: 6 for the legacy (<=64) AIR, 8 for the
/// wide (65..=256) AIR. Chosen from program length alone, so prover
/// and verifier always agree.
fn v2_pc_bits(program_len: usize) -> usize {
    if program_len <= LEGACY_V2_PROGRAM_LEN {
        6
    } else {
        8
    }
}

const C_ACC: usize = 0;
const C_IN0: usize = 1;
const C_PC: usize = 5;
const C_OPCODE: usize = 6;
const C_OPERAND: usize = 7;
const C_PCBITS: usize = 8; // pc_bits bits
                           // Column offsets after the pc bits depend on pc_bits (legacy values
                           // in parentheses): opcode bits (14), address bits (19), addr (24),
                           // is-zero z (25), inverse witness w (26), memory cells (27).
const fn c_obits(pc_bits: usize) -> usize {
    C_PCBITS + pc_bits
}
const fn c_abits(pc_bits: usize) -> usize {
    c_obits(pc_bits) + 5
}
const fn c_addr(pc_bits: usize) -> usize {
    c_abits(pc_bits) + 5
}
const fn c_z(pc_bits: usize) -> usize {
    c_addr(pc_bits) + 1
}
const fn c_w(pc_bits: usize) -> usize {
    c_z(pc_bits) + 1
}
const fn c_mem0(pc_bits: usize) -> usize {
    c_w(pc_bits) + 1
}
const fn v2_width(pc_bits: usize) -> usize {
    c_mem0(pc_bits) + MEM_CELLS
}

/// Field arithmetic helpers (Goldilocks), for callers that mirror
/// guest computations in Rust (e.g. the shielded pool).
pub fn fe_add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % MODULUS as u128) as u64
}
pub fn fe_sub(a: u64, b: u64) -> u64 {
    ((a as u128 + MODULUS as u128 - b as u128) % MODULUS as u128) as u64
}
pub fn fe_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % MODULUS as u128) as u64
}
pub fn fe_square(a: u64) -> u64 {
    fe_mul(a, a)
}

/// Canonical v2 program id (see section docs).
pub fn program_id_v2(program: &[Instruction]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-zkvm-program:v2");
    for ins in program {
        hasher.update([ins.opcode]);
        hasher.update(ins.operand.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

pub fn program_id_versioned(program: &[Instruction], version: u8) -> String {
    match version {
        2 => program_id_v2(program),
        _ => program_id(program),
    }
}

pub fn validate_program_v2(program: &[Instruction]) -> Result<(), String> {
    if program.is_empty() || program.len() > MAX_V2_PROGRAM_LEN {
        return Err(format!(
            "v2 program length must be 1..={}",
            MAX_V2_PROGRAM_LEN
        ));
    }
    for (i, instr) in program.iter().enumerate() {
        validate_instruction(instr.opcode, instr.operand)
            .map_err(|e| format!("instruction {}: {}", i, e))?;
        if is_jump_op(instr.opcode) && instr.operand as usize >= program.len() {
            return Err(format!(
                "instruction {}: jump target {} outside program (len {})",
                i,
                instr.operand,
                program.len()
            ));
        }
    }
    if program.len() == MAX_V2_PROGRAM_LEN && program[program.len() - 1].opcode != OP_HALT {
        return Err(format!(
            "{}-instruction v2 program must end with HALT (pc would leave the table)",
            MAX_V2_PROGRAM_LEN
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct V2Execution {
    pub output: u64,
    pub steps: usize,
    pub final_mem: [u64; MEM_CELLS],
}

struct V2State {
    acc: BaseElement,
    pc: usize,
    addr: u64,
    mem: [BaseElement; MEM_CELLS],
    halted: bool,
}

fn v2_instruction_at(program: &[Instruction], pc: usize) -> Instruction {
    if pc < program.len() {
        program[pc]
    } else {
        Instruction {
            opcode: OP_HALT,
            operand: 0,
        }
    }
}

/// One v2 step; returns Err on INV of zero / bad indirect address.
fn v2_step(
    program: &[Instruction],
    state: &mut V2State,
    ins: &[BaseElement; 4],
) -> Result<Instruction, String> {
    let instr = v2_instruction_at(program, state.pc);
    let reg = if is_register_op(instr.opcode) {
        ins[instr.operand as usize]
    } else {
        BaseElement::ZERO
    };
    let mem_val = if is_mem_op(instr.opcode) {
        state.mem[instr.operand as usize]
    } else {
        BaseElement::ZERO
    };
    let mut next_pc = state.pc + 1;
    match instr.opcode {
        OP_NOP => {}
        OP_LOADI => state.acc = fe(instr.operand),
        OP_MOVR => state.acc = reg,
        OP_ADDR => state.acc += reg,
        OP_SUBR => state.acc -= reg,
        OP_MULR => state.acc *= reg,
        OP_ADDI => state.acc += fe(instr.operand),
        OP_MULI => state.acc *= fe(instr.operand),
        OP_SQUARE => state.acc = state.acc * state.acc,
        OP_MIXR => state.acc = state.acc * state.acc + reg,
        OP_ASSERT_EQR => {
            if state.acc != reg {
                return Err(format!(
                    "pc {}: ASSERT_EQR failed (acc != in[{}])",
                    state.pc, instr.operand
                ));
            }
        }
        OP_INV => {
            if state.acc == BaseElement::ZERO {
                return Err(format!("pc {}: INV of zero", state.pc));
            }
            state.acc = state.acc.inv();
        }
        OP_JMP => next_pc = instr.operand as usize,
        OP_JZ => {
            if state.acc == BaseElement::ZERO {
                next_pc = instr.operand as usize;
            }
        }
        OP_JNZ => {
            if state.acc != BaseElement::ZERO {
                next_pc = instr.operand as usize;
            }
        }
        OP_LOAD => state.acc = mem_val,
        OP_STORE => state.mem[instr.operand as usize] = state.acc,
        OP_HALT => {
            state.halted = true;
            next_pc = state.pc;
        }
        OP_ADDM => state.acc += mem_val,
        OP_SUBM => state.acc -= mem_val,
        OP_MULM => state.acc *= mem_val,
        OP_SETADDR => state.addr = state.acc.as_int(),
        OP_LOADIND | OP_STOREIND => {
            if state.addr >= MEM_CELLS as u64 {
                return Err(format!(
                    "pc {}: indirect address {} out of range 0..{}",
                    state.pc,
                    state.addr,
                    MEM_CELLS - 1
                ));
            }
            if instr.opcode == OP_LOADIND {
                state.acc = state.mem[state.addr as usize];
            } else {
                state.mem[state.addr as usize] = state.acc;
            }
        }
        _ => return Err(format!("unknown opcode {}", instr.opcode)),
    }
    state.pc = next_pc;
    Ok(instr)
}

/// Execute a v2 program (no proof). Errors if it does not halt
/// within MAX_V2_STEPS, inverts zero, asserts false, or accesses
/// memory indirectly out of range.
pub fn execute_v2(
    program: &[Instruction],
    initial_acc: u64,
    inputs: [u64; 4],
    initial_mem: [u64; MEM_CELLS],
) -> Result<V2Execution, String> {
    validate_program_v2(program)?;
    validate_field_value("initial_acc", initial_acc)?;
    for (i, v) in inputs.iter().enumerate() {
        validate_field_value(&format!("public_inputs[{}]", i), *v)?;
    }
    for (i, v) in initial_mem.iter().enumerate() {
        validate_field_value(&format!("initial_mem[{}]", i), *v)?;
    }
    let ins: [BaseElement; 4] = inputs.map(fe);
    let mut state = V2State {
        acc: fe(initial_acc),
        pc: 0,
        addr: 0,
        mem: initial_mem.map(fe),
        halted: false,
    };
    let mut steps = 0usize;
    while !state.halted {
        if steps >= MAX_V2_STEPS {
            return Err(format!(
                "v2 execution did not halt within {} steps",
                MAX_V2_STEPS
            ));
        }
        v2_step(program, &mut state, &ins)?;
        steps += 1;
    }
    Ok(V2Execution {
        output: state.acc.as_int(),
        steps,
        final_mem: state.mem.map(|v| v.as_int()),
    })
}

fn build_trace_v2(
    program: &[Instruction],
    initial_acc: u64,
    inputs: [u64; 4],
    initial_mem: [u64; MEM_CELLS],
) -> Result<(TraceTable<BaseElement>, u64), String> {
    // First execute to learn step count / output (validates too).
    let execution = execute_v2(program, initial_acc, inputs, initial_mem)?;
    let mut len = 64usize;
    while len < execution.steps {
        len *= 2;
    }
    let ins: [BaseElement; 4] = inputs.map(fe);
    let mut state = V2State {
        acc: fe(initial_acc),
        pc: 0,
        addr: 0,
        mem: initial_mem.map(fe),
        halted: false,
    };
    let pc_bits = v2_pc_bits(program.len());
    let mut trace = TraceTable::new(v2_width(pc_bits), len);
    for row in 0..len {
        let instr = v2_instruction_at(program, state.pc);
        trace.set(C_ACC, row, state.acc);
        for i in 0..4 {
            trace.set(C_IN0 + i, row, ins[i]);
        }
        trace.set(C_PC, row, fe(state.pc as u64));
        trace.set(C_OPCODE, row, fe(instr.opcode as u64));
        trace.set(C_OPERAND, row, fe(instr.operand));
        for bit in 0..pc_bits {
            trace.set(C_PCBITS + bit, row, fe(((state.pc >> bit) & 1) as u64));
        }
        for bit in 0..5 {
            trace.set(
                c_obits(pc_bits) + bit,
                row,
                fe(((instr.opcode >> bit) & 1) as u64),
            );
        }
        // Effective address bits: operand for direct mem ops, addr
        // register otherwise (only constrained where used).
        let eff_addr = if is_mem_op(instr.opcode) {
            instr.operand
        } else {
            state.addr % MEM_CELLS as u64
        };
        for bit in 0..5 {
            trace.set(c_abits(pc_bits) + bit, row, fe((eff_addr >> bit) & 1));
        }
        trace.set(c_addr(pc_bits), row, fe(state.addr));
        let is_zero = state.acc == BaseElement::ZERO;
        trace.set(c_z(pc_bits), row, fe(is_zero as u64));
        trace.set(
            c_w(pc_bits),
            row,
            if is_zero {
                BaseElement::ZERO
            } else {
                state.acc.inv()
            },
        );
        for i in 0..MEM_CELLS {
            trace.set(c_mem0(pc_bits) + i, row, state.mem[i]);
        }
        if !state.halted {
            v2_step(program, &mut state, &ins)?;
        }
    }
    Ok((trace, execution.output))
}

#[derive(Clone)]
pub struct VmPublicInputsV2 {
    pub program: Vec<Instruction>,
    pub initial_acc: Option<u64>,
    pub inputs: [u64; 4],
    pub output: u64,
    pub initial_mem: [u64; MEM_CELLS],
    pub public_mem_mask: [bool; MEM_CELLS],
}

impl ToElements<BaseElement> for VmPublicInputsV2 {
    fn to_elements(&self) -> Vec<BaseElement> {
        let id_bytes = Sha256::digest(program_id_v2(&self.program).as_bytes());
        let mut elements = vec![fe(2)]; // version tag
        for chunk in id_bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            elements.push(fe(u64::from_le_bytes(buf) % MODULUS));
        }
        elements.extend(self.inputs.iter().map(|v| fe(*v)));
        elements.push(fe(self.output));
        elements.push(fe(self.initial_acc.is_some() as u64));
        elements.push(fe(self.initial_acc.unwrap_or(0)));
        for i in 0..MEM_CELLS {
            elements.push(fe(self.public_mem_mask[i] as u64));
            // Private cells contribute 0 so the verifier does not
            // need (and must not be given) their values.
            elements.push(fe(if self.public_mem_mask[i] {
                self.initial_mem[i]
            } else {
                0
            }));
        }
        elements
    }
}

pub struct VmAirV2 {
    context: AirContext<BaseElement>,
    pub_inputs: VmPublicInputsV2,
    /// 6 = legacy phase-6 AIR (<=64 instructions), 8 = wide AIR.
    pc_bits: usize,
    opcode_table: Vec<BaseElement>,
    operand_table: Vec<BaseElement>,
}

fn v2_constraint_degrees(pc_bits: usize) -> Vec<TransitionConstraintDegree> {
    // MLE constraints (4, 5) have degree pc_bits from the selector
    // product, dominated by the stabilizer term: degree 7 legacy
    // (stab*acc^5), degree 8 wide (stab*acc^6).
    let mle_degree = if pc_bits <= 6 { 7 } else { 8 };
    let mut degrees = vec![
        12,         // 0 main acc transition
        8,          // 1 INV
        10,         // 2 ASSERT_EQR
        8,          // 3 pc transition
        mle_degree, // 4 opcode = MLE(pc bits)
        mle_degree, // 5 operand = MLE(pc bits)
        1,          // 6 pc reconstruction (clean)
        1,          // 7 opcode reconstruction (clean)
        7,          // 8 direct address bits = operand
        7,          // 9 indirect address bits = addr
        7,          // 10 addr transition
        2,          // 11 acc * z = 0 (clean; stabilizer factor W)
        2,          // 12 acc * w + z = 1 (clean)
        1, 1, 1, 1, // 13..16 input constancy (clean)
    ];
    // Boolean bits: pc_bits + 5 opcode + 5 address.
    degrees.extend(std::iter::repeat(5).take(pc_bits + 10));
    degrees.extend(std::iter::repeat(12).take(MEM_CELLS)); // memory cells
    debug_assert_eq!(degrees.len(), 27 + pc_bits + MEM_CELLS);
    degrees
        .into_iter()
        .map(TransitionConstraintDegree::new)
        .collect()
}

impl Air for VmAirV2 {
    type BaseField = BaseElement;
    type PublicInputs = VmPublicInputsV2;

    fn new(trace_info: TraceInfo, pub_inputs: VmPublicInputsV2, options: ProofOptions) -> Self {
        let pc_bits = v2_pc_bits(pub_inputs.program.len());
        assert_eq!(v2_width(pc_bits), trace_info.width());
        let table_len = 1usize << pc_bits;
        let mut opcode_table = vec![fe(OP_HALT as u64); table_len];
        let mut operand_table = vec![BaseElement::ZERO; table_len];
        for (i, instr) in pub_inputs.program.iter().enumerate() {
            opcode_table[i] = fe(instr.opcode as u64);
            operand_table[i] = fe(instr.operand);
        }
        let num_assertions = 1
            + 4
            + pub_inputs.public_mem_mask.iter().filter(|b| **b).count()
            + pub_inputs.initial_acc.is_some() as usize
            + 2;
        VmAirV2 {
            context: AirContext::new(
                trace_info,
                v2_constraint_degrees(pc_bits),
                num_assertions,
                options,
            ),
            pub_inputs,
            pc_bits,
            opcode_table,
            operand_table,
        }
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let next = frame.next();
        let acc = cur[C_ACC];
        let pc = cur[C_PC];
        let operand = cur[C_OPERAND];
        let pc_bits = self.pc_bits;
        let pcbits: Vec<E> = (0..pc_bits).map(|i| cur[C_PCBITS + i]).collect();
        let obits: [E; 5] = std::array::from_fn(|i| cur[c_obits(pc_bits) + i]);
        let abits: [E; 5] = std::array::from_fn(|i| cur[c_abits(pc_bits) + i]);
        let addr = cur[c_addr(pc_bits)];
        let z = cur[c_z(pc_bits)];
        let w = cur[c_w(pc_bits)];

        // Opcode selectors from opcode bits.
        let sel = |opcode: u8| -> E {
            let mut s = E::ONE;
            for bit in 0..5 {
                if (opcode >> bit) & 1 == 1 {
                    s *= obits[bit];
                } else {
                    s *= E::ONE - obits[bit];
                }
            }
            s
        };
        // Register select va = in[operand] (Lagrange, as v1).
        let x = operand;
        let l0 = -((x - E::from(1u32)) * (x - E::from(2u32)) * (x - E::from(3u32)) / E::from(6u32));
        let l1 = x * (x - E::from(2u32)) * (x - E::from(3u32)) / E::from(2u32);
        let l2 = -(x * (x - E::ONE) * (x - E::from(3u32)) / E::from(2u32));
        let l3 = x * (x - E::ONE) * (x - E::from(2u32)) / E::from(6u32);
        let va = l0 * cur[C_IN0] + l1 * cur[C_IN0 + 1] + l2 * cur[C_IN0 + 2] + l3 * cur[C_IN0 + 3];
        // Memory select mv = mem[address bits], eq_i selectors.
        let mut eq_mem = [E::ZERO; MEM_CELLS];
        let mut mv = E::ZERO;
        for i in 0..MEM_CELLS {
            let mut e = E::ONE;
            for bit in 0..5 {
                if (i >> bit) & 1 == 1 {
                    e *= abits[bit];
                } else {
                    e *= E::ONE - abits[bit];
                }
            }
            eq_mem[i] = e;
            mv += e * cur[c_mem0(pc_bits) + i];
        }
        // Program table MLE at pc bits.
        let mut mle_opcode = E::ZERO;
        let mut mle_operand = E::ZERO;
        for i in 0..self.opcode_table.len() {
            let mut e = E::ONE;
            for bit in 0..pc_bits {
                if (i >> bit) & 1 == 1 {
                    e *= pcbits[bit];
                } else {
                    e *= E::ONE - pcbits[bit];
                }
            }
            mle_opcode += e * E::from(self.opcode_table[i]);
            mle_operand += e * E::from(self.operand_table[i]);
        }

        // Stabilizer factor W = acc*z (zero on valid rows by the
        // clean constraint 11). Powers for degree fixing.
        let stab = acc * z;
        let acc2 = acc * acc;
        let acc3 = acc2 * acc;
        let acc5 = acc3 * acc2;
        let acc6 = acc3 * acc3;
        let acc8 = acc5 * acc3;
        let acc10 = acc5 * acc5;

        let keep_acc = sel(OP_NOP)
            + sel(OP_JMP)
            + sel(OP_JZ)
            + sel(OP_JNZ)
            + sel(OP_HALT)
            + sel(OP_STORE)
            + sel(OP_STOREIND)
            + sel(OP_SETADDR)
            + sel(OP_ASSERT_EQR);
        let expected_acc = keep_acc * acc
            + sel(OP_LOADI) * operand
            + sel(OP_MOVR) * va
            + sel(OP_ADDR) * (acc + va)
            + sel(OP_SUBR) * (acc - va)
            + sel(OP_MULR) * acc * va
            + sel(OP_ADDI) * (acc + operand)
            + sel(OP_MULI) * acc * operand
            + sel(OP_SQUARE) * acc2
            + sel(OP_MIXR) * (acc2 + va)
            + sel(OP_INV) * next[C_ACC]
            + (sel(OP_LOAD) + sel(OP_LOADIND)) * mv
            + sel(OP_ADDM) * (acc + mv)
            + sel(OP_SUBM) * (acc - mv)
            + sel(OP_MULM) * acc * mv;
        result[0] = next[C_ACC] - expected_acc + stab * acc10;
        result[1] = sel(OP_INV) * (next[C_ACC] * acc - E::ONE) + stab * acc6;
        result[2] = sel(OP_ASSERT_EQR) * (acc - va) + stab * acc8;

        let sel_halt = sel(OP_HALT);
        let sel_jmp = sel(OP_JMP);
        let sel_jz = sel(OP_JZ);
        let sel_jnz = sel(OP_JNZ);
        let expected_pc = sel_halt * pc
            + sel_jmp * operand
            + sel_jz * (z * operand + (E::ONE - z) * (pc + E::ONE))
            + sel_jnz * ((E::ONE - z) * operand + z * (pc + E::ONE))
            + (E::ONE - sel_halt - sel_jmp - sel_jz - sel_jnz) * (pc + E::ONE);
        result[3] = next[C_PC] - expected_pc + stab * acc6;
        // Wide AIR: MLE degree 8 needs the degree-8 stabilizer;
        // legacy keeps stab*acc5 (degree 7) exactly as phase 6.
        let mle_stab = if pc_bits <= 6 {
            stab * acc5
        } else {
            stab * acc6
        };
        result[4] = cur[C_OPCODE] - mle_opcode + mle_stab;
        result[5] = operand - mle_operand + mle_stab;

        let mut pc_recon = E::ZERO;
        for bit in 0..pc_bits {
            pc_recon += E::from(1u32 << bit) * pcbits[bit];
        }
        result[6] = pc - pc_recon;
        let mut opcode_recon = E::ZERO;
        for bit in 0..5 {
            opcode_recon += E::from(1u32 << bit) * obits[bit];
        }
        result[7] = cur[C_OPCODE] - opcode_recon;

        let mut addr_recon = E::ZERO;
        for bit in 0..5 {
            addr_recon += E::from(1u32 << bit) * abits[bit];
        }
        let sel_direct = sel(OP_LOAD) + sel(OP_STORE) + sel(OP_ADDM) + sel(OP_SUBM) + sel(OP_MULM);
        result[8] = sel_direct * (operand - addr_recon) + stab * acc5;
        result[9] = (sel(OP_LOADIND) + sel(OP_STOREIND)) * (addr - addr_recon) + stab * acc5;
        let sel_setaddr = sel(OP_SETADDR);
        result[10] = sel_setaddr * (next[c_addr(pc_bits)] - acc)
            + (E::ONE - sel_setaddr) * (next[c_addr(pc_bits)] - addr)
            + stab * acc5;

        result[11] = acc * z;
        result[12] = acc * w + z - E::ONE;
        for i in 0..4 {
            result[13 + i] = next[C_IN0 + i] - cur[C_IN0 + i];
        }
        let mut all_bits: Vec<E> = pcbits.clone();
        all_bits.extend_from_slice(&obits);
        all_bits.extend_from_slice(&abits);
        for (i, bit) in all_bits.iter().enumerate() {
            result[17 + i] = *bit * (*bit - E::ONE) + stab * acc3;
        }
        let sel_store = sel(OP_STORE) + sel(OP_STOREIND);
        let mem_result0 = 17 + pc_bits + 10;
        for i in 0..MEM_CELLS {
            result[mem_result0 + i] = next[c_mem0(pc_bits) + i]
                - cur[c_mem0(pc_bits) + i]
                - sel_store * eq_mem[i] * (acc - cur[c_mem0(pc_bits) + i])
                + stab * acc10;
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<BaseElement>> {
        let len = self.trace_length();
        let mut assertions = Vec::new();
        assertions.push(Assertion::single(C_PC, 0, BaseElement::ZERO));
        for i in 0..4 {
            assertions.push(Assertion::single(
                C_IN0 + i,
                0,
                fe(self.pub_inputs.inputs[i]),
            ));
        }
        for i in 0..MEM_CELLS {
            if self.pub_inputs.public_mem_mask[i] {
                assertions.push(Assertion::single(
                    c_mem0(self.pc_bits) + i,
                    0,
                    fe(self.pub_inputs.initial_mem[i]),
                ));
            }
        }
        if let Some(initial) = self.pub_inputs.initial_acc {
            assertions.push(Assertion::single(C_ACC, 0, fe(initial)));
        }
        assertions.push(Assertion::single(C_OPCODE, len - 1, fe(OP_HALT as u64)));
        assertions.push(Assertion::single(
            C_ACC,
            len - 1,
            fe(self.pub_inputs.output),
        ));
        assertions
    }

    fn context(&self) -> &AirContext<BaseElement> {
        &self.context
    }
}

struct VmProverV2 {
    options: ProofOptions,
    pub_inputs: VmPublicInputsV2,
}

impl Prover for VmProverV2 {
    type BaseField = BaseElement;
    type Air = VmAirV2;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> VmPublicInputsV2 {
        self.pub_inputs.clone()
    }
    fn options(&self) -> &ProofOptions {
        &self.options
    }
    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }
    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<BaseElement>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }
    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: winterfell::ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Prove a v2 program. `initial_mem` cells where
/// `public_mem_mask[i]` is false are private witness.
pub fn prove_v2(
    program: &[Instruction],
    initial_acc: u64,
    initial_acc_public: bool,
    inputs: [u64; 4],
    initial_mem: [u64; MEM_CELLS],
    public_mem_mask: [bool; MEM_CELLS],
) -> Result<ProveOutcome, String> {
    validate_program_v2(program)?;
    let (trace, output) = build_trace_v2(program, initial_acc, inputs, initial_mem)?;
    let pub_inputs = VmPublicInputsV2 {
        program: program.to_vec(),
        initial_acc: if initial_acc_public {
            Some(initial_acc)
        } else {
            None
        },
        inputs,
        output,
        initial_mem,
        public_mem_mask,
    };
    let prover = VmProverV2 {
        options: proof_options(),
        pub_inputs,
    };
    let start = Instant::now();
    let proof = guarded("STARK v2 proving", || {
        prover
            .prove(trace)
            .map_err(|e| format!("STARK v2 proving failed: {:?}", e))
    })?;
    Ok(ProveOutcome {
        proof_bytes: proof.to_bytes(),
        output,
        program_id: program_id_v2(program),
        prove_time_ms: start.elapsed().as_millis(),
    })
}

/// Verify a v2 proof. `initial_mem` values for private cells are
/// ignored (masked out of Fiat-Shamir and not asserted); pass zeros
/// for them. Rejects tampered bytes, wrong program, wrong public
/// inputs/output/public memory.
#[allow(clippy::too_many_arguments)]
pub fn verify_proof_v2(
    program: &[Instruction],
    expected_program_id: Option<&str>,
    initial_acc: Option<u64>,
    inputs: [u64; 4],
    output: u64,
    initial_mem: [u64; MEM_CELLS],
    public_mem_mask: [bool; MEM_CELLS],
    proof_bytes: &[u8],
) -> Result<u128, String> {
    validate_program_v2(program)?;
    if let Some(expected) = expected_program_id {
        let actual = program_id_v2(program);
        if expected.trim().trim_start_matches("0x").to_lowercase() != actual {
            return Err(format!(
                "program_id mismatch: proof is for a different v2 program (expected {}, program hashes to {})",
                expected, actual
            ));
        }
    }
    for (i, v) in inputs.iter().enumerate() {
        validate_field_value(&format!("public_inputs[{}]", i), *v)?;
    }
    validate_field_value("output", output)?;
    if let Some(v) = initial_acc {
        validate_field_value("initial_acc", v)?;
    }
    for i in 0..MEM_CELLS {
        if public_mem_mask[i] {
            validate_field_value(&format!("initial_mem[{}]", i), initial_mem[i])?;
        }
    }
    let proof = validate_stark_proof_bounds(
        proof_bytes,
        if program.len() <= LEGACY_V2_PROGRAM_LEN {
            59
        } else {
            61
        },
        MAX_STARK_TRACE_LEN,
    )?;
    let pub_inputs = VmPublicInputsV2 {
        program: program.to_vec(),
        initial_acc,
        inputs,
        output,
        initial_mem,
        public_mem_mask,
    };
    let start = Instant::now();
    guarded("STARK v2 verification", || {
        verify::<
            VmAirV2,
            Blake3_256<BaseElement>,
            DefaultRandomCoin<Blake3_256<BaseElement>>,
            MerkleTree<Blake3_256<BaseElement>>,
        >(
            proof,
            pub_inputs,
            &AcceptableOptions::MinConjecturedSecurity(95),
        )
        .map_err(|e| format!("STARK v2 verification failed: {:?}", e))
    })?;
    Ok(start.elapsed().as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prog(spec: &[(&str, u64)]) -> Vec<Instruction> {
        spec.iter()
            .map(|(op, operand)| Instruction {
                opcode: opcode_from_name(op).unwrap(),
                operand: *operand,
            })
            .collect()
    }

    /// Preimage-style guest: acc starts as private x; compute
    /// ((x^2 + in0)^2 + in1) * 3 + 7 with an ASSERT_EQR checkpoint
    /// against in2 supplied by the prover... (checkpoint needs the
    /// intermediate value, so keep it simple: no assert here).
    fn guest() -> Vec<Instruction> {
        prog(&[
            ("SQUARE", 0),
            ("ADDR", 0),
            ("SQUARE", 0),
            ("ADDR", 1),
            ("MULI", 3),
            ("ADDI", 7),
            ("MIXR", 2),
            ("INV", 0),
            ("MULR", 3),
        ])
    }

    #[test]
    fn execute_matches_manual_arithmetic() {
        let program = prog(&[("LOADI", 5), ("ADDI", 3), ("MULI", 2), ("ADDR", 0)]);
        assert_eq!(execute(&program, 999, [10, 0, 0, 0]).unwrap(), 26);
        // ASSERT_EQR + INV
        let program = prog(&[("MOVR", 0), ("ASSERT_EQR", 0), ("INV", 0), ("MULR", 0)]);
        assert_eq!(execute(&program, 0, [7, 0, 0, 0]).unwrap(), 1);
        assert!(execute(&prog(&[("INV", 0)]), 0, [0; 4]).is_err());
    }

    #[test]
    fn prove_and_verify_private_witness() {
        let program = guest();
        let inputs = [11, 13, 17, 19];
        let outcome = prove(&program, 42, false, inputs).unwrap();
        assert_eq!(outcome.output, execute(&program, 42, inputs).unwrap());
        assert!(outcome.proof_bytes.len() > 1024);
        let verify_ms = verify_proof(
            &program,
            Some(&outcome.program_id),
            None, // initial acc is private
            inputs,
            outcome.output,
            &outcome.proof_bytes,
        )
        .unwrap();
        println!(
            "zkvm guest: proof {} bytes, prove {} ms, verify {} ms",
            outcome.proof_bytes.len(),
            outcome.prove_time_ms,
            verify_ms
        );
    }

    #[test]
    fn tampered_wrong_program_and_wrong_inputs_rejected() {
        let program = guest();
        let inputs = [11, 13, 17, 19];
        let outcome = prove(&program, 42, false, inputs).unwrap();

        // Tampered proof bytes.
        let mut tampered = outcome.proof_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(verify_proof(&program, None, None, inputs, outcome.output, &tampered).is_err());

        // Fake placeholder proofs.
        for fake in [&[1u8, 2, 3][..], &[0u8; 64][..], &[][..]] {
            assert!(verify_proof(&program, None, None, inputs, outcome.output, fake).is_err());
        }

        // Wrong public output.
        assert!(verify_proof(
            &program,
            None,
            None,
            inputs,
            outcome.output + 1,
            &outcome.proof_bytes,
        )
        .is_err());

        // Wrong public inputs.
        assert!(verify_proof(
            &program,
            None,
            None,
            [12, 13, 17, 19],
            outcome.output,
            &outcome.proof_bytes,
        )
        .is_err());

        // Different program (same shape, one operand changed):
        // program_id mismatch and AIR mismatch both reject.
        let other = prog(&[
            ("SQUARE", 0),
            ("ADDR", 0),
            ("SQUARE", 0),
            ("ADDR", 1),
            ("MULI", 4),
            ("ADDI", 7),
            ("MIXR", 2),
            ("INV", 0),
            ("MULR", 3),
        ]);
        assert!(verify_proof(
            &other,
            Some(&outcome.program_id),
            None,
            inputs,
            outcome.output,
            &outcome.proof_bytes,
        )
        .is_err());
        assert!(verify_proof(
            &other,
            None,
            None,
            inputs,
            outcome.output,
            &outcome.proof_bytes,
        )
        .is_err());
    }

    #[test]
    fn varied_programs_prove_and_verify() {
        // Degree stabilizers + epilogue must make proving work
        // for trivial and longer programs, incl. zero inputs.
        let cases: Vec<Vec<Instruction>> = vec![
            prog(&[("NOP", 0)]),
            prog(&[("LOADI", 12345)]),
            prog(&[("MOVR", 3), ("ASSERT_EQR", 3)]),
            (0..200)
                .map(|i| Instruction {
                    opcode: OP_ADDI,
                    operand: i,
                })
                .collect(),
        ];
        for program in cases {
            let outcome = prove(&program, 7, false, [0, 0, 0, 0]).unwrap();
            assert!(verify_proof(
                &program,
                None,
                None,
                [0, 0, 0, 0],
                outcome.output,
                &outcome.proof_bytes
            )
            .is_ok());
        }
    }

    #[test]
    fn public_initial_acc_is_bound() {
        let program = prog(&[("ADDI", 1), ("SQUARE", 0)]);
        let outcome = prove(&program, 9, true, [0; 4]).unwrap();
        assert_eq!(outcome.output, 100);
        assert!(verify_proof(&program, None, Some(9), [0; 4], 100, &outcome.proof_bytes).is_ok());
        // Claiming a different public starting value rejects.
        assert!(verify_proof(&program, None, Some(10), [0; 4], 100, &outcome.proof_bytes).is_err());
    }
    // ---- Phase 6 v2 tests ----

    fn fib_program() -> Vec<Instruction> {
        // mem[0]=a (from private initial acc), mem[1]=b, mem[2]=counter
        prog(&[
            ("STORE", 0),
            ("LOADI", 0),
            ("LOAD", 2),
            ("JZ", 15),
            ("LOAD", 0),
            ("ADDM", 1),
            ("STORE", 3),
            ("LOAD", 1),
            ("STORE", 0),
            ("LOAD", 3),
            ("STORE", 1),
            ("LOAD", 2),
            ("ADDI", MODULUS - 1),
            ("STORE", 2),
            ("JMP", 2),
            ("LOAD", 0),
            ("HALT", 0),
        ])
    }

    #[test]
    fn v2_fibonacci_loop_prove_verify() {
        let program = fib_program();
        let mut mem = [0u64; MEM_CELLS];
        mem[1] = 1;
        mem[2] = 25;
        let mask = [true; MEM_CELLS];
        let exec = execute_v2(&program, 1, [0; 4], mem).unwrap();
        // Mirror: a=1,b=1, 25 iterations of (a,b)->(b,a+b).
        let (mut a, mut b) = (1u64, 1u64);
        for _ in 0..25 {
            let t = fe_add(a, b);
            a = b;
            b = t;
        }
        assert_eq!(exec.output, a);
        assert!(exec.steps > 300, "steps={}", exec.steps);
        let outcome = prove_v2(&program, 1, false, [0; 4], mem, mask).unwrap();
        assert_eq!(outcome.output, a);
        let verify_ms = verify_proof_v2(
            &program,
            Some(&outcome.program_id),
            None,
            [0; 4],
            outcome.output,
            mem,
            mask,
            &outcome.proof_bytes,
        )
        .unwrap();
        println!(
            "zkvm v2 fib25: steps={} proof={}B prove={}ms verify={}ms output={}",
            exec.steps,
            outcome.proof_bytes.len(),
            outcome.prove_time_ms,
            verify_ms,
            outcome.output
        );
        // Tamper / wrong output / wrong public memory / wrong program.
        let mut tampered = outcome.proof_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(verify_proof_v2(&program, None, None, [0; 4], a, mem, mask, &tampered).is_err());
        assert!(verify_proof_v2(
            &program,
            None,
            None,
            [0; 4],
            a + 1,
            mem,
            mask,
            &outcome.proof_bytes
        )
        .is_err());
        let mut wrong_mem = mem;
        wrong_mem[2] = 24;
        assert!(verify_proof_v2(
            &program,
            None,
            None,
            [0; 4],
            a,
            wrong_mem,
            mask,
            &outcome.proof_bytes
        )
        .is_err());
        let mut other = program.clone();
        other[12].operand = MODULUS - 2;
        assert!(verify_proof_v2(
            &other,
            Some(&outcome.program_id),
            None,
            [0; 4],
            a,
            mem,
            mask,
            &outcome.proof_bytes,
        )
        .is_err());
        assert!(verify_proof_v2(
            &other,
            None,
            None,
            [0; 4],
            a,
            mem,
            mask,
            &outcome.proof_bytes
        )
        .is_err());
        // Fake proofs rejected.
        assert!(verify_proof_v2(&program, None, None, [0; 4], a, mem, mask, &[1, 2, 3]).is_err());
    }

    #[test]
    fn v2_memory_indirect_prove_verify() {
        // Store i^2 at mem[8+i] for i in 0..5 via SETADDR/STOREIND,
        // then sum mem[8..13] = 30.
        let program = prog(&[
            ("LOADI", 0),
            ("STORE", 2),
            ("LOAD", 2),
            ("ADDI", MODULUS - 5),
            ("JZ", 17),
            ("LOAD", 2),
            ("SQUARE", 0),
            ("STORE", 3),
            ("LOAD", 2),
            ("ADDI", 8),
            ("SETADDR", 0),
            ("LOAD", 3),
            ("STOREIND", 0),
            ("LOAD", 2),
            ("ADDI", 1),
            ("STORE", 2),
            ("JMP", 2),
            ("LOAD", 8),
            ("ADDM", 9),
            ("ADDM", 10),
            ("ADDM", 11),
            ("ADDM", 12),
            ("HALT", 0),
        ]);
        let mem = [0u64; MEM_CELLS];
        let mask = [true; MEM_CELLS];
        let exec = execute_v2(&program, 7, [0; 4], mem).unwrap();
        assert_eq!(exec.output, 30);
        assert_eq!(&exec.final_mem[8..13], &[0, 1, 4, 9, 16]);
        let outcome = prove_v2(&program, 7, false, [0; 4], mem, mask).unwrap();
        assert_eq!(outcome.output, 30);
        let verify_ms = verify_proof_v2(
            &program,
            Some(&outcome.program_id),
            None,
            [0; 4],
            30,
            mem,
            mask,
            &outcome.proof_bytes,
        )
        .unwrap();
        println!(
            "zkvm v2 memory: steps={} proof={}B prove={}ms verify={}ms",
            exec.steps,
            outcome.proof_bytes.len(),
            outcome.prove_time_ms,
            verify_ms
        );
        assert!(verify_proof_v2(
            &program,
            None,
            None,
            [0; 4],
            31,
            mem,
            mask,
            &outcome.proof_bytes
        )
        .is_err());
    }

    #[test]
    fn v2_execute_edges() {
        // Branch not taken / taken, fall-off-end halt, step cap,
        // bad jump target, indirect out of range, v1 rejects v2 ops.
        let p = prog(&[("LOADI", 5), ("JZ", 3), ("ADDI", 1), ("HALT", 0)]);
        assert_eq!(execute_v2(&p, 0, [0; 4], [0; MEM_CELLS]).unwrap().output, 6);
        let p = prog(&[("LOADI", 0), ("JZ", 3), ("ADDI", 1), ("HALT", 0)]);
        assert_eq!(execute_v2(&p, 0, [0; 4], [0; MEM_CELLS]).unwrap().output, 0);
        let p = prog(&[("ADDI", 3)]); // falls off end -> implicit HALT
        assert_eq!(execute_v2(&p, 4, [0; 4], [0; MEM_CELLS]).unwrap().output, 7);
        let p = prog(&[("JMP", 0)]); // infinite loop -> step cap
        assert!(execute_v2(&p, 0, [0; 4], [0; MEM_CELLS]).is_err());
        let p = prog(&[("JMP", 5), ("HALT", 0)]);
        assert!(execute_v2(&p, 0, [0; 4], [0; MEM_CELLS]).is_err());
        let p = prog(&[("LOADI", 99), ("SETADDR", 0), ("LOADIND", 0), ("HALT", 0)]);
        assert!(execute_v2(&p, 0, [0; 4], [0; MEM_CELLS]).is_err());
        assert!(execute(&fib_program(), 1, [0; 4]).is_err());
        assert!(prove(&fib_program(), 1, false, [0; 4]).is_err());
    }

    /// Phase 7: 256-instruction v2 program (wide AIR) proves and
    /// verifies; jump target beyond the old 64 limit executes.
    #[test]
    fn v2_wide_256_instruction_program_proves_and_verifies() {
        let mut program: Vec<Instruction> = (0..255)
            .map(|_| Instruction {
                opcode: OP_ADDI,
                operand: 1,
            })
            .collect();
        program.push(Instruction {
            opcode: OP_HALT,
            operand: 0,
        });
        assert_eq!(program.len(), MAX_V2_PROGRAM_LEN);
        let exec = execute_v2(&program, 0, [0; 4], [0; MEM_CELLS]).unwrap();
        assert_eq!(exec.output, 255);
        assert_eq!(exec.steps, 256);
        let mask = [true; MEM_CELLS];
        let outcome = prove_v2(&program, 0, false, [0; 4], [0; MEM_CELLS], mask).unwrap();
        assert_eq!(outcome.output, 255);
        let verify_ms = verify_proof_v2(
            &program,
            Some(&outcome.program_id),
            None,
            [0; 4],
            255,
            [0; MEM_CELLS],
            mask,
            &outcome.proof_bytes,
        )
        .unwrap();
        println!(
            "zkvm v2 wide: program=256 proof={}B prove={}ms verify={}ms",
            outcome.proof_bytes.len(),
            outcome.prove_time_ms,
            verify_ms
        );
        // Wrong output rejected on the wide AIR too.
        assert!(verify_proof_v2(
            &program,
            None,
            None,
            [0; 4],
            254,
            [0; MEM_CELLS],
            mask,
            &outcome.proof_bytes
        )
        .is_err());
        // Jump beyond the phase-6 limit: JMP 200, HALT padding, ADDI+HALT.
        let mut jump_prog = vec![Instruction {
            opcode: OP_JMP,
            operand: 200,
        }];
        jump_prog.resize(
            200,
            Instruction {
                opcode: OP_HALT,
                operand: 0,
            },
        );
        jump_prog.push(Instruction {
            opcode: OP_ADDI,
            operand: 7,
        });
        jump_prog.push(Instruction {
            opcode: OP_HALT,
            operand: 0,
        });
        assert_eq!(
            execute_v2(&jump_prog, 0, [0; 4], [0; MEM_CELLS])
                .unwrap()
                .output,
            7
        );
    }

    /// Phase 7: degenerate traces (constant accumulator) and
    /// invalid/empty/oversized programs return Err, never panic.
    #[test]
    fn degenerate_and_invalid_programs_never_panic() {
        // Constant acc, never zero: the phase-6 debug-prover panic case.
        let p = prog(&[("LOADI", 5), ("HALT", 0)]);
        match prove_v2(&p, 5, false, [0; 4], [0; MEM_CELLS], [true; MEM_CELLS]) {
            Ok(outcome) => {
                assert_eq!(outcome.output, 5);
                verify_proof_v2(
                    &p,
                    None,
                    None,
                    [0; 4],
                    5,
                    [0; MEM_CELLS],
                    [true; MEM_CELLS],
                    &outcome.proof_bytes,
                )
                .unwrap();
            }
            Err(e) => assert!(
                e.contains("panicked") || e.contains("failed"),
                "unexpected error: {}",
                e
            ),
        }
        // v1 constant-accumulator program.
        let p1 = prog(&[("NOP", 0)]);
        match prove(&p1, 7, false, [0; 4]) {
            Ok(outcome) => assert_eq!(outcome.output, 7),
            Err(e) => assert!(e.contains("panicked") || e.contains("failed")),
        }
        // Empty / oversized / unknown opcode / bad jump / bad mem /
        // INV of zero: all graceful Err.
        assert!(prove_v2(&[], 0, false, [0; 4], [0; MEM_CELLS], [true; MEM_CELLS]).is_err());
        assert!(execute_v2(&[], 0, [0; 4], [0; MEM_CELLS]).is_err());
        let oversized = vec![
            Instruction {
                opcode: OP_NOP,
                operand: 0
            };
            257
        ];
        assert!(validate_program_v2(&oversized).is_err());
        assert!(prove_v2(
            &oversized,
            0,
            false,
            [0; 4],
            [0; MEM_CELLS],
            [true; MEM_CELLS]
        )
        .is_err());
        let unknown = vec![Instruction {
            opcode: 99,
            operand: 0,
        }];
        assert!(execute_v2(&unknown, 0, [0; 4], [0; MEM_CELLS]).is_err());
        let bad_mem = prog(&[("LOAD", 32), ("HALT", 0)]);
        assert!(execute_v2(&bad_mem, 0, [0; 4], [0; MEM_CELLS]).is_err());
        let inv_zero = prog(&[("LOADI", 0), ("INV", 0), ("HALT", 0)]);
        assert!(prove_v2(
            &inv_zero,
            0,
            false,
            [0; 4],
            [0; MEM_CELLS],
            [true; MEM_CELLS]
        )
        .is_err());
        // 256-instruction program not ending in HALT is rejected.
        let no_halt = vec![
            Instruction {
                opcode: OP_ADDI,
                operand: 1
            };
            256
        ];
        assert!(validate_program_v2(&no_halt).is_err());
    }

    #[test]
    fn c3_14_malformed_proof_width_and_size_return_err_without_panic() {
        let p_v1 = vec![Instruction {
            opcode: OP_ADDI,
            operand: 1,
        }];
        let out_v1 = prove(&p_v1, 2, false, [0; 4]).unwrap();
        let p_v2 = fib_program();
        let mut mem = [0u64; MEM_CELLS];
        mem[1] = 1;
        mem[2] = 5;
        let mask = [true; MEM_CELLS];
        let out_v2 = prove_v2(&p_v2, 1, false, [0; 4], mem, mask).unwrap();
        let err1 = verify_proof(&p_v1, None, None, [0; 4], 3, &out_v2.proof_bytes).unwrap_err();
        assert!(err1.contains("trace width"), "unexpected: {}", err1);
        let err2 = verify_proof_v2(
            &p_v2,
            None,
            None,
            [0; 4],
            out_v2.output,
            mem,
            mask,
            &out_v1.proof_bytes,
        )
        .unwrap_err();
        assert!(err2.contains("trace width"), "unexpected: {}", err2);
        let huge = vec![0xabu8; MAX_STARK_PROOF_BYTES + 1];
        assert!(verify_proof(&p_v1, None, None, [0; 4], 3, &huge).is_err());
    }
}
