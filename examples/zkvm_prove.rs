//! Host prover for the phase 5 zkVM (real STARK, winterfell).
//!
//! Proves the built-in preimage-style guest program with a private
//! initial accumulator, verifies the proof locally, and prints a
//! ready-to-POST `/zkvm/verify` JSON body. The private witness never
//! leaves this process; only the proof + public inputs/output do.
//!
//! Usage:
//!   cargo run --release --example zkvm_prove -- [private_input] [in0 in1 in2 in3]
//!   cargo run --release --example zkvm_prove -- 42 11 13 17 19
//!
//! Then verify against a running node:
//!   curl -s -X POST localhost:8545/zkvm/verify \
//!     -H 'content-type: application/json' -d @verify.json

#[path = "../src/rpc/zkvm_real.rs"]
mod zkvm_real;

use zkvm_real::{Instruction, InstructionJson};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parse = |i: usize, default: u64| -> u64 {
        args.get(i)
            .map(|s| {
                s.parse::<u64>()
                    .expect("arguments must be u64 field elements")
            })
            .unwrap_or(default)
    };
    let private_input = parse(0, 42);
    let inputs = [parse(1, 11), parse(2, 13), parse(3, 17), parse(4, 19)];

    // Guest: acc = x (private); acc = ((x^2 + in0)^2 + in1) * 3 + 7;
    // acc = acc^2 + in2; acc = acc^-1 * in3.
    let spec: Vec<InstructionJson> = [
        ("SQUARE", 0),
        ("ADDR", 0),
        ("SQUARE", 0),
        ("ADDR", 1),
        ("MULI", 3),
        ("ADDI", 7),
        ("MIXR", 2),
        ("INV", 0),
        ("MULR", 3),
    ]
    .iter()
    .map(|(op, operand)| InstructionJson {
        op: op.to_string(),
        operand: serde_json::json!(operand),
    })
    .collect();
    let program: Vec<Instruction> = zkvm_real::parse_program(&spec).expect("guest program");

    let outcome =
        zkvm_real::prove(&program, private_input, false, inputs).expect("STARK proving failed");
    let verify_ms = zkvm_real::verify_proof(
        &program,
        Some(&outcome.program_id),
        None,
        inputs,
        outcome.output,
        &outcome.proof_bytes,
    )
    .expect("local verification failed");

    eprintln!(
        "program_id={} output={} proof_size={}B prove={}ms verify={}ms",
        outcome.program_id,
        outcome.output,
        outcome.proof_bytes.len(),
        outcome.prove_time_ms,
        verify_ms
    );
    let body = serde_json::json!({
        "program": spec.iter().map(|i| serde_json::json!({"op": i.op, "operand": i.operand})).collect::<Vec<_>>(),
        "program_id": outcome.program_id,
        "initial_acc": null,
        "public_inputs": inputs,
        "output": outcome.output.to_string(),
        "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
    });
    println!("{}", serde_json::to_string_pretty(&body).unwrap());
}
