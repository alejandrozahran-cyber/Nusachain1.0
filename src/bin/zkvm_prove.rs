//! Local proving CLI for the ZaraX zkVM (phase 6).
//!
//! Proving happens entirely in this process: the private witness /
//! shielded secret never leaves the machine. Output is JSON ready to
//! submit to the node's verify / shielded-withdraw endpoints.
//! (Supersedes `examples/zkvm_prove.rs`, which only proved a fixed
//! v1 guest.)
//!
//! Modes:
//!   zkvm_prove prove --program prog.json --private-input 42 \
//!       --public-inputs 11,13,17,19 [--version 1|2] \
//!       [--initial-acc-public] [--initial-mem mem.json] \
//!       [--public-mem-mask 111...0]
//!   zkvm_prove execute --program prog.json --private-input 42 ...
//!   zkvm_prove demo-fib [--iterations 25] [--private-input 1]
//!   zkvm_prove shielded-deposit [--secret-hex <32 hex>]
//!   zkvm_prove shielded-withdraw --secret-hex <32 hex> \
//!       --path path.json --recipient nusa1...
//!
//! Program file: `{"version":2,"program":[{"op":"LOAD","operand":2},
//! ...]}` or a bare instruction array (v1 unless it uses v2
//! opcodes). Operands/values may be JSON numbers or decimal strings.
//! `--private-input-file <path>` reads the private input from a file
//! instead of argv (avoids shell history). Initial memory file: JSON
//! array of up to 32 values; mask is 32 chars of 0/1 (1 = public),
//! default all public.
//!
//! Path file (from the node's shielded path endpoint):
//! `{"leaf_index":2,"siblings":["..",x10],"dirs":[0/1 x10],
//!   "root":".."}`.
//!
//! Shielded secret: bearer credential. `shielded-deposit` without
//! `--secret-hex` generates one and prints it ONCE on stderr with a
//! warning; store it like a private key. Losing it loses the deposit.

#[path = ".."]
pub mod rpc {
    #[path = "rpc/privacy.rs"]
    pub mod privacy;
    #[path = "rpc/zkvm_real.rs"]
    pub mod zkvm_real;
}

use rpc::privacy;
use rpc::zkvm_real::{self, Instruction, InstructionJson};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::process::exit;

fn fail(message: String) -> ! {
    eprintln!("error: {message}");
    exit(2);
}

struct Args {
    map: std::collections::HashMap<String, String>,
    flags: std::collections::HashSet<String>,
}

impl Args {
    fn parse(mode: &str, rest: &[String]) -> Args {
        let (values, allowed_flags): (&[&str], &[&str]) = match mode {
            "prove" | "execute" => (
                &[
                    "program",
                    "private-input",
                    "private-input-file",
                    "public-inputs",
                    "version",
                    "initial-mem",
                    "public-mem-mask",
                ],
                &["initial-acc-public"],
            ),
            "demo-fib" => (&["iterations", "private-input"], &[]),
            "shielded-deposit" => (&["secret-hex"], &[]),
            "shielded-withdraw" => (&["secret-hex", "path", "recipient"], &[]),
            _ => (&[], &[]),
        };
        let mut map = std::collections::HashMap::new();
        let mut flags = std::collections::HashSet::new();
        let mut i = 0;
        while i < rest.len() {
            let name = rest[i]
                .strip_prefix("--")
                .unwrap_or_else(|| fail("unexpected positional argument".into()));
            if map.contains_key(name) || flags.contains(name) {
                fail("duplicate CLI option".into());
            }
            if values.contains(&name) {
                if i + 1 >= rest.len() || rest[i + 1].starts_with("--") {
                    fail(format!("missing value for --{name}"));
                }
                map.insert(name.to_string(), rest[i + 1].clone());
                i += 2;
            } else if allowed_flags.contains(&name) {
                flags.insert(name.to_string());
                i += 1;
            } else {
                fail("unsupported CLI option".into());
            }
        }
        if map.contains_key("private-input") && map.contains_key("private-input-file") {
            fail("choose either --private-input or --private-input-file".into());
        }
        Args { map, flags }
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(|s| s.as_str())
    }
    fn require(&self, name: &str) -> &str {
        self.get(name)
            .unwrap_or_else(|| fail(format!("missing --{}", name)))
    }
    fn has(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

fn parse_u64(s: &str, name: &str) -> u64 {
    s.trim()
        .parse::<u64>()
        .unwrap_or_else(|_| fail(format!("{} must be a u64 field element", name)))
}

fn value_to_u64(v: &serde_json::Value, name: &str) -> u64 {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .unwrap_or_else(|| fail(format!("{} must be a u64", name))),
        serde_json::Value::String(s) => parse_u64(s, name),
        _ => fail(format!("{} must be a number or decimal string", name)),
    }
}

// These are offline artifact budgets, not VM execution/proof limits.
const MAX_PROGRAM_FILE: u64 = 512 * 1024;
const MAX_SMALL_JSON_FILE: u64 = 64 * 1024;
const MAX_PRIVATE_INPUT_FILE: u64 = 128;

fn same_regular_file(before: &Metadata, after: &Metadata) -> bool {
    if !before.is_file()
        || !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return false;
        }
    }
    true
}

fn bounded_input_file(path: &str, label: &str, maximum: u64) -> String {
    let bad = || -> ! { fail(format!("{label} must be a bounded regular UTF-8 file")) };
    let initial = fs::symlink_metadata(path).unwrap_or_else(|_| bad());
    if !initial.is_file()
        || initial.file_type().is_symlink()
        || initial.len() == 0
        || initial.len() > maximum
    {
        bad();
    }
    // Portable checks require a trusted and stable directory. Do not
    // open known FIFOs/devices or symlinks, and verify the opened identity.
    let mut file = File::open(path).unwrap_or_else(|_| bad());
    let stat = file.metadata().unwrap_or_else(|_| bad());
    if !same_regular_file(&initial, &stat) {
        bad();
    }
    let mut bytes = Vec::with_capacity(stat.len() as usize + 1);
    (&mut file)
        .take(stat.len() + 1)
        .read_to_end(&mut bytes)
        .unwrap_or_else(|_| bad());
    if bytes.len() as u64 != stat.len()
        || !same_regular_file(&stat, &file.metadata().unwrap_or_else(|_| bad()))
    {
        bad();
    }
    String::from_utf8(bytes).unwrap_or_else(|_| bad())
}

fn checked_version(version: u64) -> u8 {
    match version {
        1 => 1,
        2 => 2,
        _ => fail("version must be 1 or 2".into()),
    }
}

// Parse opaque offline JSON artifacts without silently selecting the last
// occurrence of a member. Keep serde_json's numeric/string semantics.
struct UniqueJson(serde_json::Value);

impl<'de> serde::Deserialize<'de> for UniqueJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueJson;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON with unique object members")
            }
            fn visit_bool<E: Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_i64<E: Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_u64<E: Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_f64<E: Error>(self, value: f64) -> Result<Self::Value, E> {
                let number = serde_json::Number::from_f64(value)
                    .ok_or_else(|| E::custom("nonfinite JSON number"))?;
                Ok(UniqueJson(serde_json::Value::Number(number)))
            }
            fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_string<E: Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Null))
            }
            fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(serde_json::Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(UniqueJson(value)) = seq.next_element()? {
                    items.push(value);
                }
                Ok(UniqueJson(serde_json::Value::Array(items)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = serde_json::Map::new();
                while let Some((key, UniqueJson(value))) = map.next_entry::<String, UniqueJson>()? {
                    if fields.contains_key(&key) {
                        return Err(A::Error::custom("duplicate JSON member"));
                    }
                    fields.insert(key, value);
                }
                Ok(UniqueJson(serde_json::Value::Object(fields)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn unique_file_json(text: &str, label: &str) -> serde_json::Value {
    serde_json::from_str::<UniqueJson>(text)
        .unwrap_or_else(|_| fail(format!("{label} must be valid JSON with unique members")))
        .0
}

fn load_program(args: &Args) -> (Vec<Instruction>, u8) {
    let path = args.require("program");
    let text = bounded_input_file(path, "program", MAX_PROGRAM_FILE);
    let value = unique_file_json(&text, "program file");
    let (program_json, file_version) = if let Some(arr) = value.as_array() {
        (arr.clone(), None)
    } else {
        let arr = value
            .get("program")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| fail("program file must be an array or {\"program\":[...]}".into()))
            .clone();
        let version = value.get("version").map(|v| {
            checked_version(
                v.as_u64()
                    .unwrap_or_else(|| fail("program version must be 1 or 2".into())),
            )
        });
        (arr, version)
    };
    let spec: Vec<InstructionJson> = serde_json::from_value(serde_json::Value::Array(program_json))
        .unwrap_or_else(|e| fail(format!("invalid program instructions: {}", e)));
    let program =
        zkvm_real::parse_program(&spec).unwrap_or_else(|e| fail(format!("invalid program: {}", e)));
    let version = args
        .get("version")
        .map(|v| checked_version(parse_u64(v, "version")))
        .or(file_version)
        .unwrap_or(if zkvm_real::uses_v2_opcodes(&program) {
            2
        } else {
            1
        });
    if version == 1 && (args.get("initial-mem").is_some() || args.get("public-mem-mask").is_some())
    {
        fail("memory options require version 2".into());
    }
    (program, version)
}

fn private_input(args: &Args) -> u64 {
    if let Some(path) = args.get("private-input-file") {
        let text = bounded_input_file(path, "private input", MAX_PRIVATE_INPUT_FILE);
        parse_u64(&text, "private-input")
    } else if let Some(v) = args.get("private-input") {
        parse_u64(v, "private-input")
    } else {
        0
    }
}

fn public_inputs(args: &Args) -> [u64; 4] {
    let mut inputs = [0u64; 4];
    if let Some(spec) = args.get("public-inputs") {
        let parts: Vec<&str> = spec.split(',').collect();
        if parts.len() > 4 {
            fail("public-inputs has more than 4 entries".into());
        }
        for (i, part) in parts.iter().enumerate() {
            inputs[i] = parse_u64(part, "public-inputs");
        }
    }
    inputs
}

fn initial_mem(args: &Args) -> ([u64; zkvm_real::MEM_CELLS], [bool; zkvm_real::MEM_CELLS]) {
    let mut mem = [0u64; zkvm_real::MEM_CELLS];
    let mut mask = [true; zkvm_real::MEM_CELLS];
    if let Some(path) = args.get("initial-mem") {
        let text = bounded_input_file(path, "initial-mem", MAX_SMALL_JSON_FILE);
        let value = unique_file_json(&text, "initial-mem file");
        let arr = value
            .as_array()
            .unwrap_or_else(|| fail("initial-mem must be a JSON array".into()));
        if arr.len() > zkvm_real::MEM_CELLS {
            fail(format!(
                "initial-mem has {} entries, max {}",
                arr.len(),
                zkvm_real::MEM_CELLS
            ));
        }
        for (i, v) in arr.iter().enumerate() {
            mem[i] = value_to_u64(v, "initial-mem");
        }
    }
    if let Some(spec) = args.get("public-mem-mask") {
        let chars: Vec<char> = spec.chars().collect();
        if chars.len() != zkvm_real::MEM_CELLS || chars.iter().any(|c| *c != '0' && *c != '1') {
            fail(format!(
                "public-mem-mask must be {} chars of 0/1",
                zkvm_real::MEM_CELLS
            ));
        }
        for (i, c) in chars.iter().enumerate() {
            mask[i] = *c == '1';
        }
    }
    (mem, mask)
}

fn program_json(program: &[Instruction]) -> serde_json::Value {
    serde_json::Value::Array(
        program
            .iter()
            .map(|i| {
                serde_json::json!({
                    "op": zkvm_real::opcode_name(i.opcode).unwrap_or("NOP"),
                    "operand": i.operand.to_string(),
                })
            })
            .collect(),
    )
}

fn cmd_prove(args: &Args, prove: bool) {
    let (program, version) = load_program(args);
    let initial_acc = private_input(args);
    let initial_acc_public = args.has("initial-acc-public");
    let inputs = public_inputs(args);
    if version == 1 {
        if prove {
            let outcome = zkvm_real::prove(&program, initial_acc, initial_acc_public, inputs)
                .unwrap_or_else(|e| fail(e));
            eprintln!(
                "v1 program_id={} output={} proof={}B prove={}ms",
                outcome.program_id,
                outcome.output,
                outcome.proof_bytes.len(),
                outcome.prove_time_ms
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": 1,
                    "program": program_json(&program),
                    "program_id": outcome.program_id,
                    "initial_acc": if initial_acc_public { serde_json::json!(initial_acc.to_string()) } else { serde_json::Value::Null },
                    "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                    "output": outcome.output.to_string(),
                    "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
                    "proof_size": outcome.proof_bytes.len(),
                    "prove_time_ms": outcome.prove_time_ms,
                }))
                .unwrap()
            );
        } else {
            let output =
                zkvm_real::execute(&program, initial_acc, inputs).unwrap_or_else(|e| fail(e));
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": 1,
                    "program_id": zkvm_real::program_id(&program),
                    "output": output.to_string(),
                }))
                .unwrap()
            );
        }
    } else {
        let (mem, mask) = initial_mem(args);
        if prove {
            let outcome =
                zkvm_real::prove_v2(&program, initial_acc, initial_acc_public, inputs, mem, mask)
                    .unwrap_or_else(|e| fail(e));
            eprintln!(
                "v2 program_id={} output={} proof={}B prove={}ms",
                outcome.program_id,
                outcome.output,
                outcome.proof_bytes.len(),
                outcome.prove_time_ms
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": 2,
                    "program": program_json(&program),
                    "program_id": outcome.program_id,
                    "initial_acc": if initial_acc_public { serde_json::json!(initial_acc.to_string()) } else { serde_json::Value::Null },
                    "public_inputs": inputs.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                    "output": outcome.output.to_string(),
                    "initial_mem": (0..zkvm_real::MEM_CELLS).map(|i| if mask[i] { mem[i].to_string() } else { "0".to_string() }).collect::<Vec<_>>(),
                    "public_mem_mask": mask.to_vec(),
                    "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
                    "proof_size": outcome.proof_bytes.len(),
                    "prove_time_ms": outcome.prove_time_ms,
                }))
                .unwrap()
            );
        } else {
            let exec = zkvm_real::execute_v2(&program, initial_acc, inputs, mem)
                .unwrap_or_else(|e| fail(e));
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": 2,
                    "program_id": zkvm_real::program_id_v2(&program),
                    "output": exec.output.to_string(),
                    "steps": exec.steps,
                }))
                .unwrap()
            );
        }
    }
}

fn cmd_demo_fib(args: &Args) {
    let iterations = args
        .get("iterations")
        .map(|v| parse_u64(v, "iterations"))
        .unwrap_or(25);
    let private = args
        .get("private-input")
        .map(|v| parse_u64(v, "private-input"))
        .unwrap_or(1);
    use zkvm_real::*;
    let spec: &[(u8, u64)] = &[
        (OP_STORE, 0),
        (OP_LOADI, 0),
        (OP_LOAD, 2),
        (OP_JZ, 15),
        (OP_LOAD, 0),
        (OP_ADDM, 1),
        (OP_STORE, 3),
        (OP_LOAD, 1),
        (OP_STORE, 0),
        (OP_LOAD, 3),
        (OP_STORE, 1),
        (OP_LOAD, 2),
        (OP_ADDI, MODULUS - 1),
        (OP_STORE, 2),
        (OP_JMP, 2),
        (OP_LOAD, 0),
        (OP_HALT, 0),
    ];
    let program: Vec<Instruction> = spec
        .iter()
        .map(|(opcode, operand)| Instruction {
            opcode: *opcode,
            operand: *operand,
        })
        .collect();
    let mut mem = [0u64; MEM_CELLS];
    mem[1] = 1;
    mem[2] = iterations;
    let mask = [true; MEM_CELLS];
    let outcome = prove_v2(&program, private, false, [0; 4], mem, mask).unwrap_or_else(|e| fail(e));
    eprintln!(
        "fib iterations={} output={} proof={}B prove={}ms",
        iterations,
        outcome.output,
        outcome.proof_bytes.len(),
        outcome.prove_time_ms
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "program": program_json(&program),
            "program_id": outcome.program_id,
            "initial_acc": null,
            "public_inputs": ["0", "0", "0", "0"],
            "output": outcome.output.to_string(),
            "initial_mem": mem.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            "public_mem_mask": mask.to_vec(),
            "proof_hex": format!("0x{}", hex::encode(&outcome.proof_bytes)),
            "proof_size": outcome.proof_bytes.len(),
            "prove_time_ms": outcome.prove_time_ms,
        }))
        .unwrap()
    );
}

fn cmd_shielded_deposit(args: &Args) {
    let (secret, generated) = match args.get("secret-hex") {
        Some(hex_str) => (
            privacy::secret_from_hex(hex_str).unwrap_or_else(|e| fail(e)),
            false,
        ),
        None => (privacy::generate_secret().unwrap_or_else(|e| fail(e)), true),
    };
    if generated {
        eprintln!(
            "WARNING: generated shielded secret (shown once, store like a private key; \
             losing it loses the deposit): {}",
            privacy::secret_to_hex(secret)
        );
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "commitment": privacy::algebraic_leaf(secret).to_string(),
            "hash_commitment": hex::encode(privacy::hash_commitment(secret, privacy::denomination_from_env())),
            "auth_pubkey": hex::encode(privacy::auth_pubkey(secret, privacy::denomination_from_env())),
            "denomination": privacy::denomination_from_env().to_string(),
        }))
        .unwrap()
    );
}

fn cmd_shielded_withdraw(args: &Args) {
    let secret = privacy::secret_from_hex(args.require("secret-hex")).unwrap_or_else(|e| fail(e));
    let recipient = args.require("recipient").to_string();
    let path_file = args.require("path");
    let text = bounded_input_file(path_file, "path", MAX_SMALL_JSON_FILE);
    let value = unique_file_json(&text, "path file");
    let siblings_json = value
        .get("siblings")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| fail("path file missing siblings array".into()));
    let dirs_json = value
        .get("dirs")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| fail("path file missing dirs array".into()));
    if siblings_json.len() != privacy::SHIELDED_TREE_DEPTH
        || dirs_json.len() != privacy::SHIELDED_TREE_DEPTH
    {
        fail(format!(
            "path siblings/dirs must have {} entries",
            privacy::SHIELDED_TREE_DEPTH
        ));
    }
    let mut siblings = [0u64; privacy::SHIELDED_TREE_DEPTH];
    let mut dirs = [0u64; privacy::SHIELDED_TREE_DEPTH];
    for i in 0..privacy::SHIELDED_TREE_DEPTH {
        siblings[i] = value_to_u64(&siblings_json[i], "siblings");
        dirs[i] = value_to_u64(&dirs_json[i], "dirs");
        if dirs[i] > 1 {
            fail("path dirs entries must be 0 or 1".into());
        }
    }
    let root = value
        .get("root")
        .map(|v| value_to_u64(v, "root"))
        .unwrap_or_else(|| fail("path file missing root".into()));
    let leaf_index = value
        .get("leaf_index")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let path = privacy::MerklePath {
        leaf_index,
        siblings,
        dirs,
        root,
    };
    let proof =
        privacy::prove_withdraw(secret, &path, &recipient, privacy::denomination_from_env())
            .unwrap_or_else(|e| fail(e));
    eprintln!(
        "shielded withdraw proof={}B prove={}ms (secret stayed local)",
        proof.proof_bytes.len(),
        proof.prove_time_ms
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "root": proof.root.to_string(),
            "nullifier": proof.nullifier.to_string(),
            "recipient": proof.recipient,
            "leaf_index": proof.leaf_index,
            "auth_signature": hex::encode(proof.auth_signature),
            "program_id": proof.program_id,
            "proof_hex": format!("0x{}", hex::encode(&proof.proof_bytes)),
            "proof_size": proof.proof_bytes.len(),
            "prove_time_ms": proof.prove_time_ms,
        }))
        .unwrap()
    );
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mode = argv.first().map(|s| s.as_str()).unwrap_or("");
    let args = Args::parse(mode, &argv[1.min(argv.len())..]);
    match mode {
        "prove" => cmd_prove(&args, true),
        "execute" => cmd_prove(&args, false),
        "demo-fib" => cmd_demo_fib(&args),
        "shielded-deposit" => cmd_shielded_deposit(&args),
        "shielded-withdraw" => cmd_shielded_withdraw(&args),
        _ => {
            eprintln!(
                "usage: zkvm_prove <prove|execute|demo-fib|shielded-deposit|shielded-withdraw> [options]\n\
                 see the file header (src/bin/zkvm_prove.rs) for mode options"
            );
            exit(2);
        }
    }
}
