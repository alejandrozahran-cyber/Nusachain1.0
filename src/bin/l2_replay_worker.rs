//! Offline, bounded observation worker. No network, signing, RPC or keys.
//! A computed result is NOT proof of the provenance/completeness of prestate.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use nusa_vm::{
    compute_state_root, execute_l2_transaction, L2State, L2StateSnapshot, NusaVM,
    DEFAULT_FUEL_LIMIT,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

const PROTOCOL: &str = "zarax-l2-replay-v1";
const REQUEST_DOMAIN: &[u8] = b"zarax-l2-replay-request:v1\0";
const MAX_REQUEST: usize = 32 * 1024 * 1024;
const MAX_RAW: usize = 16 * 1024 * 1024;
const MAX_TX: usize = 1000;
const MAX_DATA: usize = 256 * 1024;
const MAX_ENTRIES: usize = 100_000;
// Worker-only coverage limits. Not consensus acceptance rules.
const MAX_WORKING_RAW: usize = 48 * 1024 * 1024;
const MAX_WORKING_ENTRIES: usize = 200_000;
const MAX_OUTPUT_RAW: usize = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreState {
    balances: BTreeMap<String, String>,
    storage: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transaction {
    hash: String,
    from: String,
    to: String,
    value: String,
    data_b64: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: String,
    request_id: String,
    rules_fingerprint: String,
    prev_root: String,
    pre_state: PreState,
    transactions: Vec<Transaction>,
}

// Binds the local worker source, interpreter source, manifest and dependency
// lock. Operators must independently pin the expected release and executable
// digest; a self-reported fingerprint is not attestation or reproducibility.
fn rules_fingerprint() -> String {
    let mut h = Sha256::new();
    h.update(b"zarax-l2-worker-rules:v1\0");
    for part in [
        include_bytes!("l2_replay_worker.rs").as_slice(),
        include_bytes!("../../l2-vm/src/lib.rs").as_slice(),
        include_bytes!("../../l2-vm/Cargo.toml").as_slice(),
        include_bytes!("../../Cargo.lock").as_slice(),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}
fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn decimal(s: &str) -> Option<u128> {
    if s.is_empty()
        || s.len() > 39
        || !s.bytes().all(|x| x.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}
fn bounded_str(s: &str, max: usize, empty: bool) -> bool {
    s.len() <= max && (empty || !s.is_empty())
}
fn charge(total: &mut usize, n: usize, max: usize) -> Option<()> {
    *total = total.checked_add(n)?;
    (*total <= max).then_some(())
}
fn canonical(mut obj: Value) -> Option<Vec<u8>> {
    obj.sort_all_objects();
    serde_json::to_vec(&obj).ok()
}

fn validated(raw: &[u8]) -> Option<(Request, Vec<Vec<u8>>)> {
    if raw.len() > MAX_REQUEST {
        return None;
    }
    let mut doc: Value = serde_json::from_slice(raw).ok()?;
    // Strictly canonical bytes also reject duplicate decoded keys, alternate
    // escapes, trailing bytes and noncanonical ordering before execution.
    if canonical(doc.clone())?.as_slice() != raw {
        return None;
    }
    let r: Request = serde_json::from_value(doc.clone()).ok()?;
    if r.protocol != PROTOCOL
        || r.rules_fingerprint != rules_fingerprint()
        || !hex64(&r.request_id)
        || !(r.prev_root == "genesis_root" || hex64(&r.prev_root))
    {
        return None;
    }
    doc.as_object_mut()?.remove("request_id")?;
    let mut h = Sha256::new();
    h.update(REQUEST_DOMAIN);
    h.update(canonical(doc)?);
    if hex::encode(h.finalize()) != r.request_id {
        return None;
    }
    if r.transactions.is_empty()
        || r.transactions.len() > MAX_TX
        || r.pre_state
            .balances
            .len()
            .checked_add(r.pre_state.storage.len())?
            > MAX_ENTRIES
    {
        return None;
    }
    let mut raw_size = 0usize;
    for (k, v) in &r.pre_state.balances {
        if !bounded_str(k, 256, false) || decimal(v).is_none() {
            return None;
        }
        charge(&mut raw_size, k.len(), MAX_RAW)?;
        charge(&mut raw_size, v.len(), MAX_RAW)?;
    }
    for (k, v) in &r.pre_state.storage {
        if !bounded_str(k, 66 * 1024, false) || !bounded_str(v, 64 * 1024, true) {
            return None;
        }
        charge(&mut raw_size, k.len(), MAX_RAW)?;
        charge(&mut raw_size, v.len(), MAX_RAW)?;
    }
    let mut hashes = BTreeSet::new();
    let mut data = Vec::new();
    for tx in &r.transactions {
        if !bounded_str(&tx.hash, 128, false)
            || !hashes.insert(&tx.hash)
            || !bounded_str(&tx.from, 256, false)
            || !bounded_str(&tx.to, 256, false)
            || decimal(&tx.value).is_none()
            || tx.data_b64.len() > 4 * MAX_DATA.div_ceil(3)
        {
            return None;
        }
        for n in [tx.hash.len(), tx.from.len(), tx.to.len(), tx.value.len()] {
            charge(&mut raw_size, n, MAX_RAW)?;
        }
        let bytes = STANDARD.decode(&tx.data_b64).ok()?;
        if bytes.len() > MAX_DATA || STANDARD.encode(&bytes) != tx.data_b64 {
            return None;
        }
        charge(&mut raw_size, bytes.len(), MAX_RAW)?;
        data.push(bytes);
    }
    Some((r, data))
}
fn working_within_budget(s: &L2State) -> bool {
    let Some(entries) = s.balances.len().checked_add(s.storage.len()) else {
        return false;
    };
    if entries > MAX_WORKING_ENTRIES {
        return false;
    }
    let mut total = 0;
    for k in s.balances.keys() {
        if charge(&mut total, k.len() + 16, MAX_WORKING_RAW).is_none() {
            return false;
        }
    }
    for (k, v) in &s.storage {
        if charge(&mut total, k.len(), MAX_WORKING_RAW)
            .and_then(|_| charge(&mut total, v.len(), MAX_WORKING_RAW))
            .is_none()
        {
            return false;
        }
    }
    true
}
fn replay(r: &Request, data: &[Vec<u8>]) -> Option<(String, u64)> {
    let mut state = L2State::from_snapshot(&L2StateSnapshot {
        balances: r.pre_state.balances.clone(),
        storage: r.pre_state.storage.clone(),
    })
    .ok()?;
    if !working_within_budget(&state) {
        return None;
    }
    let vm = NusaVM::with_fuel_limit_and_cache(DEFAULT_FUEL_LIMIT, 8);
    let mut outputs = Vec::with_capacity(data.len());
    let mut fuel = 0u64;
    let mut output_raw = 0usize;
    for (tx, bytes) in r.transactions.iter().zip(data) {
        let (out, used) = execute_l2_transaction(
            &vm,
            &mut state,
            &tx.hash,
            &tx.from,
            &tx.to,
            decimal(&tx.value)?,
            bytes,
        )
        .ok()?;
        // Any interpreter, execution or coverage error is conservatively unavailable,
        // not a typed fraud determination. Incomplete historical data cannot authorize a challenge.
        charge(&mut output_raw, tx.hash.len(), MAX_OUTPUT_RAW)?;
        charge(&mut output_raw, out.len(), MAX_OUTPUT_RAW)?;
        fuel = fuel.checked_add(used)?;
        if !working_within_budget(&state) {
            return None;
        }
        outputs.push((tx.hash.clone(), out));
    }
    Some((compute_state_root(&r.prev_root, &state, &outputs), fuel))
}
fn observation(raw: &[u8]) -> Option<Value> {
    let (r, data) = validated(raw)?;
    let (status, results) = match replay(&r, &data) {
        Some((root, fuel)) => (
            "computed",
            json!({"state_root":root,"tx_count":data.len(),"fuel_consumed":fuel}),
        ),
        None => ("unavailable", json!({"error_code":"worker_unavailable"})),
    };
    let mut out = json!({"protocol":PROTOCOL,"request_id":r.request_id,"rules_fingerprint":r.rules_fingerprint,"status":status});
    out.as_object_mut()?.extend(results.as_object()?.clone());
    Some(out)
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--rules-fingerprint"] {
        println!("{}", rules_fingerprint());
        return;
    }
    if !args.is_empty() {
        eprintln!("unsupported worker argument");
        std::process::exit(2);
    }
    let mut raw = Vec::new();
    if io::stdin()
        .take((MAX_REQUEST + 1) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        eprintln!("worker input unavailable");
        std::process::exit(2);
    }
    match observation(&raw) {
        Some(out) => println!("{}", out),
        None => {
            eprintln!("worker request invalid or unsupported");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn body(txs: Vec<Value>) -> Value {
        json!({"protocol":PROTOCOL,"rules_fingerprint":rules_fingerprint(),"prev_root":"genesis_root","pre_state":{"balances":{"alice":"7"},"storage":{}},"transactions":txs})
    }
    fn tx(hash: &str, to: &str, value: &str, data: &[u8]) -> Value {
        json!({"hash":hash,"from":"alice","to":to,"value":value,"data_b64":STANDARD.encode(data)})
    }
    fn wire(mut doc: Value) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(REQUEST_DOMAIN);
        h.update(canonical(doc.clone()).unwrap());
        doc["request_id"] = Value::String(hex::encode(h.finalize()));
        canonical(doc).unwrap()
    }
    #[test]
    fn valid_mixed_replay_uses_shared_root() {
        let input = wire(body(vec![
            tx("a", "bob", "3", b""),
            tx("b", "bob", "0", b"abc"),
        ]));
        let out = observation(&input).unwrap();
        let mut state = L2State::default();
        state.balances.insert("alice".into(), 4);
        state.balances.insert("bob".into(), 3);
        let h = blake3::hash(b"abc").to_hex().to_string();
        state.storage.insert("tx:b:data".into(), h.clone());
        let root = compute_state_root(
            "genesis_root",
            &state,
            &[
                ("a".into(), "transfer:3".into()),
                ("b".into(), format!("data:{h}")),
            ],
        );
        assert_eq!(out["state_root"], root);
        assert_eq!(out["tx_count"], 2);
    }
    #[test]
    fn fail_closed_bad_identity_duplicate_and_over_limit() {
        assert!(observation(&wire(body(vec![
            tx("a", "bob", "0", b""),
            tx("a", "bob", "0", b"")
        ])))
        .is_none());
        let mut wrong = body(vec![tx("a", "bob", "0", b"")]);
        wrong["rules_fingerprint"] = json!("0".repeat(64));
        assert!(observation(&wire(wrong)).is_none());
        assert!(observation(&wire(body(vec![tx("a", "bob", "07", b"")]))).is_none());
        let mut noncanonical = wire(body(vec![tx("a", "bob", "0", b"")]));
        noncanonical.push(b'\n');
        assert!(observation(&noncanonical).is_none());
        let over = wire(body(vec![tx("a", "bob", "8", b"")]));
        assert_eq!(observation(&over).unwrap()["status"], "unavailable");
    }
}
