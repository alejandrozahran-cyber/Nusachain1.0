//! Sign one mutating module request (phase 3 signed-request auth) and
//! print the `x-nusa-*` headers plus a ready-to-run curl snippet.
//!
//! Environment:
//!   NUSA_PRIVKEY   ed25519 private key, 32 bytes hex (0x prefix optional) [required]
//!   NUSA_PATH      request path, e.g. /token/transfer [required]
//!   NUSA_METHOD    HTTP method (default: POST)
//!   NUSA_BODY      JSON request body string (default: {})
//!   NUSA_NONCE     u64 nonce (default: current unix seconds)
//!   NUSA_TIMESTAMP unix seconds (default: now)
//!
//! Example:
//!   NUSA_PRIVKEY=0x... NUSA_PATH=/token/transfer \
//!   NUSA_BODY='{"from":"nusa1...","to":"nusa1...","amount":5}' \
//!   cargo run --bin sign_module_request
//!
//! The private key is only read from the environment and never printed.

use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use nusa_chain::core::auth::{sign_request_hybrid, sign_request_with_chain_id};
use nusa_chain::core::nusa_tx::active_chain_id;
use nusa_chain::core::NusaTxV1;
use zrax_pq_signatures::ml_dsa_44;

fn fail(message: String) -> ! {
    eprintln!("error: {message}");
    exit(2);
}

fn required_env(name: &str) -> String {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => fail(format!("{name} is required")),
    }
}

fn parse_env<T: std::str::FromStr>(name: &str, default: T) -> T {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<T>()
            .unwrap_or_else(|_| fail(format!("{name} has an invalid value: {value}"))),
        _ => default,
    }
}

/// Single-quote a string for POSIX shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let privkey_hex = required_env("NUSA_PRIVKEY");
    let privkey_bytes = hex::decode(
        privkey_hex
            .trim()
            .strip_prefix("0x")
            .or_else(|| privkey_hex.trim().strip_prefix("0X"))
            .unwrap_or(privkey_hex.trim()),
    )
    .unwrap_or_else(|_| fail("NUSA_PRIVKEY is not valid hex".to_string()));
    let privkey_array: [u8; 32] = privkey_bytes
        .try_into()
        .unwrap_or_else(|_| fail("NUSA_PRIVKEY must be 32 bytes".to_string()));
    let signing_key = SigningKey::from_bytes(&privkey_array);

    let method = std::env::var("NUSA_METHOD")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "POST".to_string())
        .trim()
        .to_ascii_uppercase();

    // Sign the path exactly as the server will see it (leading slash).
    let raw_path = required_env("NUSA_PATH");
    let raw_path = raw_path.trim();
    let path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        format!("/{raw_path}")
    };

    let body = std::env::var("NUSA_BODY")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "{}".to_string());
    if serde_json::from_str::<serde_json::Value>(&body).is_err() {
        fail("NUSA_BODY is not valid JSON".to_string());
    }

    let nonce: u64 = parse_env("NUSA_NONCE", now.max(0) as u64);
    let timestamp: i64 = parse_env("NUSA_TIMESTAMP", now);
    let chain_id: u32 = parse_env("NUSA_CHAIN_ID", active_chain_id());

    let pq_pk_env = std::env::var("NUSA_PQ_PUBKEY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let pq_sk_env = std::env::var("NUSA_PQ_PRIVKEY")
        .ok()
        .filter(|v| !v.trim().is_empty());

    let (signer, headers) = match (pq_pk_env, pq_sk_env) {
        (Some(pk_hex), Some(sk_hex)) => {
            if std::env::var("NUSA_PQ_SCHEME").as_deref() != Ok("ml-dsa-44") {
                fail("set NUSA_PQ_SCHEME=ml-dsa-44; legacy Dilithium keys are retired".to_string());
            }
            let pk_bytes = hex::decode(
                pk_hex
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X"),
            )
            .unwrap_or_else(|_| fail("NUSA_PQ_PUBKEY is not valid hex".to_string()));
            let sk_bytes = hex::decode(
                sk_hex
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X"),
            )
            .unwrap_or_else(|_| fail("NUSA_PQ_PRIVKEY is not valid hex".to_string()));
            let pq_pk = ml_dsa_44::PublicKey::from_bytes(&pk_bytes)
                .unwrap_or_else(|_| fail("invalid NUSA_PQ_PUBKEY".to_string()));
            let pq_sk = ml_dsa_44::SecretKey::from_bytes(&sk_bytes)
                .unwrap_or_else(|_| fail("invalid NUSA_PQ_PRIVKEY".to_string()));
            let addr = NusaTxV1::address_from_hybrid_pubkeys(
                &signing_key.verifying_key().to_bytes(),
                pq_pk.as_bytes(),
            );
            let hdrs = sign_request_hybrid(
                &signing_key,
                &pq_pk,
                &pq_sk,
                chain_id,
                &method,
                &path,
                body.as_bytes(),
                nonce,
                timestamp,
            )
            .expect("ML-DSA signing failed");
            (addr, hdrs)
        }
        (None, None) => {
            let addr = NusaTxV1::address_from_pubkey(&signing_key.verifying_key().to_bytes());
            let hdrs = sign_request_with_chain_id(
                &signing_key,
                chain_id,
                &method,
                &path,
                body.as_bytes(),
                nonce,
                timestamp,
            );
            (addr, hdrs)
        }
        _ => fail("set both NUSA_PQ_PUBKEY and NUSA_PQ_PRIVKEY for hybrid PQ signing".to_string()),
    };

    println!("Signer: {signer}");
    println!("{method} {path}");
    println!();
    for (name, value) in &headers {
        println!("{name}: {value}");
    }
    println!();
    println!("curl:");
    let mut curl = format!(
        "curl -X {method} {} \\\n  -H 'Content-Type: application/json'",
        shell_quote(&format!("http://127.0.0.1:8080{path}"))
    );
    for (name, value) in &headers {
        curl.push_str(&format!(
            " \\\n  -H {}",
            shell_quote(&format!("{name}: {value}"))
        ));
    }
    if method != "GET" {
        curl.push_str(&format!(" \\\n  --data-raw {}", shell_quote(&body)));
    }
    println!("{curl}");
}
