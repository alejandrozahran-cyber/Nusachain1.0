use ed25519_dalek::SigningKey;
use nusa_chain::core::nusa_tx::sign_nusa_tx_pq;
use nusa_chain::core::nusa_tx::NUSA_CHAIN_ID;
use nusa_chain::core::{sign_nusa_tx, NusaTxV1};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;
use zrax_pq_signatures::ml_dsa_44;

fn parse_env_u128(key: &str, default: u128) -> u128 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u128>().ok())
        .unwrap_or(default)
}

fn parse_env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_hex_env(key: &str) -> Option<Vec<u8>> {
    std::env::var(key)
        .ok()
        .map(|v| hex::decode(v.trim_start_matches("0x")).expect("invalid hex"))
}

/// Private keys are never printed by default (audit v2, batch 5).
/// They are written to $NUSA_KEY_OUT with mode 0600 when set, or
/// printed only when NUSA_PRINT_PRIVATE_KEY=true is set explicitly
/// (with a warning on stderr).
fn emit_private_keys(pairs: &[(&str, String)]) {
    if let Ok(path) = std::env::var("NUSA_KEY_OUT") {
        let mut body = String::new();
        for (label, value) in pairs {
            body.push_str(&format!("{}=0x{}\n", label, value));
        }
        std::fs::write(&path, body).expect("write NUSA_KEY_OUT");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600 NUSA_KEY_OUT");
        }
        println!(
            "Private key(s) written to {} (mode 0600), not printed.",
            path
        );
    } else if std::env::var("NUSA_PRINT_PRIVATE_KEY").as_deref() == Ok("true") {
        eprintln!("WARNING: printing private key(s) because NUSA_PRINT_PRIVATE_KEY=true. Anyone with this output controls the funds.");
        for (label, value) in pairs {
            println!("{}: 0x{}", label, value);
        }
    } else {
        println!("Private key(s) NOT printed. Set NUSA_KEY_OUT=/path/to/keys.env to save them (mode 0600), or NUSA_PRINT_PRIVATE_KEY=true to print with a warning.");
    }
}

fn main() {
    let sig_alg = std::env::var("NUSA_SIG_ALG").unwrap_or_else(|_| "ed25519".to_string());
    let mut rng = OsRng;
    let signing_key = if let Ok(hex_key) = std::env::var("NUSA_PRIVKEY") {
        let bytes = hex::decode(hex_key.trim_start_matches("0x")).expect("invalid privkey hex");
        if bytes.len() != 32 {
            panic!("privkey must be 32 bytes");
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        SigningKey::from_bytes(&arr)
    } else {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *seed)
            .expect("secure OS entropy unavailable");
        SigningKey::from_bytes(&seed)
    };

    let pubkey = signing_key.verifying_key().to_bytes();
    let to_env = std::env::var("NUSA_TO").ok();

    let amount = parse_env_u128("NUSA_AMOUNT", 10_000);
    let fee = parse_env_u128("NUSA_FEE", 1);
    let sequence = parse_env_u64("NUSA_SEQUENCE", 0);
    let chain_id: u32 = std::env::var("NUSA_CHAIN_ID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(NUSA_CHAIN_ID);

    let memo = std::env::var("NUSA_MEMO")
        .ok()
        .map(|v| hex::decode(v.trim_start_matches("0x")).expect("invalid memo hex"))
        .unwrap_or_default();

    match sig_alg.as_str() {
        "ml-dsa-44" | "pq" | "hybrid" => {
            let pq_pubkey_env = parse_hex_env("NUSA_PQ_PUBKEY");
            let pq_privkey_env = parse_hex_env("NUSA_PQ_PRIVKEY");
            let (pq_pubkey, pq_secret) = match (pq_pubkey_env, pq_privkey_env) {
                (Some(pk), Some(sk)) => {
                    assert_eq!(
                        std::env::var("NUSA_PQ_SCHEME").as_deref(),
                        Ok("ml-dsa-44"),
                        "explicit ML-DSA scheme required"
                    );
                    let pubkey =
                        ml_dsa_44::PublicKey::from_bytes(&pk).expect("invalid PQ public key");
                    let privkey =
                        ml_dsa_44::SecretKey::from_bytes(&sk).expect("invalid PQ private key");
                    (pubkey, privkey)
                }
                (None, None) => ml_dsa_44::keypair().expect("secure ML-DSA key generation"),
                _ => panic!("set both NUSA_PQ_PUBKEY and NUSA_PQ_PRIVKEY"),
            };
            let to_addr = to_env.clone().unwrap_or_else(|| {
                NusaTxV1::address_from_hybrid_pubkeys(&pubkey, pq_pubkey.as_bytes())
            });
            let tx = sign_nusa_tx_pq(
                &signing_key,
                &pq_pubkey,
                &pq_secret,
                to_addr.clone(),
                amount,
                fee,
                sequence,
                memo,
                chain_id,
            )
            .expect("ML-DSA signing failed");
            let raw = tx.encode_signed();
            println!("Signature algorithm: ml-dsa-44 + ed25519");
            println!("From address: {}", tx.from);
            println!("To address: {}", tx.to);
            println!("Ed25519 public key: 0x{}", hex::encode(pubkey));
            emit_private_keys(&[
                ("NUSA_PRIVKEY", hex::encode(signing_key.to_bytes())),
                ("NUSA_PQ_PRIVKEY", hex::encode(pq_secret.as_bytes())),
            ]);
            println!("PQ public key: 0x{}", hex::encode(pq_pubkey.as_bytes()));
            println!("Raw tx hex:");
            println!("0x{}", hex::encode(raw));
        }
        "ed25519" => {
            let from_addr = NusaTxV1::address_from_pubkey(&pubkey);
            let to_addr = to_env.unwrap_or_else(|| from_addr.clone());
            let tx = sign_nusa_tx(
                &signing_key,
                to_addr.clone(),
                amount,
                fee,
                sequence,
                memo,
                chain_id,
            );
            let raw = tx.encode_signed();
            println!("Signature algorithm: ed25519");
            println!("From address: {}", from_addr);
            println!("To address: {}", to_addr);
            println!("Public key: 0x{}", hex::encode(pubkey));
            emit_private_keys(&[("NUSA_PRIVKEY", hex::encode(signing_key.to_bytes()))]);
            println!("Raw tx hex:");
            println!("0x{}", hex::encode(raw));
        }
        _ => panic!("unsupported signature scheme; use ed25519 or ml-dsa-44"),
    }
}
