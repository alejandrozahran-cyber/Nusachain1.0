use ed25519_dalek::SigningKey;
use nusa_chain::core::nusa_tx::sign_nusa_tx_pq;
use nusa_chain::core::nusa_tx::NUSA_CHAIN_ID;
use nusa_chain::core::{sign_nusa_tx, NusaTxV1};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;
use zrax_pq_signatures::ml_dsa_44;

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(2);
}

/// Defaults apply only to genuinely absent variables. Invalid encodings
/// must not silently select another signing key, amount, or network.
fn optional_env(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => fail(&format!("{name} is not valid UTF-8")),
    }
}

fn parse_env<T: std::str::FromStr>(name: &str, default: T) -> T {
    match optional_env(name) {
        Some(value) => value
            .parse()
            .unwrap_or_else(|_| fail(&format!("{name} has an invalid value"))),
        None => default,
    }
}

fn parse_hex_env(key: &str) -> Option<Vec<u8>> {
    optional_env(key).map(|value| {
        hex::decode(value.trim_start_matches("0x"))
            .unwrap_or_else(|_| fail(&format!("{key} is not valid hex")))
    })
}

/// The pathname must be fresh. create_new is atomic and refuses existing
/// files, symlinks (including dangling ones), and racing writers. Private
/// mode is set when opening, never after plaintext has been written.
fn write_new_key_export(path: &Path, body: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(body.as_bytes())?;
    file.sync_all()
}

/// Emit a complete restorable key export using the existing environment
/// field names. Metadata is public; seeds never print unless the existing,
/// explicit insecure opt-in NUSA_PRINT_PRIVATE_KEY=true has been set.
fn emit_private_keys(secrets: &[(&str, Zeroizing<String>)], metadata: &[(&str, String)]) {
    if let Some(path) = std::env::var_os("NUSA_KEY_OUT") {
        let mut body = Zeroizing::new(String::new());
        for (label, value) in metadata {
            use std::fmt::Write as _;
            writeln!(&mut *body, "{label}={value}").expect("format public key metadata");
        }
        for (label, value) in secrets {
            use std::fmt::Write as _;
            writeln!(&mut *body, "{label}=0x{}", value.as_str()).expect("format seed");
        }
        write_new_key_export(Path::new(&path), &body)
            .expect("NUSA_KEY_OUT must be a new file (existing files are preserved)");
        println!(
            "Private key(s) written to {} (mode 0600 on Unix), not printed.",
            Path::new(&path).display()
        );
    } else if std::env::var("NUSA_PRINT_PRIVATE_KEY").as_deref() == Ok("true") {
        eprintln!("WARNING: printing private key(s) because NUSA_PRINT_PRIVATE_KEY=true. Anyone with this output controls the funds.");
        for (label, value) in secrets {
            println!("{}: 0x{}", label, value.as_str());
        }
    } else {
        println!("Private key(s) NOT printed. Set NUSA_KEY_OUT=/path/to/new-keys.env to save them (mode 0600 on Unix), or NUSA_PRINT_PRIVATE_KEY=true to print with a warning.");
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidatorKey<'a> {
    // The original kit used "address" to mean the hybrid wallet address.
    #[serde(default)]
    address: Option<&'a str>,
    #[serde(default)]
    consensus_address: Option<&'a str>,
    #[serde(default)]
    hybrid_account_address: Option<&'a str>,
    scheme: &'a str,
    ed25519_privkey_hex: &'a str,
    ed25519_pubkey_hex: &'a str,
    mldsa44_pubkey_hex: &'a str,
    mldsa44_seed_hex: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatorIdentity {
    consensus_address: String,
    hybrid_account_address: String,
    legacy_manifest: bool,
}

/// Validate genuine paired private/public keys without emitting any
/// private input, field contents, or serde error text. Legacy manifests
/// remain readable, but their single address is not the BFT identity.
fn inspect_validator_key(input: &[u8]) -> Result<ValidatorIdentity, &'static str> {
    let key: ValidatorKey<'_> =
        serde_json::from_slice(input).map_err(|_| "invalid validator-key.json schema")?;
    if key.scheme != "ed25519+ml-dsa-44" {
        return Err("legacy/unsupported validator key scheme; preserve existing files");
    }
    let ed_seed =
        Zeroizing::new(hex::decode(key.ed25519_privkey_hex).map_err(|_| "invalid Ed25519 seed")?);
    let ed_seed: Zeroizing<[u8; 32]> = Zeroizing::new(
        ed_seed
            .as_slice()
            .try_into()
            .map_err(|_| "invalid Ed25519 seed length")?,
    );
    let ed = SigningKey::from_bytes(&ed_seed);
    let ed_public = ed.verifying_key().to_bytes();
    let stored_ed =
        hex::decode(key.ed25519_pubkey_hex).map_err(|_| "invalid Ed25519 public key")?;
    if stored_ed.as_slice() != ed_public {
        return Err("Ed25519 public key does not match seed");
    }
    let pq_seed =
        Zeroizing::new(hex::decode(key.mldsa44_seed_hex).map_err(|_| "invalid ML-DSA-44 seed")?);
    let pq =
        ml_dsa_44::SecretKey::from_bytes(&pq_seed).map_err(|_| "invalid ML-DSA-44 seed length")?;
    let pq_public = pq.public_key();
    let stored_pq =
        hex::decode(key.mldsa44_pubkey_hex).map_err(|_| "invalid ML-DSA-44 public key")?;
    if stored_pq.as_slice() != pq_public.as_bytes() {
        return Err("ML-DSA-44 public key does not match seed");
    }
    let consensus_address = NusaTxV1::address_from_pubkey(&ed_public);
    let hybrid_account_address =
        NusaTxV1::address_from_hybrid_pubkeys(&ed_public, pq_public.as_bytes());
    let legacy_manifest = match (
        key.address,
        key.consensus_address,
        key.hybrid_account_address,
    ) {
        (Some(hybrid), None, None) if hybrid == hybrid_account_address => true,
        (None, Some(consensus), Some(hybrid))
            if consensus == consensus_address && hybrid == hybrid_account_address =>
        {
            false
        }
        _ => return Err("validator manifest address mismatch; preserve existing files"),
    };
    Ok(ValidatorIdentity {
        consensus_address,
        hybrid_account_address,
        legacy_manifest,
    })
}

fn check_validator_key() -> Result<(), &'static str> {
    const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut input)
        .map_err(|_| "could not read validator manifest")?;
    if input.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("validator manifest too large");
    }
    let identity = inspect_validator_key(&input)?;
    println!("Consensus address: {}", identity.consensus_address);
    println!(
        "Hybrid account address: {}",
        identity.hybrid_account_address
    );
    println!("Legacy manifest: {}", identity.legacy_manifest);
    Ok(())
}

fn main() {
    let mut args = std::env::args().skip(1);
    if let Some(arg) = args.next() {
        if arg != "--check-validator-key" || args.next().is_some() {
            eprintln!("Usage: gen_nusa_tx [--check-validator-key < validator-key.json]");
            std::process::exit(2);
        }
        if let Err(error) = check_validator_key() {
            eprintln!("Validator manifest rejected: {error}");
            std::process::exit(1);
        }
        return;
    }
    let sig_alg = optional_env("NUSA_SIG_ALG").unwrap_or_else(|| "ed25519".to_string());
    let pq_scheme = optional_env("NUSA_PQ_SCHEME");
    // Local operator choice only: never silently sign classical while
    // the caller explicitly requires PQ. Node/network defaults are untouched.
    let require_pq = match optional_env("NUSA_REQUIRE_PQ") {
        None => false,
        Some(raw) if raw.trim().eq_ignore_ascii_case("false") => false,
        Some(raw) if raw.trim().eq_ignore_ascii_case("true") => true,
        Some(_) => fail("NUSA_REQUIRE_PQ must be true or false"),
    };
    if require_pq && !matches!(sig_alg.as_str(), "ml-dsa-44" | "pq" | "hybrid") {
        fail("NUSA_REQUIRE_PQ=true requires explicit hybrid signing mode");
    }
    // A partial/legacy PQ export must not silently produce a transaction
    // from the separate Ed-only address. An operator who intentionally
    // wants Ed-only signing can clear the PQ fields explicitly.
    if sig_alg == "ed25519"
        && (std::env::var_os("NUSA_PQ_PUBKEY").is_some()
            || std::env::var_os("NUSA_PQ_PRIVKEY").is_some()
            || pq_scheme.is_some())
    {
        eprintln!("PQ key fields supplied with Ed25519 mode; select ml-dsa-44 and supply a complete pair, or clear the PQ fields");
        std::process::exit(2);
    }
    if matches!(sig_alg.as_str(), "ml-dsa-44" | "pq" | "hybrid")
        && pq_scheme
            .as_deref()
            .is_some_and(|scheme| scheme != "ml-dsa-44")
    {
        fail("unsupported PQ scheme; use ml-dsa-44");
    }
    let mut rng = OsRng;
    let signing_key = if let Some(hex_key) = optional_env("NUSA_PRIVKEY") {
        let hex_key = Zeroizing::new(hex_key);
        let bytes = Zeroizing::new(
            hex::decode(hex_key.trim_start_matches("0x")).expect("invalid privkey hex"),
        );
        let arr = Zeroizing::new(
            <[u8; 32]>::try_from(bytes.as_slice()).expect("privkey must be 32 bytes"),
        );
        SigningKey::from_bytes(&arr)
    } else {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *seed)
            .expect("secure OS entropy unavailable");
        SigningKey::from_bytes(&seed)
    };

    let pubkey = signing_key.verifying_key().to_bytes();
    let to_env = optional_env("NUSA_TO");

    let amount: u128 = parse_env("NUSA_AMOUNT", 10_000);
    let fee: u128 = parse_env("NUSA_FEE", 1);
    let sequence: u64 = parse_env("NUSA_SEQUENCE", 0);
    let chain_id: u32 = parse_env("NUSA_CHAIN_ID", NUSA_CHAIN_ID);

    let memo = parse_hex_env("NUSA_MEMO").unwrap_or_default();

    match sig_alg.as_str() {
        "ml-dsa-44" | "pq" | "hybrid" => {
            let pq_pubkey_env = parse_hex_env("NUSA_PQ_PUBKEY");
            let pq_privkey_env = optional_env("NUSA_PQ_PRIVKEY").map(|seed| {
                let seed = Zeroizing::new(seed);
                Zeroizing::new(
                    hex::decode(seed.trim_start_matches("0x")).expect("invalid PQ private key hex"),
                )
            });
            let (pq_pubkey, pq_secret) = match (pq_pubkey_env, pq_privkey_env) {
                (Some(pk), Some(sk)) => {
                    if pq_scheme.as_deref() != Some("ml-dsa-44") {
                        fail("explicit ML-DSA scheme required");
                    }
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
            let ed_address = NusaTxV1::address_from_pubkey(&pubkey);
            println!("Consensus address: {ed_address}");
            println!("Hybrid account address: {}", tx.from);
            emit_private_keys(
                &[
                    (
                        "NUSA_PRIVKEY",
                        Zeroizing::new(hex::encode(signing_key.to_bytes())),
                    ),
                    (
                        "NUSA_PQ_PRIVKEY",
                        Zeroizing::new(hex::encode(pq_secret.as_bytes())),
                    ),
                ],
                &[
                    ("NUSA_SIG_ALG", "ml-dsa-44".to_string()),
                    ("NUSA_PQ_SCHEME", "ml-dsa-44".to_string()),
                    (
                        "NUSA_PQ_PUBKEY",
                        format!("0x{}", hex::encode(pq_pubkey.as_bytes())),
                    ),
                    ("NUSA_ED25519_PUBKEY", format!("0x{}", hex::encode(pubkey))),
                    ("NUSA_ED25519_ADDRESS", ed_address),
                    ("NUSA_HYBRID_ADDRESS", tx.from.clone()),
                ],
            );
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
            // Complete Ed-only export remains interoperable with the old seed field.
            emit_private_keys(
                &[(
                    "NUSA_PRIVKEY",
                    Zeroizing::new(hex::encode(signing_key.to_bytes())),
                )],
                &[
                    ("NUSA_SIG_ALG", "ed25519".to_string()),
                    ("NUSA_ED25519_PUBKEY", format!("0x{}", hex::encode(pubkey))),
                    ("NUSA_ED25519_ADDRESS", from_addr),
                ],
            );
            println!("Raw tx hex:");
            println!("0x{}", hex::encode(raw));
        }
        _ => panic!("unsupported signature scheme; use ed25519 or ml-dsa-44"),
    }
}
