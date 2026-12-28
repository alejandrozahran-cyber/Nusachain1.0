//! Offline signing admission checks; all seeds are deterministic test fixtures.
//! Never submit these transactions or run the generated curl commands.
use std::process::{Command, Output};

fn command(bin: &str) -> Command {
    let mut c = Command::new(bin);
    c.env_clear()
        .env("NUSA_PRIVKEY", "11".repeat(32))
        .env("NUSA_CHAIN_ID", "1313376901")
        .env("NUSA_AMOUNT", "0")
        .env("NUSA_FEE", "0")
        .env("NUSA_SEQUENCE", "1")
        .env("NUSA_PATH", "/token/transfer")
        .env("NUSA_BODY", "{}")
        .env("NUSA_NONCE", "1")
        .env("NUSA_TIMESTAMP", "1");
    c
}

fn rejected(out: Output, label: &str) {
    assert!(!out.status.success(), "{label}: succeeded");
    assert!(out.stdout.is_empty(), "{label}: emitted signing output");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("FIXTURE_SENTINEL"),
        "{label}: reflected input"
    );
}

#[test]
fn generator_rejects_invalid_explicit_configuration() {
    let bin = env!("CARGO_BIN_EXE_gen_nusa_tx");
    assert!(command(bin).output().unwrap().status.success());
    for (name, value) in [
        ("NUSA_AMOUNT", "FIXTURE_SENTINEL"),
        ("NUSA_FEE", ""),
        ("NUSA_SEQUENCE", "18446744073709551616"),
        ("NUSA_CHAIN_ID", "FIXTURE_SENTINEL"),
        ("NUSA_PQ_SCHEME", "ml-dsa-44"),
        ("NUSA_PQ_PUBKEY", ""),
        ("NUSA_REQUIRE_PQ", "true"),
        ("NUSA_REQUIRE_PQ", "yes"),
        ("NUSA_REQUIRE_PQ", ""),
    ] {
        rejected(command(bin).env(name, value).output().unwrap(), name);
    }
    assert!(command(bin)
        .env_remove("NUSA_AMOUNT")
        .env_remove("NUSA_FEE")
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn request_signer_rejects_ambiguous_fields_and_quotes_method() {
    let bin = env!("CARGO_BIN_EXE_sign_module_request");
    assert!(command(bin).output().unwrap().status.success());
    for (name, value) in [
        ("NUSA_METHOD", "POST; FIXTURE_SENTINEL"),
        ("NUSA_PATH", "/token/transfer\nFIXTURE_SENTINEL"),
        ("NUSA_PQ_PUBKEY", ""),
        ("NUSA_PQ_SCHEME", "ml-dsa-44"),
        ("NUSA_SIG_ALG", "hybrid"),
        ("NUSA_CHAIN_ID", ""),
        ("NUSA_NONCE", ""),
        ("NUSA_BODY", ""),
        ("NUSA_REQUIRE_PQ", "true"),
        ("NUSA_REQUIRE_PQ", "yes"),
        ("NUSA_REQUIRE_PQ", ""),
    ] {
        rejected(command(bin).env(name, value).output().unwrap(), name);
    }
    rejected(
        command(bin)
            .env("NUSA_PQ_PUBKEY", "")
            .env("NUSA_PQ_PRIVKEY", "")
            .env("NUSA_PQ_SCHEME", "ml-dsa-44")
            .output()
            .unwrap(),
        "blank hybrid pair",
    );
    // Valid custom method token containing shell-significant characters.
    // Check text only, never execute the emitted command.
    let out = command(bin).env("NUSA_METHOD", "X$TEST").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("curl -X 'X$TEST'"));
}

#[cfg(unix)]
#[test]
fn non_utf8_environment_does_not_select_defaults_or_ed_only() {
    use std::os::unix::ffi::OsStringExt;
    for (bin, name) in [
        (env!("CARGO_BIN_EXE_gen_nusa_tx"), "NUSA_PRIVKEY"),
        (env!("CARGO_BIN_EXE_gen_nusa_tx"), "NUSA_SIG_ALG"),
        (env!("CARGO_BIN_EXE_sign_module_request"), "NUSA_PQ_PUBKEY"),
        (env!("CARGO_BIN_EXE_sign_module_request"), "NUSA_CHAIN_ID"),
    ] {
        rejected(
            command(bin)
                .env(name, std::ffi::OsString::from_vec(vec![0xff]))
                .output()
                .unwrap(),
            name,
        );
    }
}

#[test]
fn explicit_local_pq_policy_allows_only_valid_hybrid_signing() {
    let tx = env!("CARGO_BIN_EXE_gen_nusa_tx");
    let req = env!("CARGO_BIN_EXE_sign_module_request");
    let ed = "11".repeat(32);
    let pq = zrax_pq_signatures::ml_dsa_44::SecretKey::from_bytes(&[42u8; 32]).unwrap();
    let pub_hex = hex::encode(pq.public_key().as_bytes());
    let priv_hex = hex::encode(pq.as_bytes());
    for bin in [tx, req] {
        assert!(command(bin)
            .env("NUSA_REQUIRE_PQ", "false")
            .output()
            .unwrap()
            .status
            .success());
        let out = command(bin)
            .env("NUSA_PRIVKEY", &ed)
            .env("NUSA_SIG_ALG", "ml-dsa-44")
            .env("NUSA_PQ_SCHEME", "ml-dsa-44")
            .env("NUSA_REQUIRE_PQ", " TRUE ")
            .env("NUSA_PQ_PUBKEY", &pub_hex)
            .env("NUSA_PQ_PRIVKEY", &priv_hex)
            .output()
            .unwrap();
        assert!(out.status.success(), "valid hybrid fixture failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(if bin == tx {
            "Signature algorithm: ml-dsa-44 + ed25519"
        } else {
            "x-nusa-mldsa44-sig:"
        }));
        assert!(!stdout.contains(&priv_hex));
    }
}
