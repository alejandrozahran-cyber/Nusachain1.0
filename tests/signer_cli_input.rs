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

#[test]
fn request_signer_refuses_ambiguous_json_and_non_direct_uri_paths() {
    let bin = env!("CARGO_BIN_EXE_sign_module_request");
    for body in [
        r#"{"amount":1,"amount":2}"#,
        r#"{"amount":1,"\u0061mount":2}"#,
        r#"{"nested":[{"id":1,"id":2}]}"#,
        r#"{"FIXTURE_SENTINEL":1,"FIXTURE_SENTINEL":2}"#,
    ] {
        rejected(
            command(bin).env("NUSA_BODY", body).output().unwrap(),
            "duplicate members",
        );
    }
    for path in [
        "/token/transfer?amount=1",
        "/token/transfer#fragment",
        "/token/../transfer",
        "/token/./transfer",
        "/token/%2E%2e/transfer",
        "/token/.%2E/transfer",
        "/token/{a,b}",
        "/token/[1-2]",
        "/token/%zz",
        "/token/%",
        "/token/\\transfer",
        "/token/é",
    ] {
        rejected(
            command(bin).env("NUSA_PATH", path).output().unwrap(),
            "ambiguous path",
        );
    }
    // Independent scopes with the same member name, escaped text, and
    // valid percent escapes in a direct path remain legitimate.
    let out = command(bin)
        .env("NUSA_PATH", "token/%61")
        .env(
            "NUSA_BODY",
            r#"{"left":{"id":1},"right":{"id":2},"text":"quote: \" and brace: }"}"#,
        )
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("http://127.0.0.1:8080/token/%61"));
    assert!(stdout.contains("--globoff --path-as-is"));
}

#[test]
fn request_signer_keeps_exact_body_for_classical_hybrid_and_curl() {
    use nusa_chain::core::auth::{
        canonical_payload_with_chain_id, canonical_pq_payload_with_chain_id,
    };
    use zrax_pq_signatures::ml_dsa_44;
    let bin = env!("CARGO_BIN_EXE_sign_module_request");
    let body =
        r#"{ "amount":340282366920938463463374607431768211455, "nested":[{"id":1},{"id":2}] }"#;
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key();
    let pq = ml_dsa_44::SecretKey::from_bytes(&[42u8; 32]).unwrap();
    let pk = pq.public_key();
    let read_header = |stdout: &str, name: &str| -> Vec<u8> {
        let prefix = format!("{name}: 0x");
        hex::decode(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .unwrap(),
        )
        .unwrap()
    };
    for (hybrid, method) in [(false, "GET"), (false, "POST"), (true, "POST")] {
        let mut cmd = command(bin);
        cmd.env("NUSA_METHOD", method).env("NUSA_BODY", body);
        if hybrid {
            cmd.env("NUSA_REQUIRE_PQ", "true")
                .env("NUSA_SIG_ALG", "ml-dsa-44")
                .env("NUSA_PQ_SCHEME", "ml-dsa-44")
                .env("NUSA_PQ_PUBKEY", hex::encode(pk.as_bytes()))
                .env("NUSA_PQ_PRIVKEY", hex::encode(pq.as_bytes()));
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(&format!("--data-raw '{body}'")));
        assert!(stdout.contains("--globoff --path-as-is"));
        let payload = canonical_payload_with_chain_id(
            1313376901,
            method,
            "/token/transfer",
            body.as_bytes(),
            1,
            1,
        );
        let sig = ed25519_dalek::Signature::from_slice(&read_header(&stdout, "x-nusa-signature"))
            .unwrap();
        assert!(ed.verify_strict(&payload, &sig).is_ok());
        let changed =
            canonical_payload_with_chain_id(1313376901, method, "/token/transfer", b"{}", 1, 1);
        assert!(ed.verify_strict(&changed, &sig).is_err());
        if hybrid {
            let pq_payload = canonical_pq_payload_with_chain_id(
                1313376901,
                method,
                "/token/transfer",
                body.as_bytes(),
                1,
                1,
            );
            let pq_sig = ml_dsa_44::DetachedSignature::from_bytes(&read_header(
                &stdout,
                "x-nusa-mldsa44-sig",
            ))
            .unwrap();
            assert!(ml_dsa_44::verify_detached_signature(&pq_sig, &pq_payload, &pk).is_ok());
            let wrong_path = canonical_pq_payload_with_chain_id(
                1313376901,
                method,
                "/token/other",
                body.as_bytes(),
                1,
                1,
            );
            assert!(ml_dsa_44::verify_detached_signature(&pq_sig, &wrong_path, &pk).is_err());
        }
    }
}
