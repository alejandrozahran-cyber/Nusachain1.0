//! Batch 7: nusa-pq-tool is the shipped operator consumer of the
//! pq-ffi C ABI. End-to-end: keygen -> sign -> verify, tamper
//! rejected with exit 1, secret file 0600 on Unix.

use std::path::PathBuf;
use std::process::Command;

fn tool() -> &'static str {
    env!("CARGO_BIN_EXE_nusa-pq-tool")
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nusa-pq-tool-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn pq_tool_keygen_sign_verify_roundtrip() {
    for scheme in ["ml-dsa-44", "ed25519"] {
        let dir = tmpdir(scheme);
        let pk = dir.join("pk.bin");
        let sk = dir.join("sk.bin");
        let msg = dir.join("msg.bin");
        let sig = dir.join("sig.bin");
        std::fs::write(&msg, b"validator module request payload").unwrap();

        let out = Command::new(tool())
            .args(["keygen", scheme, pk.to_str().unwrap(), sk.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{scheme} keygen: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(pk.exists() && sk.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&sk).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{scheme} secret file mode");
        }

        let out = Command::new(tool())
            .args([
                "sign",
                scheme,
                sk.to_str().unwrap(),
                msg.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{scheme} sign: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let out = Command::new(tool())
            .args([
                "verify",
                scheme,
                pk.to_str().unwrap(),
                msg.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{scheme} verify should pass");

        // Tampered message: exit 1, not a crash.
        std::fs::write(&msg, b"tampered payload").unwrap();
        let out = Command::new(tool())
            .args([
                "verify",
                scheme,
                pk.to_str().unwrap(),
                msg.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{scheme} tamper must exit 1");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn pq_tool_rejects_unknown_scheme() {
    let dir = tmpdir("unknown");
    let out = Command::new(tool())
        .args([
            "keygen",
            "dilithium2-aes",
            dir.join("pk").to_str().unwrap(),
            dir.join("sk").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

// These disposable files contain only public test fixture bytes. No user
// keys are read or modified. The operator must choose a fresh output path.
#[test]
fn pq_tool_sign_refuses_overwriting_input_or_existing_output() {
    let mut failures = Vec::new();
    for (tag, scheme, output_is_secret) in [
        ("ed-existing-output", "ed25519", false),
        ("ed-input-as-output", "ed25519", true),
        ("ml-dsa-existing-output", "ml-dsa-44", false),
        ("ml-dsa-input-as-output", "ml-dsa-44", true),
    ] {
        let dir = tmpdir(tag);
        let pk = dir.join("pk");
        let sk = dir.join("sk");
        let msg = dir.join("msg");
        let sig = dir.join("sig");
        std::fs::write(&msg, b"disposable message").unwrap();
        let out = Command::new(tool())
            .args(["keygen", scheme, pk.to_str().unwrap(), sk.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success());
        let original_secret = zeroize::Zeroizing::new(std::fs::read(&sk).unwrap());
        std::fs::write(&sig, b"keep existing artifact").unwrap();
        let output = if output_is_secret { &sk } else { &sig };
        let out = Command::new(tool())
            .args([
                "sign",
                scheme,
                sk.to_str().unwrap(),
                msg.to_str().unwrap(),
                output.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        // Boolean assertions deliberately do not print fixture key material.
        let correct = out.status.code() == Some(2)
            && std::fs::read(&sk).unwrap().as_slice() == original_secret.as_slice()
            && std::fs::read(&sig).unwrap() == b"keep existing artifact";
        let _ = std::fs::remove_dir_all(&dir);
        if !correct {
            failures.push(tag);
        }
    }
    assert!(
        failures.is_empty(),
        "disposable existing files not preserved or sign did not fail: {failures:?}"
    );
}

#[cfg(unix)]
#[test]
fn pq_tool_sign_refuses_symlink_output() {
    let mut failures = Vec::new();
    for (tag, dangling) in [("existing-symlink", false), ("dangling-symlink", true)] {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tmpdir(tag);
        let sk = dir.join("fixture-seed");
        let msg = dir.join("msg");
        let target = dir.join("target");
        let sig = dir.join("sig-link");
        std::fs::write(&sk, [7u8; 32]).unwrap();
        std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&msg, b"disposable message").unwrap();
        if !dangling {
            std::fs::write(&target, b"preserve target").unwrap();
        }
        symlink(&target, &sig).unwrap();
        let out = Command::new(tool())
            .args([
                "sign",
                "ed25519",
                sk.to_str().unwrap(),
                msg.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        let target_safe = if dangling {
            !target.exists()
        } else {
            std::fs::read(&target).unwrap() == b"preserve target"
        };
        let correct = out.status.code() == Some(2)
            && target_safe
            && std::fs::symlink_metadata(&sig)
                .unwrap()
                .file_type()
                .is_symlink();
        let _ = std::fs::remove_dir_all(&dir);
        if !correct {
            failures.push(tag);
        }
    }
    assert!(
        failures.is_empty(),
        "disposable symlink target not preserved or sign did not fail: {failures:?}"
    );
}

#[cfg(unix)]
#[test]
fn pq_tool_keygen_refuses_dangling_public_output_before_creating_secret() {
    use std::os::unix::fs::symlink;
    let dir = tmpdir("keygen-dangling-public");
    let target = dir.join("target");
    let public = dir.join("pub-link");
    let secret = dir.join("secret");
    symlink(&target, &public).unwrap();
    let out = Command::new(tool())
        .args([
            "keygen",
            "ed25519",
            public.to_str().unwrap(),
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let correct = out.status.code() == Some(2)
        && !secret.exists()
        && !target.exists()
        && std::fs::symlink_metadata(&public)
            .unwrap()
            .file_type()
            .is_symlink();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        correct,
        "existing dangling public path must fail before creating a new secret"
    );
}

#[test]
fn pq_tool_keygen_refuses_equivalent_output_paths() {
    let dir = tmpdir("keygen-equivalent-path");
    let public = dir.join("same");
    let secret = dir.join(".").join("same");
    let out = Command::new(tool())
        .args([
            "keygen",
            "ed25519",
            public.to_str().unwrap(),
            secret.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let correct = out.status.code() == Some(2) && !public.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        correct,
        "equivalent output paths must fail before creating a key"
    );
}

#[test]
fn pq_tool_concurrent_signers_cannot_replace_output() {
    use std::process::Stdio;
    let dir = tmpdir("concurrent-sign");
    let pk = dir.join("pk");
    let sk = dir.join("sk");
    let a = dir.join("message-a");
    let b = dir.join("message-b");
    let sig = dir.join("signature");
    std::fs::write(&a, b"disposable message A").unwrap();
    std::fs::write(&b, b"disposable message B").unwrap();
    assert!(Command::new(tool())
        .args([
            "keygen",
            "ed25519",
            pk.to_str().unwrap(),
            sk.to_str().unwrap()
        ])
        .output()
        .unwrap()
        .status
        .success());
    let spawn = |message: &std::path::Path| {
        Command::new(tool())
            .args([
                "sign",
                "ed25519",
                sk.to_str().unwrap(),
                message.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut one = spawn(&a);
    let mut two = spawn(&b);
    let first = one.wait().unwrap();
    let second = two.wait().unwrap();
    assert!(matches!(
        (first.code(), second.code()),
        (Some(0), Some(2)) | (Some(2), Some(0))
    ));
    let won = if first.success() { &a } else { &b };
    let lost = if first.success() { &b } else { &a };
    let verify = |message: &std::path::Path| {
        Command::new(tool())
            .args([
                "verify",
                "ed25519",
                pk.to_str().unwrap(),
                message.to_str().unwrap(),
                sig.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(verify(won), Some(0));
    assert_eq!(verify(lost), Some(1));
    let _ = std::fs::remove_dir_all(&dir);
}
