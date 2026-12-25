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
    for scheme in ["dilithium2", "ed25519"] {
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
