//! Local CLI admission only; no node, network, real witness or proof secrets.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("zarax-zkvm-cli-{}-{suffix}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, data: impl AsRef<[u8]>) -> String {
        let path = self.0.join(name);
        fs::write(&path, data).unwrap();
        path.to_str().unwrap().to_string()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn execute(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zkvm_prove"))
        .current_dir(root)
        .env_clear()
        .arg("execute")
        .args(args)
        .output()
        .unwrap()
}
fn assert_refused(output: Output, name: &str) {
    assert_eq!(output.status.code(), Some(2), "{name}: {:?}", output.status);
    assert!(
        output.stdout.is_empty(),
        "{name}: no successful JSON output expected"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("DISPOSABLE_WITNESS_SENTINEL"),
        "{name}: witness text leaked"
    );
}

#[test]
fn offline_cli_rejects_ambiguous_options_and_files() {
    let dir = Fixture::new();
    let normal = dir.write("program.json", r#"[{"op":"ADDI","operand":1}]"#);
    let version_wrap = dir.write(
        "version.json",
        r#"{"version":257,"program":[{"op":"ADDI","operand":1}]}"#,
    );
    let version_string = dir.write(
        "version-string.json",
        r#"{"version":"2","program":[{"op":"ADDI","operand":1}]}"#,
    );
    let private = dir.write("private.txt", "DISPOSABLE_WITNESS_SENTINEL");
    let oversized = dir.write(
        "large.json",
        format!(r#"[{{"op":"ADDI","operand":1}}]{}"#, " ".repeat(512 * 1024)),
    );
    let cases: [(&str, &[&str]); 11] = [
        (
            "CLI version truncation",
            &["--program", &normal, "--version", "257"],
        ),
        ("file version truncation", &["--program", &version_wrap]),
        (
            "explicit wrong file version type",
            &["--program", &version_string],
        ),
        (
            "missing private input",
            &["--program", &normal, "--private-input"],
        ),
        (
            "misspelled private input",
            &["--program", &normal, "--privte-input", "2"],
        ),
        (
            "duplicate version",
            &["--program", &normal, "--version", "2", "--version", "1"],
        ),
        ("oversized program", &["--program", &oversized]),
        (
            "private witness redaction",
            &["--program", &normal, "--private-input-file", &private],
        ),
        (
            "conflicting private sources",
            &[
                "--program",
                &normal,
                "--private-input",
                "1",
                "--private-input-file",
                &private,
            ],
        ),
        (
            "missing public input slot",
            &["--program", &normal, "--public-inputs", "1,,2"],
        ),
        (
            "v1 ignores memory",
            &[
                "--program",
                &normal,
                "--version",
                "1",
                "--initial-mem",
                &private,
            ],
        ),
    ];
    for (name, args) in cases {
        assert_refused(execute(&dir.0, args), name);
    }
    let value = execute(&dir.0, &["--program", &normal, "--private-input", "1"]);
    assert!(value.status.success());
    let json: serde_json::Value = serde_json::from_slice(&value.stdout).unwrap();
    assert_eq!(json["version"], 1);
    assert_eq!(json["output"], "2");
    let valid_v2 = dir.write(
        "v2.json",
        r#"{"version":2,"program":[{"op":"LOADI","operand":5},{"op":"HALT","operand":0}]}"#,
    );
    let output = execute(&dir.0, &["--program", &valid_v2]);
    assert!(output.status.success(), "v2 execution");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["version"], 2);
    assert_eq!(json["output"], "5");
}

#[cfg(target_os = "linux")]
#[test]
fn offline_cli_refuses_fifo_and_symlink_without_hanging() {
    use std::os::unix::fs::symlink;
    let dir = Fixture::new();
    let fifo = dir.0.join("pipe");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let actual = dir.write("real.json", r#"[{"op":"ADDI","operand":1}]"#);
    let link = dir.0.join("link.json");
    symlink(&actual, &link).unwrap();
    assert_refused(
        execute(&dir.0, &["--program", link.to_str().unwrap()]),
        "symlink",
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_zkvm_prove"))
        .current_dir(&dir.0)
        .env_clear()
        .args(["execute", "--program", fifo.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2));
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI blocked on known FIFO");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn offline_cli_refuses_duplicate_decoded_json_members() {
    let dir = Fixture::new();
    for (i, raw) in [
        r#"{"version":257,"version":1,"program":[{"op":"ADDI","operand":1}]}"#,
        r#"[{"op":"NOP","op":"ADDI","operand":1}]"#,
        r#"[{"op":"ADDI","operand":7,"\u006fperand":1}]"#,
        r#"{"program":[{"op":"ADDI","operand":1}],"extra":{"x":1,"x":2}}"#,
    ]
    .iter()
    .enumerate()
    {
        let program = dir.write(&format!("duplicate-{i}.json"), raw);
        assert_refused(
            execute(&dir.0, &["--program", &program]),
            "duplicate decoded member",
        );
    }
    let valid = dir.write(
        "valid.json",
        r#"{"version":1,"program":[{"op":"ADDI","\u006fperand":"1"}],"extra":[{"x":1},{"x":2}]}"#,
    );
    let result = execute(&dir.0, &["--program", &valid, "--private-input", "1"]);
    assert!(result.status.success());
    let json: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(json["output"], "2");
}
