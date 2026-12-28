//! Disposable local CLI fixtures. Never access a live database or backup.
use nusa_chain::core::WorldState;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("zarax-migrate-cli-{}-{suffix}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn p(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_migrate_storage"));
    c.current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("TMPDIR", root)
        .env("NUSA_NETWORK", "dev")
        .env("NUSA_PRODUCTION", "false")
        .env("NUSA_CHAIN_ID", "1313376901");
    c
}
fn export(root: &Path, src: &Path, out: &Path) -> Output {
    command(root)
        .args(["--from", "kv", "--to", "snapshot", "--kv-path"])
        .arg(src)
        .arg("--snapshot")
        .arg(out)
        .output()
        .unwrap()
}
async fn fixture(root: &Scratch) -> PathBuf {
    let path = root.p("source.redb");
    let state = WorldState::new_kv(&path).await.unwrap();
    state.persist_kv().await.unwrap();
    drop(state);
    tokio::time::sleep(Duration::from_millis(300)).await;
    path
}

#[tokio::test]
async fn fresh_snapshot_roundtrip_and_existing_files_preserved() {
    let dir = Scratch::new();
    let src = fixture(&dir).await;
    let out = dir.p("fresh.json");
    assert!(export(&dir.0, &src, &out).status.success());
    let body: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(body["height"].as_u64(), Some(0));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let dst = dir.p("restored.redb");
    assert!(command(&dir.0)
        .args(["--from", "snapshot", "--to", "redb", "--snapshot"])
        .arg(&out)
        .arg("--kv-path")
        .arg(&dst)
        .output()
        .unwrap()
        .status
        .success());
    let after = dir.p("restored.json");
    assert!(export(&dir.0, &dst, &after).status.success());
    let imported: serde_json::Value = serde_json::from_slice(&fs::read(&after).unwrap()).unwrap();
    assert_eq!(imported["height"], body["height"]);
    assert_eq!(
        imported["module_state_hash_post"],
        body["module_state_hash_post"]
    );
    let before = fs::read(&out).unwrap();
    assert!(!export(&dir.0, &src, &out).status.success());
    assert_eq!(fs::read(&out).unwrap(), before);
    let src_before = fs::read(&src).unwrap();
    assert!(!export(&dir.0, &src, &src).status.success());
    assert_eq!(fs::read(&src).unwrap(), src_before);
    let missing = dir.p("missing.redb");
    let no_export = dir.p("should-not-exist.json");
    assert!(!export(&dir.0, &missing, &no_export).status.success());
    assert!(!missing.exists() && !no_export.exists());
    assert!(!command(&dir.0)
        .args(["--from", "kv", "--to", "redb", "--kv-path"])
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!command(&dir.0)
        .args([
            "--from",
            "kv",
            "--from",
            "kv",
            "--to",
            "snapshot",
            "--kv-path"
        ])
        .arg(&src)
        .arg("--snapshot")
        .arg(&no_export)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!no_export.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_hardlink_and_fifo_paths_rejected_without_mutation() {
    use std::os::unix::fs::symlink;
    let dir = Scratch::new();
    let source = fixture(&dir).await;
    let sentinel = dir.p("sentinel");
    fs::write(&sentinel, b"DISPOSABLE-MARKER").unwrap();
    let link = dir.p("output-link");
    symlink(&sentinel, &link).unwrap();
    assert!(!export(&dir.0, &source, &link).status.success());
    assert_eq!(fs::read(&sentinel).unwrap(), b"DISPOSABLE-MARKER");
    let hard = dir.p("hardlink");
    fs::hard_link(&source, &hard).unwrap();
    let before = fs::read(&source).unwrap();
    assert!(!export(&dir.0, &source, &hard).status.success());
    assert_eq!(fs::read(&source).unwrap(), before);
    let missing = dir.p("dangling-target");
    let dangling = dir.p("dangling");
    symlink(&missing, &dangling).unwrap();
    assert!(!export(&dir.0, &source, &dangling).status.success());
    assert!(!missing.exists());
    let fifo = dir.p("fifo");
    // Use the local POSIX mkfifo utility to create a disposable special file.
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let target = dir.p("new-target.redb");
    let mut child = command(&dir.0)
        .args(["--from", "snapshot", "--to", "kv", "--snapshot"])
        .arg(&fifo)
        .arg("--kv-path")
        .arg(&target)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("FIFO input blocked");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!target.exists());
}
