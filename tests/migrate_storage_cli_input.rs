//! Disposable local CLI fixtures. Never access a live database or backup.
use nusa_chain::core::state::ExportedStateSnapshot;
use nusa_chain::core::WorldState;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "support/scratch.rs"]
mod scratch;
use scratch::Scratch;

impl Scratch {
    fn p(&self, name: &str) -> PathBuf {
        self.0.join(name)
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
    let dir = Scratch::new("zarax-migrate-cli");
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
    let dir = Scratch::new("zarax-migrate-cli");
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

#[tokio::test]
async fn duplicate_authenticated_snapshot_rows_rejected_before_destination_open() {
    const KEY: &str = "disposable-snapshot-fixture-key";
    let dir = Scratch::new("zarax-migrate-dupes");
    let src = dir.p("source.redb");
    let state = WorldState::new_kv(&src).await.unwrap();
    state
        .create_account("nusa1snapshot-fixture".into(), 9_000)
        .await;
    state
        .save_module_state("fixture", &serde_json::json!({"fixture": true}))
        .await
        .unwrap();
    state.persist_kv().await.unwrap();
    drop(state);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let original = dir.p("original.json");
    assert!(command(&dir.0)
        .env("NUSA_SNAPSHOT_MAC_KEY", KEY)
        .args(["--from", "kv", "--to", "snapshot", "--kv-path"])
        .arg(&src)
        .arg("--snapshot")
        .arg(&original)
        .output()
        .unwrap()
        .status
        .success());
    let bytes = fs::read(&original).unwrap();
    let snap: ExportedStateSnapshot = serde_json::from_slice(&bytes).unwrap();
    snap.verify_snapshot_mac_with_key(KEY.as_bytes()).unwrap();
    assert!(!snap.accounts.is_empty() && !snap.module_states.is_empty());
    let import = |snapshot: &Path, dest: &Path| {
        command(&dir.0)
            .env("NUSA_SNAPSHOT_MAC_KEY", KEY)
            .args(["--from", "snapshot", "--to", "kv", "--snapshot"])
            .arg(snapshot)
            .arg("--kv-path")
            .arg(dest)
            .output()
            .unwrap()
    };
    let good = dir.p("good.redb");
    assert!(import(&original, &good).status.success());
    let after = dir.p("good.json");
    assert!(command(&dir.0)
        .env("NUSA_SNAPSHOT_MAC_KEY", KEY)
        .args(["--from", "kv", "--to", "snapshot", "--kv-path"])
        .arg(&good)
        .arg("--snapshot")
        .arg(&after)
        .output()
        .unwrap()
        .status
        .success());
    let restored: ExportedStateSnapshot =
        serde_json::from_slice(&fs::read(after).unwrap()).unwrap();
    assert_eq!(restored.module_state_hash_post, snap.module_state_hash_post);
    let original_destination = fs::read(&good).unwrap();

    for (index, conflict) in [false, true].into_iter().enumerate() {
        let mut accounts = snap.clone();
        let mut row = accounts.accounts[0].clone();
        if conflict {
            row.balance = (row.balance.parse::<u128>().unwrap() + 1).to_string();
        }
        accounts.accounts.insert(0, row);
        let mut modules = snap.clone();
        let mut row = modules.module_states[0].clone();
        if conflict {
            row.1 = serde_json::json!({"synthetic_conflict": true});
        }
        modules.module_states.insert(0, row);
        for (label, mut malformed) in [("account", accounts), ("module", modules)] {
            malformed
                .sign_snapshot_mac_with_key(KEY.as_bytes())
                .unwrap();
            malformed
                .verify_snapshot_mac_with_key(KEY.as_bytes())
                .unwrap();
            let input = dir.p(&format!("malformed-{index}-{label}.json"));
            fs::write(&input, serde_json::to_vec(&malformed).unwrap()).unwrap();
            let destination = dir.p(&format!("must-not-create-{index}-{label}.redb"));
            let output = import(&input, &destination);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr)
                .contains(&format!("duplicate snapshot {label}")));
            assert!(!destination.exists());
            let forced = command(&dir.0)
                .env("NUSA_SNAPSHOT_MAC_KEY", KEY)
                .args(["--from", "snapshot", "--to", "kv", "--force", "--snapshot"])
                .arg(&input)
                .arg("--kv-path")
                .arg(&good)
                .output()
                .unwrap();
            assert!(!forced.status.success());
            assert!(String::from_utf8_lossy(&forced.stderr)
                .contains(&format!("duplicate snapshot {label}")));
            assert_eq!(fs::read(&good).unwrap(), original_destination);
        }
    }
    assert_eq!(fs::read(original).unwrap(), bytes);
}
