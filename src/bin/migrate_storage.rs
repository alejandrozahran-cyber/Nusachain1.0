//! Batch 27 storage migration tool: Postgres <-> embedded KV.
//!
//! Uses the existing state-snapshot export/import (the same
//! MAC-authenticated format as state sync), so the migration is
//! verified end to end: the target's recomputed
//! `module_state_hash` must equal the source snapshot hash or
//! the import rolls itself back and this tool exits non-zero.
//! This transfers the finalized snapshot state, not an archival
//! copy of historical blocks, transactions, or module receipts.
//! Preserve the original database and independent history backups.
//!
//! Usage:
//!   migrate-storage --from postgres --to kv [--kv-path data/nusa-kv.redb]
//!   migrate-storage --from kv --to postgres [--kv-path data/nusa-kv.redb]   (rollback)
//!   migrate-storage --from postgres --to kv --snapshot snap.json           (also write snapshot file)
//!   migrate-storage --from snapshot --snapshot snap.json --to kv
//!
//! Environment: DATABASE_URL (Postgres side), NUSA_KV_PATH
//! (default KV path), NUSA_SNAPSHOT_MAC_KEY (required in
//! production; export/import fail closed without it there).
//! The node must be STOPPED while migrating (redb locks its
//! file; Postgres state must not move under the export). Work on
//! operator-controlled, stable paths; an existing KV source is required.
//! Snapshot exports always require a fresh file, even with --force;
//! an incomplete output after an I/O failure is not a valid backup.
//! Refuses to overwrite a target whose tip height > 0 unless
//! --force is given. This preflight does not change snapshot MAC,
//! import, persistence, or rollback semantics.

use std::collections::HashSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nusa_chain::core::state::ExportedStateSnapshot;
use nusa_chain::core::WorldState;

struct Args {
    from: String,
    to: String,
    kv_path: PathBuf,
    snapshot: Option<PathBuf>,
    force: bool,
}

fn canonical_backend(raw: &str) -> Result<String, String> {
    match raw {
        "postgres" | "pg" => Ok("postgres".into()),
        "kv" | "rocksdb" | "redb" => Ok("kv".into()),
        "snapshot" => Ok("snapshot".into()),
        _ => Err("unknown backend; use postgres, kv, or snapshot".into()),
    }
}

fn parse_args() -> Result<Args, String> {
    let mut from = None;
    let mut to = None;
    let mut kv_path: Option<PathBuf> = None;
    let mut snapshot: Option<PathBuf> = None;
    let mut force = false;
    let mut seen = HashSet::new();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if !seen.insert(arg.clone()) {
            return Err("duplicate CLI option".into());
        }
        let mut value = || {
            it.next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--from" => from = Some(canonical_backend(&value()?)?),
            "--to" => to = Some(canonical_backend(&value()?)?),
            "--kv-path" => kv_path = Some(PathBuf::from(value()?)),
            "--snapshot" => snapshot = Some(PathBuf::from(value()?)),
            "--force" => force = true,
            "-h" | "--help" => {
                println!(
                    "usage: migrate-storage --from postgres|kv|snapshot --to kv|postgres|snapshot \
                     [--kv-path PATH] [--snapshot FILE] [--force]"
                );
                std::process::exit(0);
            }
            _ => return Err("unknown CLI option".into()),
        }
    }
    let from = from.ok_or("--from is required")?;
    let to = to.ok_or("--to is required")?;
    if from == to {
        return Err("--from and --to must use distinct backends (including aliases)".into());
    }
    if (from == "snapshot" || to == "snapshot") && snapshot.is_none() {
        return Err("snapshot backend requires --snapshot FILE".into());
    }
    if to == "snapshot" && force {
        return Err("--force cannot be used for snapshot export".into());
    }
    if kv_path.is_some() && from != "kv" && to != "kv" {
        return Err("--kv-path requires a KV backend".into());
    }
    let args = Args {
        from,
        to,
        kv_path: kv_path.unwrap_or_else(nusa_chain::core::state::default_kv_path),
        snapshot,
        force,
    };
    preflight_paths(&args)?;
    Ok(args)
}

fn regular_file(path: &Path) -> Result<Metadata, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| "source must be an existing regular file".to_string())?;
    if !metadata.is_file() {
        return Err("source must be a regular file, not a symlink/device/FIFO".into());
    }
    Ok(metadata)
}

fn existing_regular_or_absent(path: &Path) -> Result<Option<Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err("KV destination must be a regular file or absent".into()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot inspect KV destination".into()),
    }
}

fn canonical_parent_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    Some(fs::canonicalize(parent).ok()?.join(path.file_name()?))
}

fn existing_path_alias(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Some(left), Some(right)) = (canonical_parent_path(a), canonical_parent_path(b)) {
        if left == right {
            return true;
        }
    }
    if let (Ok(left), Ok(right)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if left == right {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) = (fs::metadata(a), fs::metadata(b)) {
            if left.dev() == right.dev() && left.ino() == right.ino() {
                return true;
            }
        }
    }
    false
}

fn preflight_paths(args: &Args) -> Result<(), String> {
    if args.from == "kv" {
        // WorldState::new_kv creates a store when absent. A typo must
        // not turn into a plausible successful empty backup.
        regular_file(&args.kv_path)?;
    } else if args.to == "kv" {
        existing_regular_or_absent(&args.kv_path)?;
    }
    if let Some(path) = &args.snapshot {
        if (args.from == "kv" || args.to == "kv") && existing_path_alias(&args.kv_path, path) {
            return Err("snapshot and KV paths must not refer to the same file".into());
        }
        if args.from == "snapshot" {
            regular_file(path)?;
        } else {
            // Early refusal before opening a backend; the exclusive
            // file creation below enforces no-clobber at write time.
            match fs::symlink_metadata(path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => return Err("snapshot export requires a new file".into()),
                Err(_) => return Err("cannot inspect snapshot export path".into()),
            }
        }
    }
    Ok(())
}

fn same_regular_file(before: &Metadata, after: &Metadata) -> bool {
    if !before.is_file()
        || !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return false;
        }
    }
    true
}

// Exported account addresses and module names are unique identities.
// A duplicate input row is ambiguous: the KV path collapses map keys,
// while relational storage expects unique keys. Refuse before opening
// the offline migration target, without changing core snapshot semantics.
fn validate_snapshot_unique_rows(snap: &ExportedStateSnapshot) -> Result<(), String> {
    let mut accounts = HashSet::new();
    for account in &snap.accounts {
        if !accounts.insert(account.address.as_str()) {
            return Err("duplicate snapshot account".into());
        }
    }
    let mut modules = HashSet::new();
    for (name, _) in &snap.module_states {
        if !modules.insert(name.as_str()) {
            return Err("duplicate snapshot module".into());
        }
    }
    Ok(())
}

fn read_snapshot(path: &Path) -> Result<ExportedStateSnapshot, String> {
    // Portable checks require a trusted and stable directory. Known
    // symlinks and special files are rejected before opening; no
    // claim of protection against a hostile concurrent path replacement.
    let initial = regular_file(path)?;
    let mut file = File::open(path).map_err(|_| "cannot open snapshot")?;
    let opened = file.metadata().map_err(|_| "cannot inspect snapshot")?;
    if !same_regular_file(&initial, &opened) {
        return Err("snapshot changed before it was opened".into());
    }
    let limit = opened
        .len()
        .checked_add(1)
        .ok_or("invalid snapshot length")?;
    let mut reader = BufReader::new((&mut file).take(limit));
    let snap = serde_json::from_reader(&mut reader).map_err(|_| "invalid snapshot JSON")?;
    if reader.get_ref().limit() != 1 {
        return Err("snapshot length changed during read".into());
    }
    if !same_regular_file(
        &opened,
        &file.metadata().map_err(|_| "cannot inspect snapshot")?,
    ) {
        return Err("snapshot changed during read".into());
    }
    validate_snapshot_unique_rows(&snap)?;
    Ok(snap)
}

fn write_new_snapshot(path: &Path, snap: &ExportedStateSnapshot) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "snapshot export requires a new writable file")?;
    {
        let mut writer = BufWriter::new(&mut file);
        serde_json::to_writer(&mut writer, snap)
            .map_err(|_| "snapshot write failed; incomplete file is not a backup")?;
        writer
            .flush()
            .map_err(|_| "snapshot flush failed; incomplete file is not a backup")?;
    }
    file.sync_all()
        .map_err(|_| "snapshot sync failed; incomplete file is not a backup".into())
}

async fn open_backend(kind: &str, kv_path: &PathBuf) -> Result<WorldState, String> {
    match kind {
        "postgres" | "pg" => Ok(WorldState::new_postgres().await),
        "kv" | "rocksdb" | "redb" => WorldState::new_kv(kv_path).await,
        other => Err(format!("unknown backend: {}", other)),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    dotenvy::dotenv().ok();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("❌ {}", e);
            return ExitCode::FAILURE;
        }
    };

    // 1. Export from the source (or read the snapshot file).
    let snap: ExportedStateSnapshot = if args.from == "snapshot" {
        let Some(path) = &args.snapshot else {
            eprintln!("❌ --from snapshot needs --snapshot FILE");
            return ExitCode::FAILURE;
        };
        match read_snapshot(path) {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("❌ membaca snapshot {}: {}", path.display(), e);
                return ExitCode::FAILURE;
            }
        }
    } else {
        let src = match open_backend(&args.from, &args.kv_path).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("❌ membuka backend sumber {}: {}", args.from, e);
                return ExitCode::FAILURE;
            }
        };
        println!(
            "📤 Export dari {} (tip height {:?})...",
            src.storage_backend_name(),
            src.try_latest_block()
                .await
                .ok()
                .flatten()
                .map(|b| b.height)
        );
        match src.export_state_snapshot(Vec::new()).await {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("❌ export snapshot gagal: {}", e);
                return ExitCode::FAILURE;
            }
        }
    };
    println!(
        "   snapshot: height={} accounts={} module_states={} state_hash={}",
        snap.height,
        snap.accounts.len(),
        snap.module_states.len(),
        snap.module_state_hash_post
    );
    if args.from != "snapshot" {
        if let Some(path) = &args.snapshot {
            match write_new_snapshot(path, &snap) {
                Ok(()) => println!("   snapshot ditulis ke {}", path.display()),
                Err(e) => {
                    eprintln!("❌ menulis snapshot {}: {}", path.display(), e);
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    if args.to == "snapshot" {
        // Export-only mode (snapshot file written above).
        if args.snapshot.is_none() {
            eprintln!("❌ --to snapshot needs --snapshot FILE");
            return ExitCode::FAILURE;
        }
        println!("✅ Export snapshot selesai (state snapshot; bukan arsip histori lengkap).");
        return ExitCode::SUCCESS;
    }

    // 2. Open target, refuse to clobber a non-empty chain.
    let dst = match open_backend(&args.to, &args.kv_path).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("❌ membuka backend tujuan {}: {}", args.to, e);
            return ExitCode::FAILURE;
        }
    };
    // Batch 41: a corrupt target tip must not read as
    // height 0 and bypass the refuse-to-clobber guard.
    let dst_height = match dst.try_latest_block().await {
        Ok(tip) => tip.map(|b| b.height).unwrap_or(0),
        Err(e) => {
            eprintln!(
                "❌ target {} tip tidak terbaca ({}); menolak migrasi",
                dst.storage_backend_name(),
                e
            );
            return ExitCode::FAILURE;
        }
    };
    if dst_height > 0 && !args.force {
        eprintln!(
            "❌ target {} sudah punya chain di height {} — menolak menimpa tanpa --force",
            dst.storage_backend_name(),
            dst_height
        );
        return ExitCode::FAILURE;
    }

    // 3. Import + verify equivalence (import itself recomputes
    //    the state hash and rolls back on mismatch).
    println!("📥 Import ke {}...", dst.storage_backend_name());
    match dst.import_state_snapshot(&snap).await {
        Ok(hash) => {
            if hash != snap.module_state_hash_post {
                eprintln!(
                    "❌ state hash tidak sama: sumber {} vs tujuan {}",
                    snap.module_state_hash_post, hash
                );
                return ExitCode::FAILURE;
            }
            if let Err(e) = dst.persist_kv().await {
                eprintln!("❌ persist tujuan gagal: {}", e);
                return ExitCode::FAILURE;
            }
            println!(
                "✅ Migrasi selesai: {} -> {}, height={}, accounts={}, state_hash={} (identik)",
                args.from,
                args.to,
                snap.height,
                snap.accounts.len(),
                hash
            );
            println!("   State snapshot identik; histori transaksi/receipt tidak dijamin ikut. Simpan database dan arsip asli.");
            println!(
                "   Langkah berikutnya: set NUSA_STORAGE={} lalu start node.",
                if args.to == "kv" {
                    "rocksdb"
                } else {
                    "postgres"
                }
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("❌ import snapshot gagal (target tidak berubah): {}", e);
            ExitCode::FAILURE
        }
    }
}
