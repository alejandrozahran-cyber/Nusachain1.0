//! Batch 27 storage migration tool: Postgres <-> embedded KV.
//!
//! Uses the existing state-snapshot export/import (the same
//! MAC-authenticated format as state sync), so the migration is
//! verified end to end: the target's recomputed
//! `module_state_hash` must equal the source snapshot hash or
//! the import rolls itself back and this tool exits non-zero.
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
//! file; Postgres state must not move under the export).
//! Refuses to overwrite a target whose tip height > 0 unless
//! --force is given.

use std::path::PathBuf;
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

fn parse_args() -> Result<Args, String> {
    let mut from = String::new();
    let mut to = String::new();
    let mut kv_path: Option<PathBuf> = None;
    let mut snapshot: Option<PathBuf> = None;
    let mut force = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--from" => from = it.next().ok_or("--from needs a value")?,
            "--to" => to = it.next().ok_or("--to needs a value")?,
            "--kv-path" => {
                kv_path = Some(PathBuf::from(it.next().ok_or("--kv-path needs a value")?))
            }
            "--snapshot" => {
                snapshot = Some(PathBuf::from(it.next().ok_or("--snapshot needs a value")?))
            }
            "--force" => force = true,
            "-h" | "--help" => {
                println!(
                    "usage: migrate-storage --from postgres|kv|snapshot --to kv|postgres|snapshot \
                     [--kv-path PATH] [--snapshot FILE] [--force]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {}", other)),
        }
    }
    if from.is_empty() || to.is_empty() {
        return Err("--from and --to are required (postgres|kv|snapshot -> kv|postgres)".into());
    }
    if from == to {
        return Err("--from and --to must differ".into());
    }
    Ok(Args {
        from,
        to,
        kv_path: kv_path.unwrap_or_else(nusa_chain::core::state::default_kv_path),
        snapshot,
        force,
    })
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
        match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()))
        {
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
            match serde_json::to_string(&snap)
                .map_err(|e| e.to_string())
                .and_then(|text| std::fs::write(path, text).map_err(|e| e.to_string()))
            {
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
        println!("✅ Export snapshot selesai.");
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
