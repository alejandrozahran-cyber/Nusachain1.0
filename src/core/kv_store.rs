//! Batch 27: embedded key-value storage abstraction.
//!
//! Architecture change authorized by Zahran (Direktur) on 21 Dec
//! 2026: Postgres -> embedded KV (RocksDB or equivalent). The
//! backend chosen here is **redb**, a pure-Rust embedded ACID
//! key-value store, instead of the `rocksdb` crate:
//!
//! - `rocksdb` is a native C++ build (bindgen + libclang + a C++
//!   toolchain). It is a build risk in CI and on the primary dev
//!   machine (Windows laptop without a native toolchain), and it
//!   adds many minutes of C++ compilation to every clean build.
//! - redb is pure Rust, compiles everywhere `cargo` does, and
//!   provides the properties this node actually needs: ACID
//!   write transactions (atomic multi-key batch commit),
//!   crash recovery (a torn/uncommitted write transaction is
//!   never visible after reopen), and MVCC reads.
//!
//! The [`KvStore`] trait is the storage abstraction: WorldState
//! depends on the trait, not on redb, so a RocksDB implementation
//! can be dropped in later behind the same interface if a future
//! batch wants it. `NUSA_STORAGE=rocksdb` is accepted as an alias
//! for the embedded-KV backend (see `WorldState::new`).

use std::path::Path;
use std::sync::Arc;

/// One atomic batch of writes: `(key, Some(value))` inserts or
/// replaces, `(key, None)` deletes. All entries commit or none do.
pub type KvBatch = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// Embedded KV storage abstraction (batch 27).
///
/// Implementations must guarantee:
/// - `write_batch` is atomic and durable once it returns `Ok`
///   (crash after `Ok` => batch visible after reopen; crash
///   during => batch fully absent, never partially applied).
/// - `get` / `scan_prefix` observe the last committed batch.
pub trait KvStore: Send + Sync {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String>;
    fn write_batch(&self, batch: &KvBatch) -> Result<(), String>;
    /// All `(key, value)` pairs whose key starts with `prefix`,
    /// sorted by key.
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String>;
    /// Human-readable backend name for logs/status.
    fn backend_name(&self) -> &'static str;
}

const TABLE: redb::TableDefinition<&[u8], &[u8]> = redb::TableDefinition::new("nusa_state");

/// redb-backed [`KvStore`]. One table, byte keys/values; the
/// WorldState layer owns key layout and value encoding.
pub struct RedbKvStore {
    db: redb::Database,
}

impl RedbKvStore {
    /// Open (creating if absent) the KV database at `path`.
    /// Parent directories are created. Opening an existing file
    /// runs redb crash recovery: the last committed write
    /// transaction is the visible state.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("kv: create dir {}: {}", parent.display(), e))?;
            }
        }
        let db = redb::Database::create(path)
            .map_err(|e| format!("kv: open {}: {}", path.display(), e))?;
        // Ensure the table exists so read transactions on a fresh
        // database do not fail with TableDoesNotExist.
        let txn = db
            .begin_write()
            .map_err(|e| format!("kv: begin_write: {}", e))?;
        {
            let _table = txn
                .open_table(TABLE)
                .map_err(|e| format!("kv: open_table: {}", e))?;
        }
        txn.commit().map_err(|e| format!("kv: commit: {}", e))?;
        Ok(Self { db })
    }
}

impl KvStore for RedbKvStore {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| format!("kv: begin_read: {}", e))?;
        let table = txn
            .open_table(TABLE)
            .map_err(|e| format!("kv: open_table: {}", e))?;
        let value = table
            .get(key)
            .map_err(|e| format!("kv: get: {}", e))?
            .map(|guard| guard.value().to_vec());
        Ok(value)
    }

    fn write_batch(&self, batch: &KvBatch) -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        // One redb write transaction for the whole batch: this is
        // the atomic commit point (block apply / module-op
        // savepoint release). If the process dies before commit,
        // none of the batch is visible after reopen.
        let txn = self
            .db
            .begin_write()
            .map_err(|e| format!("kv: begin_write: {}", e))?;
        {
            let mut table = txn
                .open_table(TABLE)
                .map_err(|e| format!("kv: open_table: {}", e))?;
            for (key, value) in batch {
                match value {
                    Some(value) => {
                        table
                            .insert(key.as_slice(), value.as_slice())
                            .map_err(|e| format!("kv: insert: {}", e))?;
                    }
                    None => {
                        table
                            .remove(key.as_slice())
                            .map_err(|e| format!("kv: remove: {}", e))?;
                    }
                }
            }
        }
        txn.commit().map_err(|e| format!("kv: commit: {}", e))?;
        Ok(())
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
        let txn = self
            .db
            .begin_read()
            .map_err(|e| format!("kv: begin_read: {}", e))?;
        let table = txn
            .open_table(TABLE)
            .map_err(|e| format!("kv: open_table: {}", e))?;
        let mut out = Vec::new();
        // Range from prefix to prefix-with-last-byte-incremented
        // would break on 0xFF suffixes; scan from prefix and stop
        // at the first non-matching key instead (keys are sorted).
        let range = table
            .range::<&[u8]>(prefix..)
            .map_err(|e| format!("kv: range: {}", e))?;
        for entry in range {
            let (key, value) = entry.map_err(|e| format!("kv: range entry: {}", e))?;
            if !key.value().starts_with(prefix) {
                break;
            }
            out.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok(out)
    }

    fn backend_name(&self) -> &'static str {
        "redb (embedded KV)"
    }
}

/// Open the default embedded-KV store at `path` behind the trait.
pub fn open_kv_store(path: &Path) -> Result<Arc<dyn KvStore>, String> {
    Ok(Arc::new(RedbKvStore::open(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "nusa-kv-test-{}-{}-{}.redb",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        p
    }

    #[test]
    fn batch_commit_reopen_and_delete() {
        let path = temp_path("batch");
        {
            let store = RedbKvStore::open(&path).unwrap();
            store
                .write_batch(&vec![
                    (b"a/1".to_vec(), Some(b"one".to_vec())),
                    (b"a/2".to_vec(), Some(b"two".to_vec())),
                    (b"b/1".to_vec(), Some(b"bee".to_vec())),
                ])
                .unwrap();
            assert_eq!(store.get(b"a/1").unwrap(), Some(b"one".to_vec()));
            // Atomic batch: replace + delete together.
            store
                .write_batch(&vec![
                    (b"a/1".to_vec(), Some(b"ONE".to_vec())),
                    (b"a/2".to_vec(), None),
                ])
                .unwrap();
            assert_eq!(store.get(b"a/2").unwrap(), None);
            let scanned = store.scan_prefix(b"a/").unwrap();
            assert_eq!(scanned, vec![(b"a/1".to_vec(), b"ONE".to_vec())]);
        }
        // Reopen (crash-recovery path): committed state survives.
        {
            let store = RedbKvStore::open(&path).unwrap();
            assert_eq!(store.get(b"a/1").unwrap(), Some(b"ONE".to_vec()));
            assert_eq!(store.get(b"b/1").unwrap(), Some(b"bee".to_vec()));
            assert_eq!(store.get(b"missing").unwrap(), None);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn uncommitted_write_is_invisible_after_reopen() {
        // Simulate a crash mid-batch: begin a write transaction,
        // insert, then drop it without commit (what a kill -9
        // leaves behind). After reopen the insert must be absent
        // and previously committed data intact.
        let path = temp_path("crash");
        {
            let store = RedbKvStore::open(&path).unwrap();
            store
                .write_batch(&vec![(b"k".to_vec(), Some(b"committed".to_vec()))])
                .unwrap();
            let txn = store.db.begin_write().unwrap();
            {
                let mut table = txn.open_table(TABLE).unwrap();
                table
                    .insert(b"k".as_slice(), b"partial".as_slice())
                    .unwrap();
                table
                    .insert(b"k2".as_slice(), b"partial".as_slice())
                    .unwrap();
            }
            drop(txn); // abort: no commit
        }
        {
            let store = RedbKvStore::open(&path).unwrap();
            assert_eq!(store.get(b"k").unwrap(), Some(b"committed".to_vec()));
            assert_eq!(store.get(b"k2").unwrap(), None);
        }
        let _ = std::fs::remove_file(&path);
    }
}
