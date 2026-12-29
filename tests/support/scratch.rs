//! Test-only isolated temporary directories, with atomic collision handling.
//! Never reuse or remove an existing directory that this instance did not create.
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(prefix: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("fixture clock")
            .as_nanos();
        Self::create(&std::env::temp_dir(), prefix, stamp, &NEXT)
            .expect("create isolated test fixture")
    }

    fn create(root: &Path, prefix: &str, stamp: u128, sequence: &AtomicU64) -> io::Result<Self> {
        // The clock is not a unique identifier: parallel tests can read the
        // same tick. Allocate a process-wide sequence and use create_dir as
        // the atomic ownership check. Already-existing paths stay untouched.
        for _ in 0..128 {
            let seq = sequence.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!("{prefix}-{}-{stamp}-{seq}", std::process::id()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "isolated fixture name allocation exhausted",
        ))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // This path was successfully created by this instance.
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fixed_timestamp_concurrent_fixture_allocation_preserves_existing_path() {
    let root = Scratch::new("zarax-test-scratch");
    let prefix = "collision-control";
    let stamp = 42;
    let existing = root
        .0
        .join(format!("{prefix}-{}-{stamp}-0", std::process::id()));
    fs::create_dir(&existing).unwrap();
    fs::write(existing.join("sentinel"), b"untouched").unwrap();
    let seq = AtomicU64::new(0);
    let fixtures = std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..32)
            .map(|_| scope.spawn(|| Scratch::create(&root.0, prefix, stamp, &seq).unwrap()))
            .collect();
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    let distinct = fixtures
        .iter()
        .map(|f| f.0.clone())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(distinct.len(), 32);
    assert!(!distinct.contains(&existing));
    #[cfg(unix)]
    for f in &fixtures {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&f.0).unwrap().permissions().mode() & 0o077, 0);
    }
    drop(fixtures);
    assert_eq!(fs::read(existing.join("sentinel")).unwrap(), b"untouched");
    assert!(distinct.iter().all(|path| !path.exists()));
}
