//! Versioned, admin-authorized upgrades with a state-migration guard.
//!
//! This replaces the old string-swap stub (propose any string, then
//! assign it). The rules enforced here:
//!
//! 1. **Monotonic versions.** Versions are `major.minor.patch` and a
//!    proposal must be strictly greater than the current version;
//!    downgrades and re-proposing the current version are rejected.
//!    The state schema version must likewise strictly increase.
//! 2. **Authorization.** A proposal must carry an Ed25519 signature
//!    from the configured admin key over [`upgrade_signing_payload`],
//!    which binds the from/to versions, the target schema version,
//!    and the checksum of the state the upgrade was proposed against.
//!    A signature for one upgrade cannot be replayed for another, and
//!    once executed the from-version no longer matches, so the same
//!    signed proposal cannot be applied twice.
//! 3. **Migration guard.** [`UpgradeManager::execute_upgrade`] first
//!    checks that the supplied current state hashes to the checksum
//!    bound into the signed proposal; if the state has moved on since
//!    the proposal was signed, execution is refused (proposal kept,
//!    so the correct state can still be presented).
//! 4. **Rollback safety.** The migration closure runs on the current
//!    state bytes and only its successful output is committed:
//!    version, schema, and checksum move together, after the
//!    migration has succeeded. A failed migration leaves the manager
//!    exactly on the old version/schema/checksum and clears the
//!    pending proposal, so a retry needs a fresh signed proposal.
//!
//! Startup wiring (batch 8): [`UpgradeConfig::from_env`] reads the
//! admin pubkey / node version / state schema version / state-file
//! path from the environment, and [`run_startup_guard`] is called by
//! the node right after `.env` load. Production (mainnet, a
//! non-empty `VALIDATORS`, or `NUSA_PRODUCTION=true`) fails closed
//! when no valid admin pubkey is configured; dev without a pubkey
//! runs with upgrades explicitly disabled. The persisted
//! `{version, schema_version, state_checksum}` JSON is written
//! atomically (temp file + rename); startup refuses when the
//! persisted version/schema is newer than the binary (downgrade
//! protection), and an older persisted state yields a manager
//! awaiting an admin-signed proposal. The RPC surface
//! (`crate::rpc::upgrade`: `GET /upgrade/status`,
//! `POST /upgrade/propose`, `POST /upgrade/execute`) submits
//! proposals to the manager and executes via
//! [`execute_and_persist`].

use std::fmt;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// `major.minor.patch` version, ordered lexicographically by field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Version { major, minor, patch }
    }

    pub fn parse(s: &str) -> Result<Self, UpgradeError> {
        let mut parts = s.split('.');
        let mut next = |what: &str| -> Result<u64, UpgradeError> {
            parts
                .next()
                .and_then(|p| p.parse::<u64>().ok())
                .ok_or_else(|| {
                    UpgradeError::InvalidVersion(format!("{s:?}: bad {what} component"))
                })
        };
        let version = Version {
            major: next("major")?,
            minor: next("minor")?,
            patch: next("patch")?,
        };
        if parts.next().is_some() {
            return Err(UpgradeError::InvalidVersion(format!(
                "{s:?}: expected major.minor.patch"
            )));
        }
        Ok(version)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    InvalidVersion(String),
    /// Proposed version is not strictly greater than current.
    NotMonotonic { current: Version, proposed: Version },
    /// Proposed schema version is not strictly greater than current.
    SchemaNotMonotonic { current: u64, proposed: u64 },
    /// Signature does not verify under the configured admin key.
    Unauthorized,
    AlreadyPending,
    NoPendingUpgrade,
    /// State presented at execution is not the state the signed
    /// proposal was made against.
    StateChecksumMismatch { expected: [u8; 32], actual: [u8; 32] },
    /// Migration closure failed; old version/schema/checksum kept.
    MigrationFailed(String),
    /// Production mode without `NUSA_UPGRADE_ADMIN_PUBKEY`:
    /// fail closed rather than run with upgrades unguarded.
    MissingAdminPubkey,
    /// `NUSA_UPGRADE_ADMIN_PUBKEY` is set but not a valid
    /// 32-byte Ed25519 public key in hex.
    InvalidAdminPubkey(String),
    /// Other invalid upgrade configuration (version/schema env).
    InvalidConfig(String),
    /// Persisted state was written by a newer binary; starting this
    /// binary against it would be a downgrade.
    PersistedVersionNewer { persisted: Version, binary: Version },
    /// Persisted state schema is newer than this binary implements.
    PersistedSchemaNewer { persisted: u64, binary: u64 },
    /// Reading/writing the persisted upgrade-state file failed.
    Persistence(String),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpgradeError::InvalidVersion(msg) => write!(f, "invalid version: {msg}"),
            UpgradeError::NotMonotonic { current, proposed } => write!(
                f,
                "upgrade to {proposed} is not monotonic (current {current}); downgrades are rejected"
            ),
            UpgradeError::SchemaNotMonotonic { current, proposed } => write!(
                f,
                "schema version {proposed} is not greater than current schema {current}"
            ),
            UpgradeError::Unauthorized => {
                write!(f, "upgrade proposal is not signed by the admin key")
            }
            UpgradeError::AlreadyPending => write!(f, "an upgrade is already pending"),
            UpgradeError::NoPendingUpgrade => write!(f, "no pending upgrade"),
            UpgradeError::StateChecksumMismatch { expected, actual } => write!(
                f,
                "state checksum mismatch: proposal was signed against {}, presented state hashes to {}",
                hex::encode(expected),
                hex::encode(actual)
            ),
            UpgradeError::MigrationFailed(msg) => {
                write!(f, "state migration failed, old version kept: {msg}")
            }
            UpgradeError::MissingAdminPubkey => write!(
                f,
                "NUSA_UPGRADE_ADMIN_PUBKEY is not set but this node is in production mode \
                 (NUSA_NETWORK=mainnet, VALIDATORS non-empty, or NUSA_PRODUCTION=true); \
                 refusing to start with upgrades unguarded — set the admin Ed25519 \
                 public key (hex, 32 bytes) or run as dev (non-mainnet, no VALIDATORS)"
            ),
            UpgradeError::InvalidAdminPubkey(msg) => {
                write!(f, "invalid NUSA_UPGRADE_ADMIN_PUBKEY: {msg}")
            }
            UpgradeError::InvalidConfig(msg) => write!(f, "invalid upgrade config: {msg}"),
            UpgradeError::PersistedVersionNewer { persisted, binary } => write!(
                f,
                "persisted upgrade state is version {persisted}, newer than this binary \
                 ({binary}); refusing to downgrade — run the newer binary or restore \
                 matching state"
            ),
            UpgradeError::PersistedSchemaNewer { persisted, binary } => write!(
                f,
                "persisted state schema {persisted} is newer than this binary's schema \
                 {binary}; refusing to downgrade — run the newer binary or restore \
                 matching state"
            ),
            UpgradeError::Persistence(msg) => {
                write!(f, "upgrade state persistence failed: {msg}")
            }
        }
    }
}

impl std::error::Error for UpgradeError {}

/// Domain-separated SHA-256 checksum of a serialized state snapshot.
pub fn state_checksum(state: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"nusa-upgrade-state:v1\n");
    hasher.update((state.len() as u64).to_le_bytes());
    hasher.update(state);
    hasher.finalize().into()
}

/// The exact bytes the admin key signs to authorize one upgrade.
pub fn upgrade_signing_payload(
    current: &Version,
    proposed: &Version,
    proposed_schema_version: u64,
    pre_state_checksum: &[u8; 32],
) -> Vec<u8> {
    format!(
        "nusa-upgrade:v1\n{current}\n{proposed}\n{proposed_schema_version}\n{}",
        hex::encode(pre_state_checksum)
    )
    .into_bytes()
}

/// The exact bytes the admin key signs to authorize *executing* a
/// pending proposal with a specific migration outcome. Distinct
/// domain from [`upgrade_signing_payload`], and binds the
/// post-state checksum so the migrated bytes cannot be swapped
/// after signing. Used by the RPC execute endpoint; in-process
/// callers of [`UpgradeManager::execute_upgrade`] do not need it.
pub fn upgrade_execute_signing_payload(
    current: &Version,
    proposed: &Version,
    proposed_schema_version: u64,
    pre_state_checksum: &[u8; 32],
    post_state_checksum: &[u8; 32],
) -> Vec<u8> {
    format!(
        "nusa-upgrade-execute:v1\n{current}\n{proposed}\n{proposed_schema_version}\n{}\n{}",
        hex::encode(pre_state_checksum),
        hex::encode(post_state_checksum)
    )
    .into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeProposal {
    pub new_version: Version,
    pub new_schema_version: u64,
    pub pre_state_checksum: [u8; 32],
}

/// Returned on successful execution. The caller must persist
/// `migrated_state` together with the new version/schema; until it
/// does, restarting from the old persisted state + old version is
/// still consistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReceipt {
    pub from_version: Version,
    pub to_version: Version,
    pub from_schema_version: u64,
    pub to_schema_version: u64,
    pub pre_state_checksum: [u8; 32],
    pub post_state_checksum: [u8; 32],
    pub migrated_state: Vec<u8>,
}

pub struct UpgradeManager {
    current_version: Version,
    schema_version: u64,
    state_checksum: [u8; 32],
    admin_pubkey: [u8; 32],
    pending: Option<UpgradeProposal>,
}

impl UpgradeManager {
    pub fn new(
        current_version: Version,
        schema_version: u64,
        initial_state: &[u8],
        admin_pubkey: [u8; 32],
    ) -> Self {
        UpgradeManager {
            current_version,
            schema_version,
            state_checksum: state_checksum(initial_state),
            admin_pubkey,
            pending: None,
        }
    }

    /// Rebuild a manager from persisted state (startup path): the
    /// checksum is the one recorded at the last executed migration,
    /// not recomputed from state bytes the node does not snapshot
    /// at boot.
    pub fn from_persisted(
        current_version: Version,
        schema_version: u64,
        state_checksum: [u8; 32],
        admin_pubkey: [u8; 32],
    ) -> Self {
        UpgradeManager {
            current_version,
            schema_version,
            state_checksum,
            admin_pubkey,
            pending: None,
        }
    }

    pub fn current_version(&self) -> Version {
        self.current_version
    }

    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn state_checksum(&self) -> [u8; 32] {
        self.state_checksum
    }

    pub fn pending(&self) -> Option<&UpgradeProposal> {
        self.pending.as_ref()
    }

    /// The configured admin public key (public information; the RPC
    /// status endpoint reports it so operators can confirm which
    /// key must sign).
    pub fn admin_pubkey(&self) -> [u8; 32] {
        self.admin_pubkey
    }

    /// Verify an admin Ed25519 signature over `payload` (strict
    /// verification, same as proposal authorization).
    pub fn verify_admin_signature(
        &self,
        payload: &[u8],
        admin_signature: &[u8; 64],
    ) -> Result<(), UpgradeError> {
        let verifying_key = VerifyingKey::from_bytes(&self.admin_pubkey)
            .map_err(|_| UpgradeError::Unauthorized)?;
        verifying_key
            .verify_strict(payload, &Signature::from_bytes(admin_signature))
            .map_err(|_| UpgradeError::Unauthorized)
    }

    /// Record a signed upgrade proposal. Rejects non-monotonic
    /// version/schema, a second pending proposal, and any signature
    /// that does not verify under the admin key for exactly this
    /// (from, to, schema, state-checksum) tuple.
    pub fn propose_upgrade(
        &mut self,
        new_version: Version,
        new_schema_version: u64,
        admin_signature: &[u8; 64],
    ) -> Result<(), UpgradeError> {
        if self.pending.is_some() {
            return Err(UpgradeError::AlreadyPending);
        }
        if new_version <= self.current_version {
            return Err(UpgradeError::NotMonotonic {
                current: self.current_version,
                proposed: new_version,
            });
        }
        if new_schema_version <= self.schema_version {
            return Err(UpgradeError::SchemaNotMonotonic {
                current: self.schema_version,
                proposed: new_schema_version,
            });
        }
        let payload = upgrade_signing_payload(
            &self.current_version,
            &new_version,
            new_schema_version,
            &self.state_checksum,
        );
        self.verify_admin_signature(&payload, admin_signature)?;

        self.pending = Some(UpgradeProposal {
            new_version,
            new_schema_version,
            pre_state_checksum: self.state_checksum,
        });
        Ok(())
    }

    /// Execute the pending upgrade against `current_state`.
    ///
    /// The state must hash to the checksum bound into the signed
    /// proposal. `migration` transforms the old state bytes into the
    /// new schema's bytes; only on success do version, schema, and
    /// checksum advance (together). On migration failure nothing
    /// advances and the pending proposal is cleared.
    pub fn execute_upgrade(
        &mut self,
        current_state: &[u8],
        migration: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<UpgradeReceipt, UpgradeError> {
        let proposal = self.pending.clone().ok_or(UpgradeError::NoPendingUpgrade)?;

        let actual = state_checksum(current_state);
        if actual != proposal.pre_state_checksum {
            // Keep the proposal: presenting the state it was signed
            // against can still execute it.
            return Err(UpgradeError::StateChecksumMismatch {
                expected: proposal.pre_state_checksum,
                actual,
            });
        }

        let migrated_state = match migration(current_state) {
            Ok(bytes) => bytes,
            Err(msg) => {
                self.pending = None;
                return Err(UpgradeError::MigrationFailed(msg));
            }
        };

        let receipt = UpgradeReceipt {
            from_version: self.current_version,
            to_version: proposal.new_version,
            from_schema_version: self.schema_version,
            to_schema_version: proposal.new_schema_version,
            pre_state_checksum: proposal.pre_state_checksum,
            post_state_checksum: state_checksum(&migrated_state),
            migrated_state,
        };
        self.current_version = receipt.to_version;
        self.schema_version = receipt.to_schema_version;
        self.state_checksum = receipt.post_state_checksum;
        self.pending = None;
        Ok(receipt)
    }
}

// ---------------------------------------------------------------------
// Startup wiring: env config, persisted state, startup guard.
// ---------------------------------------------------------------------

/// Default persisted upgrade-state path (relative to the node's
/// working directory) when `NUSA_UPGRADE_STATE_FILE` is unset.
pub const DEFAULT_UPGRADE_STATE_FILE: &str = "data/upgrade-state.json";

/// Upgrade configuration resolved from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeConfig {
    /// Admin Ed25519 public key authorized to sign proposals.
    /// `None` only in dev mode (upgrades disabled); production
    /// without a key is an error, never `None`.
    pub admin_pubkey: Option<[u8; 32]>,
    /// Version this binary implements (`NUSA_NODE_VERSION`, default
    /// the Cargo package version).
    pub node_version: Version,
    /// State schema version this binary implements
    /// (`NUSA_STATE_SCHEMA_VERSION`, default 1).
    pub schema_version: u64,
    /// Persisted upgrade-state JSON path
    /// (`NUSA_UPGRADE_STATE_FILE`, default
    /// [`DEFAULT_UPGRADE_STATE_FILE`]).
    pub state_file: PathBuf,
    /// Production detection: `NUSA_NETWORK=mainnet`, non-empty
    /// `VALIDATORS`, or `NUSA_PRODUCTION=true`.
    pub production: bool,
}

impl UpgradeConfig {
    pub fn from_env() -> Result<Self, UpgradeError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Explicit-params core of [`Self::from_env`] so tests never
    /// mutate process environment.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpgradeError> {
        let production = get("NUSA_NETWORK")
            .map(|v| v.trim().eq_ignore_ascii_case("mainnet"))
            .unwrap_or(false)
            || get("VALIDATORS")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
            || get("NUSA_PRODUCTION")
                .map(|v| {
                    let v = v.trim();
                    v.eq_ignore_ascii_case("true") || v == "1"
                })
                .unwrap_or(false);

        let admin_pubkey = match get("NUSA_UPGRADE_ADMIN_PUBKEY") {
            Some(raw) if !raw.trim().is_empty() => {
                Some(parse_admin_pubkey(raw.trim())?)
            }
            _ if production => return Err(UpgradeError::MissingAdminPubkey),
            _ => None,
        };

        let node_version = match get("NUSA_NODE_VERSION") {
            Some(raw) if !raw.trim().is_empty() => Version::parse(raw.trim())
                .map_err(|e| {
                    UpgradeError::InvalidConfig(format!("NUSA_NODE_VERSION: {e}"))
                })?,
            _ => Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| {
                UpgradeError::InvalidConfig(format!(
                    "Cargo package version {:?} is not major.minor.patch: {e}",
                    env!("CARGO_PKG_VERSION")
                ))
            })?,
        };

        let schema_version = match get("NUSA_STATE_SCHEMA_VERSION") {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed: u64 = raw.trim().parse().map_err(|_| {
                    UpgradeError::InvalidConfig(format!(
                        "NUSA_STATE_SCHEMA_VERSION {:?} is not a positive integer",
                        raw.trim()
                    ))
                })?;
                if parsed == 0 {
                    return Err(UpgradeError::InvalidConfig(
                        "NUSA_STATE_SCHEMA_VERSION must be >= 1".to_string(),
                    ));
                }
                parsed
            }
            _ => 1,
        };

        let state_file = match get("NUSA_UPGRADE_STATE_FILE") {
            Some(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
            _ => PathBuf::from(DEFAULT_UPGRADE_STATE_FILE),
        };

        Ok(UpgradeConfig {
            admin_pubkey,
            node_version,
            schema_version,
            state_file,
            production,
        })
    }

    /// Upgrades are enabled iff an admin key is configured.
    pub fn enabled(&self) -> bool {
        self.admin_pubkey.is_some()
    }
}

fn parse_admin_pubkey(raw: &str) -> Result<[u8; 32], UpgradeError> {
    let hex_part = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let bytes = hex::decode(hex_part).map_err(|e| {
        UpgradeError::InvalidAdminPubkey(format!("not valid hex: {e}"))
    })?;
    let key: [u8; 32] = bytes.try_into().map_err(|b: Vec<u8>| {
        UpgradeError::InvalidAdminPubkey(format!(
            "expected 32 bytes (64 hex chars), got {} bytes",
            b.len()
        ))
    })?;
    VerifyingKey::from_bytes(&key).map_err(|_| {
        UpgradeError::InvalidAdminPubkey(
            "not a valid Ed25519 public key point".to_string(),
        )
    })?;
    Ok(key)
}

/// The persisted upgrade state: `{version, schema_version,
/// state_checksum}` as JSON, checksum hex-encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedUpgradeState {
    pub version: Version,
    pub schema_version: u64,
    pub state_checksum: [u8; 32],
}

impl PersistedUpgradeState {
    fn to_json(&self) -> String {
        serde_json::json!({
            "version": self.version.to_string(),
            "schema_version": self.schema_version,
            "state_checksum": hex::encode(self.state_checksum),
        })
        .to_string()
    }

    fn from_json(raw: &str) -> Result<Self, UpgradeError> {
        let value: serde_json::Value = serde_json::from_str(raw).map_err(|e| {
            UpgradeError::Persistence(format!("corrupt upgrade state JSON: {e}"))
        })?;
        let version_raw = value
            .get("version")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                UpgradeError::Persistence(
                    "upgrade state JSON missing string field \"version\"".to_string(),
                )
            })?;
        let version = Version::parse(version_raw).map_err(|e| {
            UpgradeError::Persistence(format!("upgrade state version: {e}"))
        })?;
        let schema_version = value
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| {
                UpgradeError::Persistence(
                    "upgrade state JSON missing integer field \"schema_version\""
                        .to_string(),
                )
            })?;
        let checksum_raw = value
            .get("state_checksum")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                UpgradeError::Persistence(
                    "upgrade state JSON missing string field \"state_checksum\""
                        .to_string(),
                )
            })?;
        let checksum_bytes = hex::decode(checksum_raw).map_err(|e| {
            UpgradeError::Persistence(format!(
                "upgrade state state_checksum is not valid hex: {e}"
            ))
        })?;
        let state_checksum: [u8; 32] =
            checksum_bytes.try_into().map_err(|b: Vec<u8>| {
                UpgradeError::Persistence(format!(
                    "upgrade state state_checksum must be 32 bytes, got {}",
                    b.len()
                ))
            })?;
        Ok(PersistedUpgradeState {
            version,
            schema_version,
            state_checksum,
        })
    }
}

/// Load persisted upgrade state. A missing file is `Ok(None)`
/// (fresh node); a present-but-corrupt file is an error — silently
/// ignoring it would defeat downgrade protection.
pub fn load_persisted_upgrade_state(
    path: &Path,
) -> Result<Option<PersistedUpgradeState>, UpgradeError> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(Some(PersistedUpgradeState::from_json(&raw)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(UpgradeError::Persistence(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

/// Save persisted upgrade state atomically: write a temp file in the
/// same directory, fsync, then rename over the target, so a crash
/// mid-write never leaves a torn JSON behind.
pub fn save_persisted_upgrade_state(
    path: &Path,
    state: &PersistedUpgradeState,
) -> Result<(), UpgradeError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                UpgradeError::Persistence(format!(
                    "cannot create {}: {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(state.to_json().as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(UpgradeError::Persistence(format!(
            "cannot write {} atomically: {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Outcome of the startup guard, retained by the node for its
/// lifetime so the manager (and its pending-proposal state) is the
/// one constructed at boot.
pub enum UpgradeStartup {
    /// Dev mode without an admin pubkey: upgrades disabled, node
    /// behavior otherwise unchanged, no state file touched.
    Disabled {
        node_version: Version,
        schema_version: u64,
    },
    /// Persisted state matches the binary (or this is a fresh node
    /// whose initial state was just recorded).
    Ready {
        manager: UpgradeManager,
        state_file: PathBuf,
        fresh: bool,
    },
    /// Persisted state is older than the binary: the manager sits
    /// on the persisted version/schema awaiting an admin-signed
    /// proposal to the binary's version/schema. The node continues
    /// starting; executing the migration is a separate, signed act.
    AwaitingProposal {
        manager: UpgradeManager,
        state_file: PathBuf,
        binary_version: Version,
        binary_schema_version: u64,
    },
}

impl UpgradeStartup {
    /// Honest one-line startup status (replaces the old
    /// "not yet wired into node startup" banner).
    pub fn status_line(&self) -> String {
        match self {
            UpgradeStartup::Disabled {
                node_version,
                schema_version,
            } => format!(
                "⚠️  Upgrade manager: DISABLED (NUSA_UPGRADE_ADMIN_PUBKEY unset, dev mode) \
                 — node v{node_version}, state schema {schema_version}; production \
                 (mainnet/VALIDATORS/NUSA_PRODUCTION=true) refuses to start without \
                 an admin key"
            ),
            UpgradeStartup::Ready {
                manager,
                state_file,
                fresh,
            } => format!(
                "✅ Upgrade manager: wired into startup guard — node v{}, state schema {}, \
                 admin-signed monotonic upgrades enabled (state file {}{})",
                manager.current_version(),
                manager.schema_version(),
                state_file.display(),
                if *fresh { ", initial state recorded" } else { "" }
            ),
            UpgradeStartup::AwaitingProposal {
                manager,
                state_file,
                binary_version,
                binary_schema_version,
            } => format!(
                "⚠️  Upgrade manager: persisted state v{}/schema {} ({}) is older than \
                 this binary v{binary_version}/schema {binary_schema_version} — awaiting \
                 admin-signed upgrade proposal; node continues on the persisted \
                 version/schema until it is executed",
                manager.current_version(),
                manager.schema_version(),
                state_file.display()
            ),
        }
    }
}

/// Explicit-params core of the startup guard (no filesystem access):
///
/// - no admin key: production refuses, dev is explicitly disabled;
/// - persisted version or schema newer than the binary: refuse
///   (downgrade protection, either dimension);
/// - persisted older in some dimension and newer in none: manager
///   on the persisted values, awaiting a signed proposal;
/// - equal, or no persisted state: ready.
pub fn startup_guard(
    config: &UpgradeConfig,
    persisted: Option<&PersistedUpgradeState>,
) -> Result<UpgradeStartup, UpgradeError> {
    let admin_pubkey = match config.admin_pubkey {
        Some(key) => key,
        None if config.production => return Err(UpgradeError::MissingAdminPubkey),
        None => {
            return Ok(UpgradeStartup::Disabled {
                node_version: config.node_version,
                schema_version: config.schema_version,
            })
        }
    };

    match persisted {
        None => Ok(UpgradeStartup::Ready {
            // No migration has run yet, so there is no migrated
            // state snapshot to checksum; the initial checksum is
            // over the empty state and is replaced by the first
            // executed migration's post-state checksum.
            manager: UpgradeManager::from_persisted(
                config.node_version,
                config.schema_version,
                state_checksum(b""),
                admin_pubkey,
            ),
            state_file: config.state_file.clone(),
            fresh: true,
        }),
        Some(persisted) => {
            if persisted.schema_version > config.schema_version {
                return Err(UpgradeError::PersistedSchemaNewer {
                    persisted: persisted.schema_version,
                    binary: config.schema_version,
                });
            }
            if persisted.version > config.node_version {
                return Err(UpgradeError::PersistedVersionNewer {
                    persisted: persisted.version,
                    binary: config.node_version,
                });
            }
            let manager = UpgradeManager::from_persisted(
                persisted.version,
                persisted.schema_version,
                persisted.state_checksum,
                admin_pubkey,
            );
            if persisted.version == config.node_version
                && persisted.schema_version == config.schema_version
            {
                Ok(UpgradeStartup::Ready {
                    manager,
                    state_file: config.state_file.clone(),
                    fresh: false,
                })
            } else {
                Ok(UpgradeStartup::AwaitingProposal {
                    manager,
                    state_file: config.state_file.clone(),
                    binary_version: config.node_version,
                    binary_schema_version: config.schema_version,
                })
            }
        }
    }
}

/// Full startup path used by the node: resolve the guard against
/// the persisted state file, recording the initial state on a fresh
/// enabled node so downgrade protection applies from first boot.
/// Dev-disabled mode touches no files (behavior unchanged).
pub fn run_startup_guard(
    config: &UpgradeConfig,
) -> Result<UpgradeStartup, UpgradeError> {
    if !config.enabled() {
        // Still route through the core so production-without-key
        // (e.g. a hand-built config) fails closed here too.
        return startup_guard(config, None);
    }
    let persisted = load_persisted_upgrade_state(&config.state_file)?;
    let startup = startup_guard(config, persisted.as_ref())?;
    if let UpgradeStartup::Ready {
        manager,
        state_file,
        fresh: true,
    } = &startup
    {
        save_persisted_upgrade_state(
            state_file,
            &PersistedUpgradeState {
                version: manager.current_version(),
                schema_version: manager.schema_version(),
                state_checksum: manager.state_checksum(),
            },
        )?;
    }
    Ok(startup)
}

/// Execute the pending signed upgrade and persist the result.
/// The persisted file is written only after the migration has
/// succeeded; a failed migration leaves it byte-for-byte untouched.
/// If persisting fails after a successful migration, the error is
/// returned and the caller must treat it as fatal (exit rather than
/// serve): the migrated bytes were never committed by the caller,
/// so restarting re-runs the guard against the old persisted state.
pub fn execute_and_persist(
    manager: &mut UpgradeManager,
    state_file: &Path,
    current_state: &[u8],
    migration: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<UpgradeReceipt, UpgradeError> {
    let receipt = manager.execute_upgrade(current_state, migration)?;
    save_persisted_upgrade_state(
        state_file,
        &PersistedUpgradeState {
            version: receipt.to_version,
            schema_version: receipt.to_schema_version,
            state_checksum: receipt.post_state_checksum,
        },
    )?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn admin() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn manager(state: &[u8]) -> UpgradeManager {
        UpgradeManager::new(
            Version::new(1, 2, 0),
            3,
            state,
            admin().verifying_key().to_bytes(),
        )
    }

    fn sign(
        key: &SigningKey,
        mgr: &UpgradeManager,
        new_version: Version,
        new_schema: u64,
    ) -> [u8; 64] {
        let payload = upgrade_signing_payload(
            &mgr.current_version(),
            &new_version,
            new_schema,
            &mgr.state_checksum(),
        );
        key.sign(&payload).to_bytes()
    }

    #[test]
    fn version_parse_and_ordering() {
        assert_eq!(Version::parse("1.2.3").unwrap(), Version::new(1, 2, 3));
        assert!(Version::new(1, 10, 0) > Version::new(1, 9, 9));
        assert!(Version::parse("1.2").is_err());
        assert!(Version::parse("v1.2.3").is_err());
        assert!(Version::parse("1.2.3.4").is_err());
        assert!(Version::parse("").is_err());
    }

    #[test]
    fn happy_path_advances_version_schema_and_checksum_together() {
        let state = b"schema3-state";
        let mut mgr = manager(state);
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 4);
        mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig).unwrap();

        let receipt = mgr
            .execute_upgrade(state, |old| Ok([old, b"+schema4".as_slice()].concat()))
            .unwrap();
        assert_eq!(receipt.from_version, Version::new(1, 2, 0));
        assert_eq!(receipt.to_version, Version::new(1, 3, 0));
        assert_eq!(receipt.from_schema_version, 3);
        assert_eq!(receipt.to_schema_version, 4);
        assert_eq!(receipt.migrated_state, b"schema3-state+schema4");
        assert_eq!(receipt.post_state_checksum, state_checksum(&receipt.migrated_state));
        assert_eq!(mgr.current_version(), Version::new(1, 3, 0));
        assert_eq!(mgr.schema_version(), 4);
        assert_eq!(mgr.state_checksum(), receipt.post_state_checksum);
        assert!(mgr.pending().is_none());

        // The same signed proposal cannot be replayed: from-version
        // and checksum have moved, so the signature no longer binds.
        assert_eq!(
            mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig),
            Err(UpgradeError::NotMonotonic {
                current: Version::new(1, 3, 0),
                proposed: Version::new(1, 3, 0),
            })
        );
    }

    #[test]
    fn unauthorized_signer_is_rejected() {
        let mut mgr = manager(b"state");
        let attacker = SigningKey::from_bytes(&[7u8; 32]);
        let sig = sign(&attacker, &mgr, Version::new(2, 0, 0), 4);
        assert_eq!(
            mgr.propose_upgrade(Version::new(2, 0, 0), 4, &sig),
            Err(UpgradeError::Unauthorized)
        );
        assert!(mgr.pending().is_none());

        // Admin signature over a *different* target does not authorize
        // this one (payload binding).
        let sig_for_other = sign(&admin(), &mgr, Version::new(2, 0, 0), 4);
        assert_eq!(
            mgr.propose_upgrade(Version::new(2, 0, 1), 4, &sig_for_other),
            Err(UpgradeError::Unauthorized)
        );
    }

    #[test]
    fn downgrade_and_equal_version_are_rejected_even_when_signed() {
        let mut mgr = manager(b"state");
        for target in [Version::new(1, 2, 0), Version::new(1, 1, 9), Version::new(0, 9, 9)] {
            let sig = sign(&admin(), &mgr, target, 4);
            assert_eq!(
                mgr.propose_upgrade(target, 4, &sig),
                Err(UpgradeError::NotMonotonic {
                    current: Version::new(1, 2, 0),
                    proposed: target,
                })
            );
        }
        // Schema must also move forward.
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 3);
        assert_eq!(
            mgr.propose_upgrade(Version::new(1, 3, 0), 3, &sig),
            Err(UpgradeError::SchemaNotMonotonic { current: 3, proposed: 3 })
        );
    }

    #[test]
    fn failed_migration_keeps_old_version_schema_and_checksum() {
        let state = b"state-v1";
        let mut mgr = manager(state);
        let before_checksum = mgr.state_checksum();
        let sig = sign(&admin(), &mgr, Version::new(2, 0, 0), 4);
        mgr.propose_upgrade(Version::new(2, 0, 0), 4, &sig).unwrap();

        let err = mgr
            .execute_upgrade(state, |_| Err("corrupt row 17".to_string()))
            .unwrap_err();
        assert_eq!(err, UpgradeError::MigrationFailed("corrupt row 17".to_string()));
        assert_eq!(mgr.current_version(), Version::new(1, 2, 0));
        assert_eq!(mgr.schema_version(), 3);
        assert_eq!(mgr.state_checksum(), before_checksum);
        // Pending cleared: retrying needs a fresh signed proposal.
        assert!(mgr.pending().is_none());
        assert_eq!(
            mgr.execute_upgrade(state, |s| Ok(s.to_vec())),
            Err(UpgradeError::NoPendingUpgrade)
        );
    }

    #[test]
    fn state_checksum_guard_refuses_moved_state() {
        let mut mgr = manager(b"signed-against-this");
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 4);
        mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig).unwrap();

        let err = mgr
            .execute_upgrade(b"different-state", |s| Ok(s.to_vec()))
            .unwrap_err();
        assert!(matches!(err, UpgradeError::StateChecksumMismatch { .. }));
        assert_eq!(mgr.current_version(), Version::new(1, 2, 0));
        // Proposal kept: the state it was signed against still works.
        assert!(mgr.pending().is_some());
        mgr.execute_upgrade(b"signed-against-this", |s| Ok(s.to_vec()))
            .unwrap();
        assert_eq!(mgr.current_version(), Version::new(1, 3, 0));
    }

    #[test]
    fn double_proposal_and_execute_without_proposal_are_rejected() {
        let mut mgr = manager(b"state");
        assert_eq!(
            mgr.execute_upgrade(b"state", |s| Ok(s.to_vec())),
            Err(UpgradeError::NoPendingUpgrade)
        );
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 4);
        mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig).unwrap();
        let sig2 = sign(&admin(), &mgr, Version::new(1, 4, 0), 5);
        assert_eq!(
            mgr.propose_upgrade(Version::new(1, 4, 0), 5, &sig2),
            Err(UpgradeError::AlreadyPending)
        );
    }

    // ---- Startup wiring (batch 8) ----

    fn config_from(pairs: &[(&str, &str)]) -> Result<UpgradeConfig, UpgradeError> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        UpgradeConfig::from_lookup(|key| map.get(key).cloned())
    }

    fn admin_pubkey_hex() -> String {
        hex::encode(admin().verifying_key().to_bytes())
    }

    fn temp_state_file(test_name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nusa-upgrade-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("data").join("upgrade-state.json")
    }

    #[test]
    fn production_without_admin_pubkey_fails_closed() {
        for trigger in [
            vec![("NUSA_NETWORK", "mainnet")],
            vec![("NUSA_NETWORK", "MainNet")],
            vec![("VALIDATORS", "nusa1abc,nusa1def")],
            vec![("NUSA_PRODUCTION", "true")],
        ] {
            assert_eq!(
                config_from(&trigger),
                Err(UpgradeError::MissingAdminPubkey),
                "trigger {trigger:?} must fail closed without an admin pubkey"
            );
        }
        // Empty/whitespace pubkey counts as unset in production.
        assert_eq!(
            config_from(&[
                ("NUSA_NETWORK", "mainnet"),
                ("NUSA_UPGRADE_ADMIN_PUBKEY", "  "),
            ]),
            Err(UpgradeError::MissingAdminPubkey)
        );
        // The guard core also fails closed on a hand-built
        // production config with no key.
        let hand_built = UpgradeConfig {
            admin_pubkey: None,
            node_version: Version::new(1, 0, 0),
            schema_version: 1,
            state_file: PathBuf::from(DEFAULT_UPGRADE_STATE_FILE),
            production: true,
        };
        assert!(matches!(
            startup_guard(&hand_built, None),
            Err(UpgradeError::MissingAdminPubkey)
        ));
    }

    #[test]
    fn invalid_admin_pubkey_fails_in_dev_and_production() {
        for bad in [
            "not-hex",
            "abcd", // valid hex, wrong length
            // 33 bytes:
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            for extra in [vec![], vec![("NUSA_NETWORK", "mainnet")]] {
                let mut pairs = vec![("NUSA_UPGRADE_ADMIN_PUBKEY", bad)];
                pairs.extend(extra);
                assert!(
                    matches!(
                        config_from(&pairs),
                        Err(UpgradeError::InvalidAdminPubkey(_))
                    ),
                    "pubkey {bad:?} must be rejected"
                );
            }
        }
        // Valid key (with and without 0x) parses in production.
        for good in [admin_pubkey_hex(), format!("0x{}", admin_pubkey_hex())] {
            let cfg = config_from(&[
                ("NUSA_NETWORK", "mainnet"),
                ("NUSA_UPGRADE_ADMIN_PUBKEY", &good),
            ])
            .unwrap();
            assert!(cfg.production && cfg.enabled());
            assert_eq!(
                cfg.admin_pubkey,
                Some(admin().verifying_key().to_bytes())
            );
        }
    }

    #[test]
    fn dev_without_pubkey_is_explicitly_disabled_and_touches_no_file() {
        let state_file = temp_state_file("dev-disabled");
        let cfg = config_from(&[(
            "NUSA_UPGRADE_STATE_FILE",
            state_file.to_str().unwrap(),
        )])
        .unwrap();
        assert!(!cfg.production && !cfg.enabled());
        // Defaults: Cargo package version, schema 1.
        assert_eq!(
            cfg.node_version,
            Version::parse(env!("CARGO_PKG_VERSION")).unwrap()
        );
        assert_eq!(cfg.schema_version, 1);

        let startup = run_startup_guard(&cfg).unwrap();
        match &startup {
            UpgradeStartup::Disabled { .. } => {}
            _ => panic!("dev without pubkey must be Disabled"),
        }
        assert!(startup.status_line().contains("DISABLED"));
        assert!(
            !state_file.exists(),
            "dev-disabled startup must not create the state file"
        );
    }

    #[test]
    fn config_overrides_and_invalid_values() {
        let cfg = config_from(&[
            ("NUSA_NODE_VERSION", "2.3.4"),
            ("NUSA_STATE_SCHEMA_VERSION", "7"),
            ("NUSA_UPGRADE_STATE_FILE", "/tmp/somewhere/state.json"),
        ])
        .unwrap();
        assert_eq!(cfg.node_version, Version::new(2, 3, 4));
        assert_eq!(cfg.schema_version, 7);
        assert_eq!(cfg.state_file, PathBuf::from("/tmp/somewhere/state.json"));

        assert!(matches!(
            config_from(&[("NUSA_NODE_VERSION", "2.3")]),
            Err(UpgradeError::InvalidConfig(_))
        ));
        assert!(matches!(
            config_from(&[("NUSA_STATE_SCHEMA_VERSION", "0")]),
            Err(UpgradeError::InvalidConfig(_))
        ));
        assert!(matches!(
            config_from(&[("NUSA_STATE_SCHEMA_VERSION", "abc")]),
            Err(UpgradeError::InvalidConfig(_))
        ));
    }

    fn enabled_config(state_file: &Path) -> UpgradeConfig {
        config_from(&[
            ("NUSA_UPGRADE_ADMIN_PUBKEY", &admin_pubkey_hex()),
            ("NUSA_NODE_VERSION", "1.2.0"),
            ("NUSA_STATE_SCHEMA_VERSION", "3"),
            ("NUSA_UPGRADE_STATE_FILE", state_file.to_str().unwrap()),
        ])
        .unwrap()
    }

    #[test]
    fn newer_persisted_schema_or_version_is_refused() {
        let cfg = enabled_config(Path::new("unused.json"));

        let newer_schema = PersistedUpgradeState {
            version: Version::new(1, 2, 0),
            schema_version: 4,
            state_checksum: [9u8; 32],
        };
        assert!(matches!(
            startup_guard(&cfg, Some(&newer_schema)),
            Err(UpgradeError::PersistedSchemaNewer {
                persisted: 4,
                binary: 3
            })
        ));

        let newer_version = PersistedUpgradeState {
            version: Version::new(1, 3, 0),
            schema_version: 3,
            state_checksum: [9u8; 32],
        };
        assert!(matches!(
            startup_guard(&cfg, Some(&newer_version)),
            Err(UpgradeError::PersistedVersionNewer { .. })
        ));

        // Older in one dimension but newer in the other still refuses.
        let mixed = PersistedUpgradeState {
            version: Version::new(1, 1, 0),
            schema_version: 4,
            state_checksum: [9u8; 32],
        };
        assert!(matches!(
            startup_guard(&cfg, Some(&mixed)),
            Err(UpgradeError::PersistedSchemaNewer { .. })
        ));
    }

    #[test]
    fn equal_persisted_is_ready_and_older_awaits_proposal() {
        let cfg = enabled_config(Path::new("unused.json"));

        let equal = PersistedUpgradeState {
            version: Version::new(1, 2, 0),
            schema_version: 3,
            state_checksum: [5u8; 32],
        };
        match startup_guard(&cfg, Some(&equal)).unwrap() {
            UpgradeStartup::Ready {
                manager,
                fresh,
                ..
            } => {
                assert!(!fresh);
                assert_eq!(manager.current_version(), Version::new(1, 2, 0));
                assert_eq!(manager.schema_version(), 3);
                assert_eq!(manager.state_checksum(), [5u8; 32]);
            }
            _ => panic!("equal persisted state must be Ready"),
        }

        let older = PersistedUpgradeState {
            version: Version::new(1, 1, 0),
            schema_version: 2,
            state_checksum: [6u8; 32],
        };
        let startup = startup_guard(&cfg, Some(&older)).unwrap();
        match &startup {
            UpgradeStartup::AwaitingProposal { manager, .. } => {
                // Manager sits on the persisted values, so a signed
                // proposal to the binary's version/schema binds.
                assert_eq!(manager.current_version(), Version::new(1, 1, 0));
                assert_eq!(manager.schema_version(), 2);
                assert_eq!(manager.state_checksum(), [6u8; 32]);
            }
            _ => panic!("older persisted state must await a proposal"),
        }
        assert!(startup.status_line().contains("awaiting"));
    }

    #[test]
    fn persistence_roundtrip_atomic_and_corrupt_file_fails() {
        let state_file = temp_state_file("roundtrip");
        // Missing file loads as None.
        assert_eq!(load_persisted_upgrade_state(&state_file).unwrap(), None);

        let state = PersistedUpgradeState {
            version: Version::new(1, 2, 0),
            schema_version: 3,
            state_checksum: state_checksum(b"some-state"),
        };
        save_persisted_upgrade_state(&state_file, &state).unwrap();
        assert_eq!(
            load_persisted_upgrade_state(&state_file).unwrap(),
            Some(state.clone())
        );
        // Atomic write leaves no temp file behind.
        let tmp = PathBuf::from(format!("{}.tmp", state_file.display()));
        assert!(!tmp.exists());
        // On-disk shape is exactly the documented JSON fields.
        let raw = std::fs::read_to_string(&state_file).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["version"], "1.2.0");
        assert_eq!(value["schema_version"], 3);
        assert_eq!(
            value["state_checksum"],
            hex::encode(state.state_checksum)
        );

        // Corrupt present file is an error, never silently ignored.
        std::fs::write(&state_file, "{not json").unwrap();
        assert!(matches!(
            load_persisted_upgrade_state(&state_file),
            Err(UpgradeError::Persistence(_))
        ));
        std::fs::write(
            &state_file,
            r#"{"version":"1.2.0","schema_version":3,"state_checksum":"zz"}"#,
        )
        .unwrap();
        assert!(matches!(
            load_persisted_upgrade_state(&state_file),
            Err(UpgradeError::Persistence(_))
        ));

        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn fresh_enabled_startup_records_initial_state() {
        let state_file = temp_state_file("fresh");
        let cfg = enabled_config(&state_file);
        match run_startup_guard(&cfg).unwrap() {
            UpgradeStartup::Ready { fresh, .. } => assert!(fresh),
            _ => panic!("fresh enabled node must be Ready"),
        }
        let persisted = load_persisted_upgrade_state(&state_file)
            .unwrap()
            .expect("initial state recorded");
        assert_eq!(persisted.version, Version::new(1, 2, 0));
        assert_eq!(persisted.schema_version, 3);

        // Second boot sees the recorded state and is Ready, not fresh.
        match run_startup_guard(&cfg).unwrap() {
            UpgradeStartup::Ready { fresh, .. } => assert!(!fresh),
            _ => panic!("second boot must be Ready"),
        }
        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn migration_success_persists_and_failure_does_not() {
        let state_file = temp_state_file("migrate");
        let state = b"schema3-state";
        // Persist the pre-upgrade state as a previous boot would.
        save_persisted_upgrade_state(
            &state_file,
            &PersistedUpgradeState {
                version: Version::new(1, 2, 0),
                schema_version: 3,
                state_checksum: state_checksum(state),
            },
        )
        .unwrap();
        let before = std::fs::read(&state_file).unwrap();

        // Failed migration: file byte-for-byte untouched.
        let mut mgr = manager(state);
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 4);
        mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig).unwrap();
        assert!(matches!(
            execute_and_persist(&mut mgr, &state_file, state, |_| {
                Err("corrupt row 17".to_string())
            }),
            Err(UpgradeError::MigrationFailed(_))
        ));
        assert_eq!(std::fs::read(&state_file).unwrap(), before);
        assert_eq!(mgr.current_version(), Version::new(1, 2, 0));

        // Successful migration: file advances with the manager.
        let sig = sign(&admin(), &mgr, Version::new(1, 3, 0), 4);
        mgr.propose_upgrade(Version::new(1, 3, 0), 4, &sig).unwrap();
        let receipt = execute_and_persist(&mut mgr, &state_file, state, |old| {
            Ok([old, b"+schema4".as_slice()].concat())
        })
        .unwrap();
        let persisted = load_persisted_upgrade_state(&state_file)
            .unwrap()
            .unwrap();
        assert_eq!(persisted.version, Version::new(1, 3, 0));
        assert_eq!(persisted.schema_version, 4);
        assert_eq!(persisted.state_checksum, receipt.post_state_checksum);

        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }
}
