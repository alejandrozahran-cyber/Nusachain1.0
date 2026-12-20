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
//! Scope honesty: this is the guard logic only. Nothing in the node
//! constructs an `UpgradeManager` yet — wiring it into startup needs
//! a decision on where the admin pubkey is configured and how the
//! migrated state + new version are persisted atomically by the
//! caller (the receipt returns the migrated bytes for that purpose).

use std::fmt;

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
        let verifying_key = VerifyingKey::from_bytes(&self.admin_pubkey)
            .map_err(|_| UpgradeError::Unauthorized)?;
        verifying_key
            .verify_strict(&payload, &Signature::from_bytes(admin_signature))
            .map_err(|_| UpgradeError::Unauthorized)?;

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
}
