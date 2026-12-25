//! Admin-signed upgrade proposal RPC (batch 9).
//!
//! Endpoints (wired into the warp tree in `rpc::server`):
//!
//! - `GET  /upgrade/status`  — current version/schema/checksum,
//!   binary version/schema, and the pending proposal if any.
//!   Read-only and unauthenticated, like `GET /p2p/status`.
//! - `POST /upgrade/propose` — `{new_version, new_schema_version,
//!   signature}` where `signature` is the admin Ed25519 signature
//!   (hex, 64 bytes) over
//!   [`crate::core::upgrade::upgrade_signing_payload`] for exactly
//!   this (current, new, schema, state-checksum) tuple. Verified by
//!   [`UpgradeManager::propose_upgrade`]; wrong key / tampered
//!   fields are 403.
//! - `POST /upgrade/execute` — `{signature, current_state_hex?,
//!   migrated_state_hex?}` where `signature` is the admin signature
//!   over [`crate::core::upgrade::upgrade_execute_signing_payload`]
//!   binding the pending proposal plus the pre- and post-state
//!   checksums, so the migrated bytes cannot be swapped after
//!   signing. Execution goes through
//!   [`crate::core::upgrade::execute_and_persist`].
//!
//! Fail-closed: when no admin pubkey is configured (dev mode,
//! `UpgradeStartup::Disabled`) every endpoint is 503 with
//! `enabled: false` — there is no unsigned path. Production never
//! reaches this state: the startup guard refuses to boot without a
//! key. When `RPC_API_KEY` is set, the general POST `x-api-key`
//! gate in the hyper layer applies on top of the admin signature.
//!
//! Honest limits: there is no in-node state-snapshot/migration
//! registry yet, so execution is over the checksum-bound snapshot
//! the admin presents. Omitting both state fields means the empty
//! snapshot with an identity migration (version/schema advance and
//! persist; state bytes unchanged), which matches a fresh node's
//! initial checksum. A node whose persisted checksum is over other
//! bytes must present them as `current_state_hex` (and the migrated
//! bytes as `migrated_state_hex` when they differ) or execution is
//! refused with a checksum mismatch. The pending proposal is
//! in-memory only: a restart drops it and it must be re-proposed
//! (the executed state is what persists).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::{json, Value};
use warp::{Filter, Reply};

use crate::core::upgrade::{
    execute_and_persist, state_checksum, upgrade_execute_signing_payload, UpgradeError,
    UpgradeManager, UpgradeStartup, Version,
};

enum Inner {
    /// Dev mode without `NUSA_UPGRADE_ADMIN_PUBKEY`: upgrades
    /// disabled, endpoints fail closed (503).
    Disabled {
        node_version: Version,
        schema_version: u64,
    },
    Enabled {
        manager: UpgradeManager,
        state_file: PathBuf,
        /// Version/schema this binary implements. Equal to the
        /// manager's on a ready node; ahead of it while awaiting a
        /// proposal after a binary swap.
        binary_version: Version,
        binary_schema_version: u64,
    },
}

/// Shared upgrade RPC state. Cloning shares the same manager, so
/// the startup outcome installed by `main` is visible to every
/// `RpcServer` clone.
#[derive(Clone)]
pub struct UpgradeService {
    inner: Arc<Mutex<Inner>>,
}

impl UpgradeService {
    /// Default before `main` installs the startup outcome: disabled
    /// (fail-closed), never silently enabled.
    pub fn disabled() -> Self {
        UpgradeService {
            inner: Arc::new(Mutex::new(Inner::Disabled {
                node_version: Version::parse(env!("CARGO_PKG_VERSION"))
                    .unwrap_or(Version::new(0, 0, 0)),
                schema_version: 1,
            })),
        }
    }

    pub fn from_startup(startup: UpgradeStartup) -> Self {
        let service = Self::disabled();
        service.install_startup(startup);
        service
    }

    /// Install the node's startup-guard outcome (called once by
    /// `main` before the RPC server runs).
    pub fn install_startup(&self, startup: UpgradeStartup) {
        let inner = match startup {
            UpgradeStartup::Disabled {
                node_version,
                schema_version,
            } => Inner::Disabled {
                node_version,
                schema_version,
            },
            UpgradeStartup::Ready {
                manager,
                state_file,
                ..
            } => Inner::Enabled {
                binary_version: manager.current_version(),
                binary_schema_version: manager.schema_version(),
                manager,
                state_file,
            },
            UpgradeStartup::AwaitingProposal {
                manager,
                state_file,
                binary_version,
                binary_schema_version,
            } => Inner::Enabled {
                manager,
                state_file,
                binary_version,
                binary_schema_version,
            },
        };
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = inner;
    }

    pub fn status(&self) -> (u16, Value) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &*inner {
            Inner::Disabled {
                node_version,
                schema_version,
            } => (
                503,
                json!({
                    "enabled": false,
                    "error": "upgrades disabled: NUSA_UPGRADE_ADMIN_PUBKEY is unset (dev mode); \
                              set the admin Ed25519 public key to enable signed upgrade proposals",
                    "current_version": node_version.to_string(),
                    "schema_version": schema_version,
                    "pending": null,
                }),
            ),
            Inner::Enabled {
                manager,
                binary_version,
                binary_schema_version,
                ..
            } => (
                200,
                enabled_status_json(manager, *binary_version, *binary_schema_version),
            ),
        }
    }

    pub fn propose(&self, req: ProposeRequest) -> (u16, Value) {
        let new_version = match Version::parse(req.new_version.trim()) {
            Ok(v) => v,
            Err(e) => return error_reply(400, &e.to_string()),
        };
        let signature = match parse_signature(&req.signature) {
            Ok(s) => s,
            Err(msg) => return error_reply(400, &msg),
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *inner {
            Inner::Disabled { .. } => disabled_reply(),
            Inner::Enabled {
                manager,
                binary_version,
                binary_schema_version,
                ..
            } => match manager.propose_upgrade(new_version, req.new_schema_version, &signature) {
                Ok(()) => (
                    200,
                    json!({
                        "ok": true,
                        "status": enabled_status_json(manager, *binary_version, *binary_schema_version),
                    }),
                ),
                Err(e) => upgrade_error_reply(&e),
            },
        }
    }

    pub fn execute(&self, req: ExecuteRequest) -> (u16, Value) {
        let signature = match parse_signature(&req.signature) {
            Ok(s) => s,
            Err(msg) => return error_reply(400, &msg),
        };
        let current_state =
            match parse_state_hex(req.current_state_hex.as_deref(), "current_state_hex") {
                Ok(bytes) => bytes,
                Err(msg) => return error_reply(400, &msg),
            };
        let migrated_state = match req.migrated_state_hex.as_deref() {
            Some(_) => {
                match parse_state_hex(req.migrated_state_hex.as_deref(), "migrated_state_hex") {
                    Ok(bytes) => bytes,
                    Err(msg) => return error_reply(400, &msg),
                }
            }
            // Identity migration: state bytes unchanged.
            None => current_state.clone(),
        };

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (manager, state_file) = match &mut *inner {
            Inner::Disabled { .. } => return disabled_reply(),
            Inner::Enabled {
                manager,
                state_file,
                ..
            } => (manager, state_file.clone()),
        };

        let pending = match manager.pending() {
            Some(p) => p.clone(),
            None => return upgrade_error_reply(&UpgradeError::NoPendingUpgrade),
        };

        // The execute signature binds the pending proposal and both
        // checksums: a signature for another proposal, another
        // pre-state, or different migrated bytes does not verify.
        let payload = upgrade_execute_signing_payload(
            &manager.current_version(),
            &pending.new_version,
            pending.new_schema_version,
            &pending.pre_state_checksum,
            &state_checksum(&migrated_state),
        );
        if let Err(e) = manager.verify_admin_signature(&payload, &signature) {
            return upgrade_error_reply(&e);
        }

        match execute_and_persist(manager, &state_file, &current_state, |_| {
            Ok(migrated_state.clone())
        }) {
            Ok(receipt) => (
                200,
                json!({
                    "ok": true,
                    "persisted": true,
                    "from_version": receipt.from_version.to_string(),
                    "to_version": receipt.to_version.to_string(),
                    "from_schema_version": receipt.from_schema_version,
                    "to_schema_version": receipt.to_schema_version,
                    "pre_state_checksum": hex::encode(receipt.pre_state_checksum),
                    "post_state_checksum": hex::encode(receipt.post_state_checksum),
                }),
            ),
            Err(e @ UpgradeError::Persistence(_)) => {
                // execute_and_persist contract: the migration ran in
                // memory but was not persisted, so serving on would
                // diverge from the on-disk state a restart sees.
                // Fatal, as documented there.
                eprintln!(
                    "❌ FATAL: upgrade executed but persisting {} failed: {e}; \
                     exiting rather than serving diverged state — restart re-runs \
                     the startup guard against the old persisted state",
                    state_file.display()
                );
                std::process::exit(1);
            }
            Err(e) => upgrade_error_reply(&e),
        }
    }

    /// Warp routes for the three endpoints, grouped like the other
    /// module route groups in `rpc::server`.
    pub fn routes(&self) -> impl Filter<Extract = (impl Reply,), Error = warp::Rejection> + Clone {
        let status_service = self.clone();
        let status = warp::path!("upgrade" / "status")
            .and(warp::get())
            .map(move || reply(status_service.status()));

        let propose_service = self.clone();
        let propose = warp::path!("upgrade" / "propose")
            .and(warp::post())
            .and(warp::body::json::<ProposeRequest>())
            .map(move |req: ProposeRequest| reply(propose_service.propose(req)));

        let execute_service = self.clone();
        let execute = warp::path!("upgrade" / "execute")
            .and(warp::post())
            .and(warp::body::json::<ExecuteRequest>())
            .map(move |req: ExecuteRequest| reply(execute_service.execute(req)));

        status.or(propose).or(execute)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposeRequest {
    pub new_version: String,
    pub new_schema_version: u64,
    /// Admin Ed25519 signature over `upgrade_signing_payload`, hex
    /// (64 bytes, optional `0x` prefix).
    pub signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    /// Admin Ed25519 signature over
    /// `upgrade_execute_signing_payload`, hex (64 bytes).
    pub signature: String,
    /// Hex of the state snapshot the proposal was signed against.
    /// Omit for the empty snapshot (fresh-node initial checksum).
    #[serde(default)]
    pub current_state_hex: Option<String>,
    /// Hex of the migrated state bytes. Omit for an identity
    /// migration (bytes unchanged).
    #[serde(default)]
    pub migrated_state_hex: Option<String>,
}

fn enabled_status_json(
    manager: &UpgradeManager,
    binary_version: Version,
    binary_schema_version: u64,
) -> Value {
    json!({
        "enabled": true,
        "current_version": manager.current_version().to_string(),
        "schema_version": manager.schema_version(),
        "state_checksum": hex::encode(manager.state_checksum()),
        "binary_version": binary_version.to_string(),
        "binary_schema_version": binary_schema_version,
        "awaiting_proposal": manager.current_version() < binary_version
            || manager.schema_version() < binary_schema_version,
        "admin_pubkey": hex::encode(manager.admin_pubkey()),
        "pending": manager.pending().map(|p| json!({
            "new_version": p.new_version.to_string(),
            "new_schema_version": p.new_schema_version,
            "pre_state_checksum": hex::encode(p.pre_state_checksum),
        })),
    })
}

fn reply((status, body): (u16, Value)) -> warp::reply::WithStatus<warp::reply::Json> {
    warp::reply::with_status(
        warp::reply::json(&body),
        warp::http::StatusCode::from_u16(status)
            .unwrap_or(warp::http::StatusCode::INTERNAL_SERVER_ERROR),
    )
}

fn error_reply(status: u16, msg: &str) -> (u16, Value) {
    (status, json!({ "ok": false, "error": msg }))
}

fn disabled_reply() -> (u16, Value) {
    error_reply(
        503,
        "upgrades disabled: NUSA_UPGRADE_ADMIN_PUBKEY is unset (dev mode); \
         refusing unsigned upgrade operations",
    )
}

fn upgrade_error_reply(err: &UpgradeError) -> (u16, Value) {
    let status = match err {
        UpgradeError::Unauthorized => 403,
        UpgradeError::InvalidVersion(_) => 400,
        UpgradeError::NotMonotonic { .. }
        | UpgradeError::SchemaNotMonotonic { .. }
        | UpgradeError::AlreadyPending
        | UpgradeError::NoPendingUpgrade
        | UpgradeError::StateChecksumMismatch { .. } => 409,
        UpgradeError::MigrationFailed(_) => 422,
        UpgradeError::MissingAdminPubkey | UpgradeError::InvalidAdminPubkey(_) => 503,
        _ => 500,
    };
    error_reply(status, &err.to_string())
}

fn parse_signature(raw: &str) -> Result<[u8; 64], String> {
    let bytes = parse_hex(raw, "signature")?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        format!(
            "signature must be 64 bytes (128 hex chars), got {} bytes",
            b.len()
        )
    })
}

fn parse_state_hex(raw: Option<&str>, field: &str) -> Result<Vec<u8>, String> {
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => parse_hex(raw, field),
    }
}

fn parse_hex(raw: &str, field: &str) -> Result<Vec<u8>, String> {
    let clean = raw.trim();
    let clean = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
        .unwrap_or(clean);
    hex::decode(clean).map_err(|e| format!("{field} is not valid hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::upgrade::{
        load_persisted_upgrade_state, upgrade_signing_payload, PersistedUpgradeState,
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn admin() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    fn temp_state_file(test_name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nusa-upgrade-rpc-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("data").join("upgrade-state.json")
    }

    /// Enabled service on v1.2.0/schema 3 whose state checksum is
    /// over `state`, persisting to a temp file.
    fn service(test_name: &str, state: &[u8]) -> (UpgradeService, PathBuf) {
        let state_file = temp_state_file(test_name);
        let manager = UpgradeManager::new(
            Version::new(1, 2, 0),
            3,
            state,
            admin().verifying_key().to_bytes(),
        );
        let service = UpgradeService::from_startup(UpgradeStartup::Ready {
            manager,
            state_file: state_file.clone(),
            fresh: false,
        });
        (service, state_file)
    }

    fn propose_sig(
        key: &SigningKey,
        current: Version,
        new_version: Version,
        new_schema: u64,
        checksum: [u8; 32],
    ) -> String {
        let payload = upgrade_signing_payload(&current, &new_version, new_schema, &checksum);
        hex::encode(key.sign(&payload).to_bytes())
    }

    fn execute_sig(
        key: &SigningKey,
        current: Version,
        new_version: Version,
        new_schema: u64,
        pre: [u8; 32],
        post: [u8; 32],
    ) -> String {
        let payload =
            upgrade_execute_signing_payload(&current, &new_version, new_schema, &pre, &post);
        hex::encode(key.sign(&payload).to_bytes())
    }

    fn propose_req(signature: String) -> ProposeRequest {
        ProposeRequest {
            new_version: "1.3.0".to_string(),
            new_schema_version: 4,
            signature,
        }
    }

    #[test]
    fn propose_execute_status_happy_path_and_persistence() {
        // Empty state: the fresh-node checksum, identity migration.
        let (svc, state_file) = service("happy", b"");
        let checksum = state_checksum(b"");

        let (code, body) = svc.status();
        assert_eq!(code, 200);
        assert_eq!(body["enabled"], true);
        assert_eq!(body["current_version"], "1.2.0");
        assert_eq!(body["schema_version"], 3);
        assert_eq!(body["pending"], Value::Null);

        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        let (code, body) = svc.propose(propose_req(sig));
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["status"]["pending"]["new_version"], "1.3.0");
        assert_eq!(body["status"]["pending"]["new_schema_version"], 4);

        let (code, body) = svc.status();
        assert_eq!(code, 200);
        assert_eq!(body["current_version"], "1.2.0", "propose must not advance");
        assert_eq!(body["pending"]["new_version"], "1.3.0");

        let sig = execute_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum, // identity migration: post == pre
        );
        let (code, body) = svc.execute(ExecuteRequest {
            signature: sig,
            current_state_hex: None,
            migrated_state_hex: None,
        });
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["from_version"], "1.2.0");
        assert_eq!(body["to_version"], "1.3.0");
        assert_eq!(body["persisted"], true);

        let (code, body) = svc.status();
        assert_eq!(code, 200);
        assert_eq!(body["current_version"], "1.3.0");
        assert_eq!(body["schema_version"], 4);
        assert_eq!(body["pending"], Value::Null);

        // Persisted file matches the executed state exactly.
        assert_eq!(
            load_persisted_upgrade_state(&state_file).unwrap(),
            Some(PersistedUpgradeState {
                version: Version::new(1, 3, 0),
                schema_version: 4,
                state_checksum: checksum,
            })
        );
        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn execute_with_presented_state_bytes_and_migration() {
        let state = b"schema3-state";
        let (svc, state_file) = service("presented-state", state);
        let pre = state_checksum(state);
        let migrated = b"schema4-state".to_vec();
        let post = state_checksum(&migrated);

        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            pre,
        );
        assert_eq!(svc.propose(propose_req(sig)).0, 200);

        // Wrong presented state (signed correctly for the intended
        // migration): checksum guard refuses, proposal kept.
        let sig = execute_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            pre,
            post,
        );
        let (code, body) = svc.execute(ExecuteRequest {
            signature: sig.clone(),
            current_state_hex: Some(hex::encode(b"moved-state")),
            migrated_state_hex: Some(hex::encode(&migrated)),
        });
        assert_eq!(code, 409, "{body}");
        assert_eq!(svc.status().1["pending"]["new_version"], "1.3.0");

        let (code, body) = svc.execute(ExecuteRequest {
            signature: sig,
            current_state_hex: Some(hex::encode(state)),
            migrated_state_hex: Some(hex::encode(&migrated)),
        });
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["post_state_checksum"], hex::encode(post));
        assert_eq!(
            load_persisted_upgrade_state(&state_file).unwrap(),
            Some(PersistedUpgradeState {
                version: Version::new(1, 3, 0),
                schema_version: 4,
                state_checksum: post,
            })
        );
        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn unauthorized_and_tampered_are_rejected() {
        let (svc, state_file) = service("unauthorized", b"");
        let checksum = state_checksum(b"");
        let attacker = SigningKey::from_bytes(&[7u8; 32]);

        // Wrong key propose.
        let sig = propose_sig(
            &attacker,
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        let (code, _) = svc.propose(propose_req(sig));
        assert_eq!(code, 403);
        assert_eq!(svc.status().1["pending"], Value::Null);

        // Admin signature, tampered target version.
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        let (code, _) = svc.propose(ProposeRequest {
            new_version: "9.9.9".to_string(),
            ..propose_req(sig)
        });
        assert_eq!(code, 403);
        assert_eq!(svc.status().1["pending"], Value::Null);

        // Malformed signature / version are 400, not 403/500.
        assert_eq!(svc.propose(propose_req("zz".to_string())).0, 400);
        assert_eq!(svc.propose(propose_req(hex::encode([0u8; 10]))).0, 400);
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        assert_eq!(
            svc.propose(ProposeRequest {
                new_version: "1.3".to_string(),
                ..propose_req(sig.clone())
            })
            .0,
            400
        );

        // Valid propose, then wrong-key and tampered-migration execute.
        assert_eq!(svc.propose(propose_req(sig)).0, 200);
        let sig = execute_sig(
            &attacker,
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum,
        );
        let (code, _) = svc.execute(ExecuteRequest {
            signature: sig,
            current_state_hex: None,
            migrated_state_hex: None,
        });
        assert_eq!(code, 403);

        // Admin signed identity migration; swapping in other migrated
        // bytes invalidates the signature.
        let sig = execute_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum,
        );
        let (code, _) = svc.execute(ExecuteRequest {
            signature: sig,
            current_state_hex: None,
            migrated_state_hex: Some(hex::encode(b"evil-state")),
        });
        assert_eq!(code, 403);

        // Still pending on the old version after every rejection.
        let (_, body) = svc.status();
        assert_eq!(body["current_version"], "1.2.0");
        assert_eq!(body["pending"]["new_version"], "1.3.0");
        assert!(!state_file.exists(), "rejected executes must not persist");
    }

    #[test]
    fn conflicts_are_409() {
        let (svc, _state_file) = service("conflicts", b"");
        let checksum = state_checksum(b"");

        // Execute with nothing pending.
        let sig = execute_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum,
        );
        assert_eq!(
            svc.execute(ExecuteRequest {
                signature: sig,
                current_state_hex: None,
                migrated_state_hex: None,
            })
            .0,
            409
        );

        // Non-monotonic even when admin-signed.
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 2, 0),
            4,
            checksum,
        );
        assert_eq!(
            svc.propose(ProposeRequest {
                new_version: "1.2.0".to_string(),
                ..propose_req(sig)
            })
            .0,
            409
        );

        // Second proposal while one is pending.
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        assert_eq!(svc.propose(propose_req(sig)).0, 200);
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 4, 0),
            5,
            checksum,
        );
        assert_eq!(
            svc.propose(ProposeRequest {
                new_version: "1.4.0".to_string(),
                new_schema_version: 5,
                signature: sig,
            })
            .0,
            409
        );
    }

    #[test]
    fn disabled_without_admin_pubkey_fails_closed() {
        let svc = UpgradeService::from_startup(UpgradeStartup::Disabled {
            node_version: Version::new(1, 2, 0),
            schema_version: 3,
        });
        let (code, body) = svc.status();
        assert_eq!(code, 503);
        assert_eq!(body["enabled"], false);
        assert_eq!(body["current_version"], "1.2.0");

        // Even a well-formed signature cannot propose/execute.
        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            state_checksum(b""),
        );
        assert_eq!(svc.propose(propose_req(sig.clone())).0, 503);
        assert_eq!(
            svc.execute(ExecuteRequest {
                signature: sig,
                current_state_hex: None,
                migrated_state_hex: None,
            })
            .0,
            503
        );
    }

    #[tokio::test]
    async fn warp_routes_serve_status_propose_execute() {
        let (svc, state_file) = service("warp", b"");
        let routes = svc.routes();
        let checksum = state_checksum(b"");

        let resp = warp::test::request()
            .method("GET")
            .path("/upgrade/status")
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 200);
        let body: Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["current_version"], "1.2.0");

        let sig = propose_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
        );
        let resp = warp::test::request()
            .method("POST")
            .path("/upgrade/propose")
            .json(&json!({
                "new_version": "1.3.0",
                "new_schema_version": 4,
                "signature": sig,
            }))
            .reply(&routes)
            .await;
        assert_eq!(
            resp.status(),
            200,
            "{}",
            String::from_utf8_lossy(resp.body())
        );

        // Unsigned/wrong-key execute over HTTP is 403.
        let attacker = SigningKey::from_bytes(&[7u8; 32]);
        let sig = execute_sig(
            &attacker,
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum,
        );
        let resp = warp::test::request()
            .method("POST")
            .path("/upgrade/execute")
            .json(&json!({ "signature": sig }))
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 403);

        let sig = execute_sig(
            &admin(),
            Version::new(1, 2, 0),
            Version::new(1, 3, 0),
            4,
            checksum,
            checksum,
        );
        let resp = warp::test::request()
            .method("POST")
            .path("/upgrade/execute")
            .json(&json!({ "signature": sig }))
            .reply(&routes)
            .await;
        assert_eq!(
            resp.status(),
            200,
            "{}",
            String::from_utf8_lossy(resp.body())
        );
        let body: Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["to_version"], "1.3.0");
        assert_eq!(body["persisted"], true);

        let resp = warp::test::request()
            .method("GET")
            .path("/upgrade/status")
            .reply(&routes)
            .await;
        let body: Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["current_version"], "1.3.0");
        assert_eq!(body["pending"], Value::Null);
        let _ = std::fs::remove_dir_all(state_file.parent().unwrap().parent().unwrap());
    }
}
