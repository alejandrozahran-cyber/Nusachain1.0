//! Phase 3 auth foundation: ed25519 signed requests for mutating module
//! endpoints.
//!
//! A client signs a canonical payload describing one HTTP request and sends
//! the signature in `x-nusa-*` headers. The server (caller) is responsible
//! for the two checks this module deliberately does NOT do:
//!
//! 1. **Nonce replay** — after [`verify_signed_request`] succeeds, the
//!    caller must persist `(address, nonce)` via
//!    `WorldState::claim_auth_nonce` and reject the request if it returns
//!    `false` (nonce already used).
//! 2. **Actor binding** — the caller must compare the verified signer
//!    against [`actor_for_path`]: if it returns `Some(actor)`, the signer
//!    must equal `actor` (403 otherwise); if it returns `None`, any
//!    verified signer is acceptable for that endpoint.
//!
//! Addresses are the usual `nusa1...` bech32 addresses derived as
//! `blake3(pubkey)[0..20]` (see `NusaTxV1::address_from_pubkey`).
//!
//! ## Phase 5 role model
//!
//! Three static, env-configured roles (comma-separated `nusa1...`
//! lists; every validator MUST run with identical values or replicated
//! execution diverges — the prev-state-hash check then alarms):
//!
//! - **Operator** (`OPERATOR_ADDRESSES`): bridge mint/unlock, GameFi
//!   reward payout + rewards funding, tournament completion,
//!   stablecoin pause/unpause/rebalance, validator unsuspend
//!   (phase 6). Empty list = nobody is an
//!   operator (fail closed; those endpoints reject everyone).
//! - **Oracle** (`ORACLE_ADDRESSES`): may submit signed price
//!   observations to `POST /oracle/price`. Batch 25: in production
//!   (`NUSA_NETWORK=mainnet|testnet` or `NUSA_PRODUCTION=true|1`) an
//!   empty `ORACLE_ADDRESSES` means **nobody** is an oracle — the
//!   operator is NOT auto-oracle (fail closed). The legacy
//!   operator fallback survives only outside production for local
//!   dev.
//! - **Bridge signer** (operators ∪ `VALIDATORS`): may co-sign bridge
//!   claims; mint/unlock needs `BRIDGE_THRESHOLD` (default 2) distinct
//!   bridge signers over the canonical claim message (see
//!   [`bridge_claim_message`]).
//!
//! Enforcement is two-layer, on purpose:
//! 1. Admission (HTTP layer): [`check_role`] rejects a non-role signer
//!    with 403 before the op enters the replicated log.
//! 2. Execution (handler): operator endpoints carry an `operator`
//!    body field bound to the signer by [`actor_for_path`], and the
//!    handler re-checks membership via [`require_operator`] /
//!    [`require_oracle`]. A proposer therefore cannot smuggle a
//!    non-operator op into a block: every node rejects it at
//!    execution identically.

use std::collections::HashMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zrax_pq_signatures::ml_dsa_44;

use crate::core::nusa_tx::{active_chain_id, require_pq, NusaTxV1};

pub const HEADER_SIGNER: &str = "x-nusa-signer";
pub const HEADER_PUBKEY: &str = "x-nusa-pubkey";
pub const HEADER_NONCE: &str = "x-nusa-nonce";
pub const HEADER_TIMESTAMP: &str = "x-nusa-timestamp";
pub const HEADER_SIGNATURE: &str = "x-nusa-signature";
pub const HEADER_CHAIN_ID: &str = "x-nusa-chain-id";
pub const HEADER_PQ_PUBKEY: &str = "x-nusa-mldsa44-pubkey";
pub const HEADER_PQ_SIGNATURE: &str = "x-nusa-mldsa44-sig";

/// A signer whose signature, timestamp window and address/pubkey binding
/// have been verified. Nonce replay and actor binding are still the
/// caller's job (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSigner {
    pub address: String,
    pub nonce: u64,
}

/// Auth failure with the HTTP status the caller should return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    pub status: u16,
    pub message: String,
}

impl AuthError {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for AuthError {}

/// The exact bytes signed for Ed25519 (bound to `chain_id`):
///
/// ```text
/// nusa-signed-request:v2
/// {chain_id}
/// {METHOD}
/// {path}
/// {sha256_hex(body)}
/// {nonce}
/// {timestamp}
/// ```
///
/// `method` is uppercased; `path` is used verbatim, so signer and verifier
/// must agree on it exactly (including the leading `/`).
pub fn canonical_payload(
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<u8> {
    canonical_payload_with_chain_id(active_chain_id(), method, path, body, nonce, timestamp)
}

/// Canonical Ed25519 request payload bound explicitly to `chain_id`.
pub fn canonical_payload_with_chain_id(
    chain_id: u32,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<u8> {
    canonical_payload_prefixed(
        "nusa-signed-request:v2",
        chain_id,
        method,
        path,
        body,
        nonce,
        timestamp,
    )
}

/// Canonical ML-DSA-44 request payload bound explicitly to `chain_id`
/// with a separate domain prefix from Ed25519.
pub fn canonical_pq_payload_with_chain_id(
    chain_id: u32,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<u8> {
    canonical_payload_prefixed(
        "nusa-signed-request-pq:mldsa44:v4",
        chain_id,
        method,
        path,
        body,
        nonce,
        timestamp,
    )
}

fn canonical_payload_prefixed(
    prefix: &str,
    chain_id: u32,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<u8> {
    let body_hash = hex::encode(Sha256::digest(body));
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        prefix,
        chain_id,
        method.to_ascii_uppercase(),
        path,
        body_hash,
        nonce,
        timestamp
    )
    .into_bytes()
}

/// Sign one request using the active `chain_id` and return the `x-nusa-*` headers.
pub fn sign_request(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<(String, String)> {
    sign_request_with_chain_id(
        signing_key,
        active_chain_id(),
        method,
        path,
        body,
        nonce,
        timestamp,
    )
}

/// Sign one request with an explicit `chain_id` and return the `x-nusa-*` headers.
pub fn sign_request_with_chain_id(
    signing_key: &SigningKey,
    chain_id: u32,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<(String, String)> {
    let pubkey = signing_key.verifying_key().to_bytes();
    let address = NusaTxV1::address_from_pubkey(&pubkey);
    let payload = canonical_payload_with_chain_id(chain_id, method, path, body, nonce, timestamp);
    let signature = signing_key.sign(&payload);
    vec![
        (HEADER_SIGNER.to_string(), address),
        (
            HEADER_PUBKEY.to_string(),
            format!("0x{}", hex::encode(pubkey)),
        ),
        (HEADER_NONCE.to_string(), nonce.to_string()),
        (HEADER_TIMESTAMP.to_string(), timestamp.to_string()),
        (HEADER_CHAIN_ID.to_string(), chain_id.to_string()),
        (
            HEADER_SIGNATURE.to_string(),
            format!("0x{}", hex::encode(signature.to_bytes())),
        ),
    ]
}

/// Sign one request using Hybrid Ed25519 + ML-DSA-44 keys bound to `chain_id`.
#[allow(clippy::too_many_arguments)]
pub fn sign_request_hybrid(
    signing_key: &SigningKey,
    pq_pubkey: &ml_dsa_44::PublicKey,
    pq_secret: &ml_dsa_44::SecretKey,
    chain_id: u32,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Result<Vec<(String, String)>, String> {
    if pq_secret.public_key().as_bytes() != pq_pubkey.as_bytes() {
        return Err("ML-DSA public key does not match private seed".to_string());
    }
    let pubkey = signing_key.verifying_key().to_bytes();
    let pq_pk_bytes = pq_pubkey.as_bytes();
    let address = NusaTxV1::address_from_hybrid_pubkeys(&pubkey, pq_pk_bytes);
    let payload = canonical_payload_with_chain_id(chain_id, method, path, body, nonce, timestamp);
    let pq_payload =
        canonical_pq_payload_with_chain_id(chain_id, method, path, body, nonce, timestamp);
    let signature = signing_key.sign(&payload);
    let pq_sig = ml_dsa_44::detached_sign(&pq_payload, pq_secret).map_err(str::to_string)?;
    Ok(vec![
        (HEADER_SIGNER.to_string(), address),
        (
            HEADER_PUBKEY.to_string(),
            format!("0x{}", hex::encode(pubkey)),
        ),
        (HEADER_NONCE.to_string(), nonce.to_string()),
        (HEADER_TIMESTAMP.to_string(), timestamp.to_string()),
        (HEADER_CHAIN_ID.to_string(), chain_id.to_string()),
        (
            HEADER_SIGNATURE.to_string(),
            format!("0x{}", hex::encode(signature.to_bytes())),
        ),
        (
            HEADER_PQ_PUBKEY.to_string(),
            format!("0x{}", hex::encode(pq_pk_bytes)),
        ),
        (
            HEADER_PQ_SIGNATURE.to_string(),
            format!("0x{}", hex::encode(pq_sig.as_bytes())),
        ),
    ])
}

fn decode_hex(value: &str) -> Result<Vec<u8>, AuthError> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|_| AuthError::unauthorized("invalid hex in auth header"))
}

/// Verify the `x-nusa-*` headers of one request using active `chain_id` and `NUSA_REQUIRE_PQ`.
pub fn verify_signed_request(
    method: &str,
    path: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
    now: i64,
    window_secs: i64,
) -> Result<VerifiedSigner, AuthError> {
    verify_signed_request_with_options(
        method,
        path,
        body,
        headers,
        now,
        window_secs,
        active_chain_id(),
        require_pq(),
    )
}

/// Verify the `x-nusa-*` headers of one request with explicit `expected_chain_id`
/// and `require_pq` policy.
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_request_with_options(
    method: &str,
    path: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
    now: i64,
    window_secs: i64,
    expected_chain_id: u32,
    require_pq_flag: bool,
) -> Result<VerifiedSigner, AuthError> {
    let opt = |name: &str| -> Option<&str> {
        headers
            .get(name)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
    };
    let get = |name: &str| -> Result<&str, AuthError> {
        opt(name).ok_or_else(|| AuthError::unauthorized(format!("missing header: {name}")))
    };

    let signer = get(HEADER_SIGNER)?;
    let pubkey_hex = get(HEADER_PUBKEY)?;
    let nonce_raw = get(HEADER_NONCE)?;
    let timestamp_raw = get(HEADER_TIMESTAMP)?;
    let chain_id_raw = get(HEADER_CHAIN_ID)?;
    let signature_hex = get(HEADER_SIGNATURE)?;

    let nonce: u64 = nonce_raw
        .parse()
        .map_err(|_| AuthError::unauthorized("invalid nonce"))?;
    let timestamp: i64 = timestamp_raw
        .parse()
        .map_err(|_| AuthError::unauthorized("invalid timestamp"))?;
    let chain_id: u32 = chain_id_raw
        .parse()
        .map_err(|_| AuthError::unauthorized("invalid chain_id"))?;
    if chain_id != expected_chain_id {
        return Err(AuthError::unauthorized(format!(
            "chain_id mismatch: expected {}, got {}",
            expected_chain_id, chain_id
        )));
    }

    // i128 math so extreme timestamps cannot overflow the window check.
    let skew = (now as i128 - timestamp as i128).abs();
    if skew > window_secs as i128 {
        return Err(AuthError::unauthorized("timestamp outside allowed window"));
    }

    let pubkey_bytes = decode_hex(pubkey_hex)?;
    let pubkey: [u8; 32] = pubkey_bytes
        .try_into()
        .map_err(|_| AuthError::unauthorized("pubkey must be 32 bytes"))?;
    let signature_bytes = decode_hex(signature_hex)?;
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| AuthError::unauthorized("signature must be 64 bytes"))?;

    if opt("x-nusa-pq-pubkey").is_some() || opt("x-nusa-pq-sig").is_some() {
        return Err(AuthError::unauthorized(
            "legacy Dilithium authentication retired; use ML-DSA-44",
        ));
    }
    let pq_pubkey_opt = opt(HEADER_PQ_PUBKEY);
    let pq_sig_opt = opt(HEADER_PQ_SIGNATURE);
    if pq_pubkey_opt.is_some() != pq_sig_opt.is_some() {
        return Err(AuthError::unauthorized("incomplete hybrid PQ auth headers"));
    }
    if require_pq_flag && pq_pubkey_opt.is_none() {
        return Err(AuthError::unauthorized(
            "PQ signature required (NUSA_REQUIRE_PQ=true)",
        ));
    }

    let verifying_key =
        VerifyingKey::from_bytes(&pubkey).map_err(|_| AuthError::unauthorized("invalid pubkey"))?;
    let signature = Signature::from_bytes(&signature_array);
    let payload = canonical_payload_with_chain_id(chain_id, method, path, body, nonce, timestamp);

    let derived_address = if let (Some(pq_pk_hex), Some(pq_sig_hex)) = (pq_pubkey_opt, pq_sig_opt) {
        let pq_pubkey_bytes = decode_hex(pq_pk_hex)?;
        let pq_sig_bytes = decode_hex(pq_sig_hex)?;
        let hybrid_addr = NusaTxV1::address_from_hybrid_pubkeys(&pubkey, &pq_pubkey_bytes);
        if hybrid_addr != signer {
            return Err(AuthError::forbidden(
                "signer address does not match hybrid pubkeys",
            ));
        }
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| AuthError::unauthorized("invalid signature"))?;
        let pq_payload =
            canonical_pq_payload_with_chain_id(chain_id, method, path, body, nonce, timestamp);
        NusaTxV1::verify_pq_detached(&pq_payload, &pq_pubkey_bytes, &pq_sig_bytes)
            .map_err(AuthError::unauthorized)?;
        hybrid_addr
    } else {
        let addr = NusaTxV1::address_from_pubkey(&pubkey);
        if addr != signer {
            return Err(AuthError::forbidden("signer address does not match pubkey"));
        }
        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| AuthError::unauthorized("invalid signature"))?;
        addr
    };

    Ok(VerifiedSigner {
        address: derived_address,
        nonce,
    })
}

/// Normalize a request path for route matching: drop any query string,
/// leading `/` and trailing `/`.
fn normalize_path(path: &str) -> &str {
    let no_query = path.split('?').next().unwrap_or("");
    no_query.trim_start_matches('/').trim_end_matches('/')
}

fn body_field<'a>(body_json: &'a serde_json::Value, field: &str) -> Option<String> {
    body_json
        .get(field)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The account that must sign for a mutating module endpoint, taken from
/// the JSON body field that names the acting account.
///
/// `Some(actor)` means the verified signer must equal `actor`.
/// `None` means the endpoint has no single acting account in its body
/// (e.g. `token/create`, `dex/pool/create`, `stablecoin/pause`, rollup
/// batch/proof submission, deploys), so any verified signer is accepted.
/// `None` is also returned when the expected field is missing/not a
/// string — the handler's own request parsing will reject such a body.
///
/// Notes on two endpoints where the actor is a floor, not full operator
/// auth:
/// - `/bridge/mint` is a trusted-operator mint; requiring the recipient
///   (`to_address`) to sign is the minimum binding available from the
///   body, it does not prove operator authorization.
/// - `/gamefi/player/reward` pays from escrow to the player; requiring
///   the player's signature prevents third parties from triggering it,
///   but it is not operator auth.
pub fn actor_for_path(path: &str, body_json: &serde_json::Value) -> Option<String> {
    let p = normalize_path(path);

    // Path-parameter actors first.
    // /gamefi/staking/claim/{pool}/{player}
    if let Some(rest) = p.strip_prefix("gamefi/staking/claim/") {
        let mut segments = rest.split('/');
        let _pool = segments.next()?;
        let player = segments.next().filter(|s| !s.is_empty())?;
        return Some(player.to_string());
    }
    // /governance/execute/{id} — executor comes from the body.
    if p.starts_with("governance/execute/") {
        return body_field(body_json, "executor");
    }
    // /governance/cancel/{id} — only the proposer may cancel (and
    // recover the escrow), so the proposer named in the body must be
    // the verified signer; the handler re-checks proposer ownership.
    if p.starts_with("governance/cancel/") {
        return body_field(body_json, "proposer");
    }

    // Batch 19: replicated wasm deploy — a named deployer (the
    // account charged the deploy fee) must be the signer, so a
    // proposer cannot replicate a fee charge against someone
    // else. Absent deployer = fee falls back to the signer.
    // Batch 23: same binding for the local-only /v1/wasm/deploy
    // route, which previously charged body.deployer with no
    // signer binding at all (victim fee drain).
    if p == "wasm/deploy" || p == "v1/wasm/deploy" {
        return body_field(body_json, "deployer");
    }

    if p == "nft/mint" {
        return body_field(body_json, "creator").or_else(|| body_field(body_json, "owner"));
    }

    // Batch 25: GameFi mint is a developer/operator action and the
    // caller pays the mint cost, so the caller (not the recipient
    // owner) must sign. Legacy bodies naming only `owner` still bind
    // owner == signer, and the handler then requires that owner to
    // be the game developer/operator.
    if p == "gamefi/nft/mint" {
        return body_field(body_json, "caller")
            .or_else(|| body_field(body_json, "developer"))
            .or_else(|| body_field(body_json, "operator"))
            .or_else(|| body_field(body_json, "owner"));
    }
    if p == "gamefi/nft/upgrade" {
        return body_field(body_json, "caller").or_else(|| body_field(body_json, "owner"));
    }
    if matches!(
        p,
        "gamefi/tournament/create" | "gamefi/staking/create" | "gamefi/lootbox/create"
    ) {
        return body_field(body_json, "operator")
            .or_else(|| body_field(body_json, "developer"))
            .or_else(|| body_field(body_json, "creator"));
    }

    let field = match p {
        "token/transfer" | "nft/transfer" | "rollups/transaction/submit" => "from",
        // Batch 14 ERC-20-like allowance: only the owner may approve;
        // only the named spender may transferFrom (registry then
        // enforces the allowance itself).
        "token/approve" => "owner",
        "token/transfer-from" => "spender",
        // Batch 15 ERC-721-like approval: the caller approving a
        // single token must sign (registry then requires caller ==
        // owner or operator); only the owner may setApprovalForAll;
        // only the named spender may transferFrom (registry then
        // enforces owner/approved/operator).
        "nft/approve" => "caller",
        "nft/set-approval-for-all" => "owner",
        "nft/transfer-from" => "spender",
        "marketplace/mint" | "token/create" => "creator",
        "marketplace/list"
        | "marketplace/auction/create"
        | "marketplace/cancel-listing"
        | "marketplace/auction/cancel"
        | "gamefi/marketplace/list" => "seller",
        "marketplace/buy" | "gamefi/marketplace/buy" => "buyer",
        "marketplace/auction/bid" => "bidder",
        "dex/liquidity/add" | "dex/liquidity/remove" => "provider",
        "dex/swap" => "trader",
        "dex/liquidity/transfer" => "from",
        "lending/supply"
        | "lending/withdraw"
        | "lending/borrow"
        | "lending/collateral/deposit"
        | "lending/collateral/withdraw"
        | "lending/withdraw-collateral"
        | "lending/repay"
        | "lending/flashloan"
        | "stablecoin/mint"
        | "stablecoin/burn" => "user",
        "ubi/claim" => "address",
        // Batch 66: vesting release submitter must sign; the
        // multisig co-signatures in the body are the authority.
        "vesting/release" => "submitter",
        "ubi/verify" => "operator",
        "lending/liquidate" => "liquidator",
        "bridge/lock" | "bridge/withdraw" => "from_address",
        // Phase 5: bridge mint/unlock are operator actions; the
        // operator named in the body must be the signer (and, checked
        // separately, a member of OPERATOR_ADDRESSES). The recipient
        // no longer signs.
        "bridge/mint" | "bridge/burn" | "bridge/deposit" | "dex/pool/bootstrap" => "operator",
        // Phase 5 oracle + validator staking (core workstream owns
        // the validator handlers; binding lives here).
        "oracle/price" => "oracle",
        "validator/stake" | "validator/unstake" | "validator/unjail" => "validator",
        // Batch 76: delegator debits/undelegates its own funds.
        "validator/delegate" | "validator/undelegate" => "delegator",
        // Any signer may report (evidence is checked by the handler).
        "validator/slash" | "validator/slash-oracle" => "reporter",
        // Phase 6: unsuspend is an operator action; the named
        // operator must sign (membership checked via required_role
        // at admission and re-checked in core at execution).
        "validator/unsuspend" => "operator",
        // Phase 6 shielded pool: deposit debits `from`, so `from`
        // must sign. `shielded/withdraw` deliberately has NO actor
        // binding (falls through to None): any signer/relayer may
        // submit, the STARK proof binds the recipient.
        "shielded/deposit" => "from",
        "governance/create_proposal" => "proposer",
        "governance/vote" => "voter",
        "rollups/bridge/deposit" | "rollups/bridge/withdraw" | "gamefi/player/register" => {
            "address"
        }
        "rollups/deploy" | "rollups/batch/create" | "rollups/batch/finalize" => "operator",
        // Phase 5 operator endpoints: signer must be the named
        // operator (membership checked separately). rewards/fund
        // additionally requires funder == operator in the handler,
        // so an operator can only debit itself.
        "gamefi/rewards/fund"
        | "gamefi/staking/fund"
        | "gamefi/player/reward"
        | "gamefi/tournament/complete"
        | "stablecoin/pause"
        | "stablecoin/unpause"
        | "stablecoin/rebalance"
        | "lending/pause"
        | "lending/unpause" => "operator",
        // Escrow -> player payout; player signature stops third-party
        // triggering but is not operator auth (see fn docs).
        "gamefi/tournament/join"
        | "gamefi/guild/join"
        | "gamefi/staking/stake"
        | "gamefi/staking/unstake"
        | "gamefi/lootbox/open"
        | "gamefi/lootbox/claim" => "player_address",
        "gamefi/guild/create" => "leader",
        "gamefi/game/launch" => "developer",
        "lending/pool/create" => "operator",
        _ if p.starts_with("stablecoin/liquidate/") => {
            return body_field(body_json, "liquidator");
        }
        _ if p.starts_with("marketplace/auction/end/") => {
            return body_field(body_json, "caller").or_else(|| body_field(body_json, "seller"));
        }
        // Everything else (token/create, dex/pool/create,
        // stablecoin/rebalance|pause|unpause,
        // rollups/batch/*, rollups/proof/*, tournament/create|complete,
        // staking/create, lootbox/create, nft/upgrade,
        // wasm/contract/zkvm
        // deploys and calls, ...): any valid signer, no specific actor.
        _ => return None,
    };
    body_field(body_json, field)
}

/// Whether a request must carry a valid signed-request signature.
///
/// True only for `POST` to the mutating module prefixes. Read-only
/// exceptions inside those prefixes (`bridge/fee/estimate`,
/// `zkvm/verify`, `zkvm/compress/verify`) are not protected.
/// `GET` is never protected, and neither are the
/// JSON-RPC root (`/`), health/metrics, or
/// `/v1/control/produce_block` — the latter is internal control gated
/// separately by a fail-closed API key (`RPC_API_KEY` via `x-api-key`;
/// unset key = reject everyone, see `rpc::server::api_key_authorized`),
/// not by user signatures. `GET /state/snapshot/export` carries the
/// same fail-closed API-key gate at the route level.
pub fn is_protected_path(method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let p = normalize_path(path);

    // Explicitly unprotected.
    match p {
        ""
        | "health"
        | "healthz"
        | "metrics"
        | "v1/control/produce_block"
        | "bridge/fee/estimate"
        | "zkvm/verify"
        | "zkvm/compress/verify" => return false,
        _ => {}
    }

    const PROTECTED_PREFIXES: &[&str] = &[
        "token/",
        "nft/",
        "marketplace/",
        "dex/",
        "lending/",
        "stablecoin/",
        "bridge/",
        "governance/",
        "rollups/",
        "gamefi/",
        "wasm/",
        "v1/wasm/",
        "v1/contract/",
        "zkvm/",
        "oracle/",
        "validator/",
        "shielded/",
        "private-contracts/",
        "ubi/",
        "vesting/",
    ];
    PROTECTED_PREFIXES
        .iter()
        .any(|prefix| p.starts_with(prefix))
}

// ---------------------------------------------------------------------
// Phase 5 roles (see module docs)
// ---------------------------------------------------------------------

/// Parse a comma-separated address list env value. Whitespace and
/// empty entries are ignored; duplicates are removed, order kept.
pub fn parse_address_list(raw: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(raw) = raw {
        for part in raw.split(',') {
            let addr = part.trim().to_string();
            if !addr.is_empty() && !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

fn env_address_list(name: &str) -> Vec<String> {
    parse_address_list(std::env::var(name).ok().as_deref())
}

/// Batch 43: signed-request replay window (`AUTH_WINDOW_SECS`,
/// default 300). Previously unbounded: a typo'd huge value made
/// captured signed requests replayable for that whole window,
/// and a negative value overflowed `window + 900` age checks in
/// p2p. Clamp to [30, 3600]; absent/invalid/non-positive falls
/// back to the 300s default. Single resolver so the RPC server,
/// p2p config and the consensus config hash always agree.
pub fn resolve_auth_window_secs(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.clamp(30, 3_600))
        .unwrap_or(300)
}

/// `OPERATOR_ADDRESSES` — the operator role set (empty = fail closed).
pub fn operator_addresses() -> Vec<String> {
    env_address_list("OPERATOR_ADDRESSES")
}

/// Batch 25 pure resolver for the oracle set. Production + empty
/// `ORACLE_ADDRESSES` = empty set (operator is NOT auto-oracle,
/// fail closed: price-dependent ops then fail for lack of quorum
/// instead of trusting one operator key). Outside production the
/// legacy operator fallback keeps single-node dev usable.
pub fn resolve_oracle_addresses(
    oracle: Vec<String>,
    operator: Vec<String>,
    production: bool,
) -> Vec<String> {
    if !oracle.is_empty() {
        oracle
    } else if production {
        Vec::new()
    } else {
        operator
    }
}

/// Whether this process carries a production marker (same
/// definition as the batch-22/23 floors).
pub fn production_env() -> bool {
    std::env::var("NUSA_NETWORK")
        .map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("mainnet") || v.eq_ignore_ascii_case("testnet")
        })
        .unwrap_or(false)
        || std::env::var("NUSA_PRODUCTION")
            .map(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case("true") || v == "1"
            })
            .unwrap_or(false)
}

/// `ORACLE_ADDRESSES` (batch 25: no operator fallback in production).
pub fn oracle_addresses() -> Vec<String> {
    resolve_oracle_addresses(
        env_address_list("ORACLE_ADDRESSES"),
        operator_addresses(),
        production_env(),
    )
}

/// `VALIDATORS` — static validator set (phase 3 consensus env).
pub fn validator_addresses() -> Vec<String> {
    env_address_list("VALIDATORS")
}

pub fn is_operator(address: &str) -> bool {
    operator_addresses().iter().any(|a| a == address)
}

pub fn is_oracle(address: &str) -> bool {
    oracle_addresses().iter().any(|a| a == address)
}

/// Bridge claim co-signers: operators ∪ validators.
pub fn is_bridge_signer(address: &str) -> bool {
    is_operator(address) || validator_addresses().iter().any(|a| a == address)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Operator,
    Oracle,
}

/// Role required to call `path`, if any. Everything not listed needs
/// only a valid signature + actor binding (phase 3/4 behaviour).
pub fn required_role(path: &str) -> Option<Role> {
    match normalize_path(path) {
        "oracle/price" => Some(Role::Oracle),
        "bridge/mint"
        | "bridge/burn"
        | "bridge/deposit"
        | "dex/pool/bootstrap"
        | "gamefi/player/reward"
        | "gamefi/rewards/fund"
        | "gamefi/staking/fund"
        | "gamefi/tournament/complete"
        | "lending/pool/create"
        | "lending/pause"
        | "lending/unpause"
        | "stablecoin/pause"
        | "stablecoin/unpause"
        | "stablecoin/rebalance"
        | "ubi/verify"
        | "validator/unsuspend" => Some(Role::Operator),
        _ => None,
    }
}

/// Admission-layer role check: 403 when `signer` lacks the role
/// `path` requires. Handler-side re-checks (below) make the same
/// decision deterministically at replicated execution time.
pub fn check_role(path: &str, signer: &str) -> Result<(), AuthError> {
    match required_role(path) {
        None => Ok(()),
        Some(Role::Operator) if is_operator(signer) => Ok(()),
        Some(Role::Oracle) if is_oracle(signer) => Ok(()),
        Some(role) => Err(AuthError::forbidden(format!(
            "signer {} is not in the {:?} set required for {}",
            signer, role, path
        ))),
    }
}

/// Handler-side operator check on the body's `operator` field (bound
/// to the signer by [`actor_for_path`]). Error string is prefixed
/// `403:` so API consumers can tell role failures from other errors;
/// module handlers surface it in their usual error JSON.
pub fn require_operator(operator: Option<&str>) -> Result<String, String> {
    match operator.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) if is_operator(addr) => Ok(addr.to_string()),
        Some(addr) => Err(format!(
            "403: {} is not an operator (OPERATOR_ADDRESSES)",
            addr
        )),
        None => {
            Err("403: operator field required (signer must be in OPERATOR_ADDRESSES)".to_string())
        }
    }
}

/// Handler-side oracle check on the body's `oracle` field.
pub fn require_oracle(oracle: Option<&str>) -> Result<String, String> {
    match oracle.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) if is_oracle(addr) => Ok(addr.to_string()),
        Some(addr) => Err(format!(
            "403: {} is not an oracle (ORACLE_ADDRESSES; operator fallback is dev-only, production fails closed)",
            addr
        )),
        None => Err("403: oracle field required".to_string()),
    }
}

// ---------------------------------------------------------------------
// Phase 5 bridge threshold claims
// ---------------------------------------------------------------------

/// Canonical bridge claim message every co-signer signs (Ed25519 over
/// the UTF-8 bytes, no hashing):
///
/// ```text
/// nusa-bridge-claim:v3
/// {chain_id}
/// {len(action)}:{action}
/// {len(tx_id)}:{tx_id}
/// {len(claim_id)}:{claim_id}
/// {len(recipient)}:{recipient}
/// {len(from_address)}:{from_address}
/// {amount}
/// {len(source_chain)}:{source_chain}
/// ```
///
/// Length-prefixed string framing eliminates `:` delimiter collisions,
/// and binding `chain_id`, `action` (`"mint"` vs `"unlock"`), + `tx_id`
/// prevents cross-chain and cross-action signature replay. Batch 23
/// (v3) also binds `from_address` — the WZRAX holder debited by an
/// unlock — so threshold signatures collected for one holder cannot
/// be replayed with `from_address` swapped to another holder
/// (burning their WZRAX to unlock native to `recipient`). Mint /
/// external-deposit claims debit no holder and sign the empty
/// string. v2 signatures no longer verify; committee co-signers
/// must re-sign under v3 (pre-mainnet, testnet off).
pub fn bridge_claim_message(
    action: &str,
    tx_id: &str,
    claim_id: &str,
    recipient: &str,
    from_address: &str,
    amount: u128,
    source_chain: &str,
) -> String {
    bridge_claim_message_with_chain_id(
        active_chain_id(),
        action,
        tx_id,
        claim_id,
        recipient,
        from_address,
        amount,
        source_chain,
    )
}

/// Bridge claim message bound explicitly to `chain_id`.
pub fn bridge_claim_message_with_chain_id(
    chain_id: u32,
    action: &str,
    tx_id: &str,
    claim_id: &str,
    recipient: &str,
    from_address: &str,
    amount: u128,
    source_chain: &str,
) -> String {
    format!(
        "nusa-bridge-claim:v3\n{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}:{}\n{}\n{}:{}\n",
        chain_id,
        action.len(),
        action,
        tx_id.len(),
        tx_id,
        claim_id.len(),
        claim_id,
        recipient.len(),
        recipient,
        from_address.len(),
        from_address,
        amount,
        source_chain.len(),
        source_chain
    )
}

/// One bridge claim co-signature as carried in request bodies:
/// `{"signer":"nusa1...","pubkey":"0x<32B hex>","signature":"0x<64B hex>"}`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ClaimSignature {
    pub signer: String,
    pub pubkey: String,
    pub signature: String,
}

/// Verify a set of bridge claim co-signatures: every signer must be a
/// bridge signer (operator ∪ validator), the pubkey must derive the
/// signer address, the Ed25519 signature must verify strictly over
/// [`bridge_claim_message`], signers must be distinct, and the count
/// must reach `threshold`. Returns the distinct signer list.
pub fn verify_bridge_claim(
    action: &str,
    tx_id: &str,
    claim_id: &str,
    recipient: &str,
    from_address: &str,
    amount: u128,
    source_chain: &str,
    signatures: &[ClaimSignature],
    threshold: usize,
) -> Result<Vec<String>, String> {
    verify_bridge_claim_with(
        action,
        tx_id,
        claim_id,
        recipient,
        from_address,
        amount,
        source_chain,
        signatures,
        threshold,
        &|addr| is_bridge_signer(addr),
    )
}

/// [`verify_bridge_claim`] with an explicit signer-set predicate
/// (unit-testable without env mutation).
pub fn verify_bridge_claim_with(
    action: &str,
    tx_id: &str,
    claim_id: &str,
    recipient: &str,
    from_address: &str,
    amount: u128,
    source_chain: &str,
    signatures: &[ClaimSignature],
    threshold: usize,
    allowed: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    let message = bridge_claim_message(
        action,
        tx_id,
        claim_id,
        recipient,
        from_address,
        amount,
        source_chain,
    );
    verify_co_signatures(
        &message,
        signatures,
        threshold,
        allowed,
        "bridge claim",
        "operator/validator",
    )
}

/// Generic threshold co-signature verification (batch 66,
/// shared by bridge claims and vesting multisig releases):
/// every signer must satisfy `allowed`, the pubkey must derive
/// the signer address, the Ed25519 signature must verify
/// strictly over `message`, signers distinct, count >=
/// threshold. Returns the distinct signer list.
pub fn verify_co_signatures(
    message: &str,
    signatures: &[ClaimSignature],
    threshold: usize,
    allowed: &dyn Fn(&str) -> bool,
    label: &str,
    allowed_desc: &str,
) -> Result<Vec<String>, String> {
    let threshold = threshold.max(1);
    let mut signers: Vec<String> = Vec::new();
    for entry in signatures {
        let signer = entry.signer.trim();
        if signers.iter().any(|s| s == signer) {
            return Err(format!("duplicate {} signer {}", label, signer));
        }
        if !allowed(signer) {
            return Err(format!(
                "403: {} signer {} is not a {}",
                label, signer, allowed_desc
            ));
        }
        let pubkey_bytes = decode_hex(&entry.pubkey)
            .map_err(|_| format!("{} signer {}: invalid pubkey hex", label, signer))?;
        let pubkey: [u8; 32] = pubkey_bytes
            .try_into()
            .map_err(|_| format!("{} signer {}: pubkey must be 32 bytes", label, signer))?;
        if NusaTxV1::address_from_pubkey(&pubkey) != signer {
            return Err(format!("{} signer {} does not match pubkey", label, signer));
        }
        let signature_bytes = decode_hex(&entry.signature)
            .map_err(|_| format!("{} signer {}: invalid signature hex", label, signer))?;
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| format!("{} signer {}: signature must be 64 bytes", label, signer))?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey)
            .map_err(|_| format!("{} signer {}: invalid pubkey", label, signer))?;
        verifying_key
            .verify_strict(message.as_bytes(), &Signature::from_bytes(&signature_array))
            .map_err(|_| format!("{} signer {}: invalid signature", label, signer))?;
        signers.push(signer.to_string());
    }
    if signers.len() < threshold {
        return Err(format!(
            "{} needs at least {} distinct {} signatures, got {}",
            label,
            threshold,
            allowed_desc,
            signers.len()
        ));
    }
    Ok(signers)
}

/// `BRIDGE_THRESHOLD` env (default 2, minimum 1). Identical on every
/// validator, like the role lists.
pub fn resolve_bridge_threshold(raw: Option<&str>, production: bool) -> usize {
    let v = raw
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .map(|n| n.min(128))
        .unwrap_or(2);
    if production {
        v.max(2)
    } else {
        v
    }
}
pub fn bridge_threshold() -> usize {
    resolve_bridge_threshold(
        std::env::var("BRIDGE_THRESHOLD").ok().as_deref(),
        production_env(),
    )
}

// ---------------------------------------------------------------------
// Batch 66: genesis vesting multisig (dev fund + Founder buckets)
// ---------------------------------------------------------------------

/// Multisig configuration for one vesting bucket. Signer
/// addresses are NEVER invented in code: they come from env
/// (`NUSA_DEV_FUND_MULTISIG_SIGNERS` /
/// `NUSA_FOUNDER_MULTISIG_SIGNERS`, comma-separated bech32) and
/// the Founder payout address from `NUSA_FOUNDER_ADDRESS`.
/// Unconfigured = empty signer set = no release can ever
/// verify (fail closed everywhere); in production the node
/// additionally refuses to boot unconfigured
/// (`validate_vesting_multisig_config`). Threshold default 3
/// (3-of-5 recommended); production floor 2 so a single key
/// can never release genesis funds on a production network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VestingMultisigConfig {
    pub signers: Vec<String>,
    pub threshold: usize,
    /// Founder bucket only: the only permitted recipient.
    pub founder_address: Option<String>,
}

pub fn resolve_vesting_threshold(raw: Option<&str>, production: bool) -> usize {
    let v = raw
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .map(|n| n.min(128))
        .unwrap_or(3);
    if production {
        v.max(2)
    } else {
        v
    }
}

/// Pure resolver (unit-testable without env mutation).
pub fn resolve_vesting_multisig(
    bucket: &str,
    get: &dyn Fn(&str) -> Option<String>,
    production: bool,
) -> Result<VestingMultisigConfig, String> {
    let (signers_key, threshold_key) = match bucket {
        "dev" => (
            "NUSA_DEV_FUND_MULTISIG_SIGNERS",
            "NUSA_DEV_FUND_MULTISIG_THRESHOLD",
        ),
        "founder" => (
            "NUSA_FOUNDER_MULTISIG_SIGNERS",
            "NUSA_FOUNDER_MULTISIG_THRESHOLD",
        ),
        "community" => (
            "NUSA_COMMUNITY_MULTISIG_SIGNERS",
            "NUSA_COMMUNITY_MULTISIG_THRESHOLD",
        ),
        other => return Err(format!("unknown vesting bucket {}", other)),
    };
    let signers = parse_address_list(get(signers_key).as_deref());
    let threshold = resolve_vesting_threshold(get(threshold_key).as_deref(), production);
    let founder_address = if bucket == "founder" {
        get("NUSA_FOUNDER_ADDRESS")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    } else {
        None
    };
    Ok(VestingMultisigConfig {
        signers,
        threshold,
        founder_address,
    })
}

pub fn vesting_multisig_config(bucket: &str) -> Result<VestingMultisigConfig, String> {
    resolve_vesting_multisig(bucket, &|k| std::env::var(k).ok(), production_env())
}

/// Boot validation: in production both buckets must be fully
/// configured (signers >= threshold >= 2, Founder address set,
/// all addresses valid bech32) or the node refuses to start —
/// genesis funds must never sit behind an unconfigured or
/// single-key release path on a production network. Outside
/// production an unconfigured bucket simply cannot release.
pub fn validate_vesting_multisig_config(
    get: &dyn Fn(&str) -> Option<String>,
    production: bool,
) -> Result<(), String> {
    for bucket in ["dev", "founder", "community"] {
        let cfg = resolve_vesting_multisig(bucket, get, production)?;
        for signer in &cfg.signers {
            if NusaTxV1::address_to_bytes(signer).is_err() {
                return Err(format!(
                    "vesting multisig ({}) signer {} is not a valid nusa1 address",
                    bucket, signer
                ));
            }
        }
        if let Some(addr) = &cfg.founder_address {
            if NusaTxV1::address_to_bytes(addr).is_err() {
                return Err(format!(
                    "NUSA_FOUNDER_ADDRESS {} is not a valid nusa1 address",
                    addr
                ));
            }
        }
        if production {
            if cfg.signers.len() < cfg.threshold {
                return Err(format!(
                    "production vesting multisig ({}) unconfigured/insufficient: {} signers, threshold {} — set {} (3-of-5 recommended) before genesis",
                    bucket,
                    cfg.signers.len(),
                    cfg.threshold,
                    match bucket {
                        "dev" => "NUSA_DEV_FUND_MULTISIG_SIGNERS",
                        "founder" => "NUSA_FOUNDER_MULTISIG_SIGNERS",
                        _ => "NUSA_COMMUNITY_MULTISIG_SIGNERS",
                    }
                ));
            }
            if bucket == "founder" && cfg.founder_address.is_none() {
                return Err(
                    "production Founder vesting unconfigured: set NUSA_FOUNDER_ADDRESS before genesis"
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

/// Canonical vesting-release message every multisig co-signer
/// signs (Ed25519 over UTF-8, length-prefixed framing like the
/// bridge claim): binds chain, bucket, unique release id,
/// recipient and amount, so approvals cannot be replayed for a
/// different payout.
pub fn vesting_release_message(
    bucket: &str,
    release_id: &str,
    recipient: &str,
    amount: u128,
) -> String {
    format!(
        "nusa-vesting-release:v1\n{}\n{}:{}\n{}:{}\n{}:{}\n{}\n",
        active_chain_id(),
        bucket.len(),
        bucket,
        release_id.len(),
        release_id,
        recipient.len(),
        recipient,
        amount
    )
}

/// Verify a vesting release against the bucket's configured
/// multisig. Founder releases additionally require the
/// recipient to equal the configured Founder address.
pub fn verify_vesting_release(
    bucket: &str,
    release_id: &str,
    recipient: &str,
    amount: u128,
    signatures: &[ClaimSignature],
    cfg: &VestingMultisigConfig,
) -> Result<Vec<String>, String> {
    if cfg.signers.is_empty() {
        return Err(format!(
            "vesting multisig ({}) is not configured; release refused (fail closed)",
            bucket
        ));
    }
    if cfg.threshold > cfg.signers.len() {
        return Err(format!(
            "vesting multisig ({}) threshold {} exceeds {} configured signers; release refused",
            bucket,
            cfg.threshold,
            cfg.signers.len()
        ));
    }
    if bucket == "founder" {
        match &cfg.founder_address {
            Some(addr) if addr == recipient => {}
            Some(_) => {
                return Err("founder vesting recipient must equal NUSA_FOUNDER_ADDRESS".to_string())
            }
            None => {
                return Err(
                    "NUSA_FOUNDER_ADDRESS not configured; founder release refused (fail closed)"
                        .to_string(),
                )
            }
        }
    }
    let message = vesting_release_message(bucket, release_id, recipient, amount);
    verify_co_signatures(
        &message,
        signatures,
        cfg.threshold,
        &|addr| cfg.signers.iter().any(|s| s == addr),
        "vesting release",
        "multisig signer",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_700_000_000;
    const WINDOW: i64 = 300;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn headers_map(headers: Vec<(String, String)>) -> HashMap<String, String> {
        headers.into_iter().collect()
    }

    #[test]
    fn valid_sign_and_verify() {
        let body = br#"{"from":"nusa1x","amount":5}"#;
        let headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            body,
            42,
            NOW,
        ));
        let verified =
            verify_signed_request("POST", "/token/transfer", body, &headers, NOW, WINDOW)
                .expect("valid request verifies");
        let expected = NusaTxV1::address_from_pubkey(&key(7).verifying_key().to_bytes());
        assert_eq!(verified.address, expected);
        assert_eq!(verified.nonce, 42);
        // Method case does not matter (uppercased in canonical payload).
        assert!(
            verify_signed_request("post", "/token/transfer", body, &headers, NOW, WINDOW).is_ok()
        );
    }

    #[test]
    fn canonical_payload_format_is_exact() {
        let payload = canonical_payload("post", "/dex/swap", b"{}", 9, 123);
        let expected = format!(
            "nusa-signed-request:v2\n{}\nPOST\n/dex/swap\n{}\n9\n123",
            crate::core::nusa_tx::NUSA_CHAIN_ID,
            hex::encode(Sha256::digest(b"{}"))
        );
        assert_eq!(payload, expected.into_bytes());
    }

    #[test]
    fn tampered_body_rejected() {
        let headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            1,
            NOW,
        ));
        let err = verify_signed_request(
            "POST",
            "/token/transfer",
            br#"{"amount":5000}"#,
            &headers,
            NOW,
            WINDOW,
        )
        .unwrap_err();
        assert_eq!(err.status, 401);
    }

    #[test]
    fn wrong_signer_header_is_403() {
        // Signed by A, but signer header claims to be B.
        let mut headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW,
        ));
        let b_address = NusaTxV1::address_from_pubkey(&key(8).verifying_key().to_bytes());
        headers.insert(HEADER_SIGNER.to_string(), b_address);
        let err = verify_signed_request("POST", "/token/transfer", b"{}", &headers, NOW, WINDOW)
            .unwrap_err();
        assert_eq!(err.status, 403);
    }

    #[test]
    fn expired_timestamp_is_401() {
        let headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW - WINDOW - 1,
        ));
        let err = verify_signed_request("POST", "/token/transfer", b"{}", &headers, NOW, WINDOW)
            .unwrap_err();
        assert_eq!(err.status, 401);
        // Future timestamps beyond the window are rejected too.
        let headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW + WINDOW + 1,
        ));
        let err = verify_signed_request("POST", "/token/transfer", b"{}", &headers, NOW, WINDOW)
            .unwrap_err();
        assert_eq!(err.status, 401);
    }

    #[test]
    fn missing_headers_is_401() {
        let err = verify_signed_request(
            "POST",
            "/token/transfer",
            b"{}",
            &HashMap::new(),
            NOW,
            WINDOW,
        )
        .unwrap_err();
        assert_eq!(err.status, 401);

        // One missing header out of five is still 401.
        let mut headers = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW,
        ));
        headers.remove(HEADER_SIGNATURE);
        let err = verify_signed_request("POST", "/token/transfer", b"{}", &headers, NOW, WINDOW)
            .unwrap_err();
        assert_eq!(err.status, 401);
    }

    #[test]
    fn bad_hex_and_lengths_are_401() {
        let base = headers_map(sign_request(
            &key(7),
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW,
        ));
        for (header, value) in [
            (HEADER_PUBKEY, "0xzz".to_string()),
            (HEADER_PUBKEY, "0xabcd".to_string()), // too short
            (HEADER_SIGNATURE, "not-hex".to_string()),
            (HEADER_SIGNATURE, format!("0x{}", "ab".repeat(32))), // 32B sig
            (HEADER_NONCE, "-1".to_string()),
            (HEADER_TIMESTAMP, "soon".to_string()),
        ] {
            let mut headers = base.clone();
            headers.insert(header.to_string(), value);
            let err =
                verify_signed_request("POST", "/token/transfer", b"{}", &headers, NOW, WINDOW)
                    .unwrap_err();
            assert_eq!(err.status, 401, "header {header}");
        }
    }

    #[test]
    fn actor_mapping_spot_checks() {
        let cases: &[(&str, serde_json::Value, Option<&str>)] = &[
            ("/token/transfer", json!({"from": "nusa1a"}), Some("nusa1a")),
            (
                "/token/approve",
                json!({"owner": "nusa1own", "spender": "nusa1sp"}),
                Some("nusa1own"),
            ),
            (
                "/token/transfer-from",
                json!({"spender": "nusa1sp", "from": "nusa1own"}),
                Some("nusa1sp"),
            ),
            ("/nft/mint", json!({"owner": "nusa1b"}), Some("nusa1b")),
            (
                "/nft/approve",
                json!({"caller": "nusa1own", "spender": "nusa1sp"}),
                Some("nusa1own"),
            ),
            (
                "/nft/set-approval-for-all",
                json!({"owner": "nusa1own", "operator": "nusa1op"}),
                Some("nusa1own"),
            ),
            (
                "/nft/transfer-from",
                json!({"spender": "nusa1sp", "from": "nusa1own"}),
                Some("nusa1sp"),
            ),
            (
                "/marketplace/mint",
                json!({"creator": "nusa1c"}),
                Some("nusa1c"),
            ),
            (
                "/marketplace/auction/bid",
                json!({"bidder": "nusa1d"}),
                Some("nusa1d"),
            ),
            (
                "/dex/liquidity/remove",
                json!({"provider": "nusa1e"}),
                Some("nusa1e"),
            ),
            ("/dex/swap", json!({"trader": "nusa1f"}), Some("nusa1f")),
            (
                "/lending/collateral/deposit",
                json!({"user": "nusa1g"}),
                Some("nusa1g"),
            ),
            (
                "/lending/liquidate",
                json!({"liquidator": "nusa1h"}),
                Some("nusa1h"),
            ),
            (
                "/bridge/mint",
                json!({"operator": "nusa1i", "to_address": "0xdest"}),
                Some("nusa1i"),
            ),
            (
                "/bridge/burn",
                json!({"operator": "nusa1j", "from_address": "0xsrc"}),
                Some("nusa1j"),
            ),
            (
                "/oracle/price",
                json!({"oracle": "nusa1ora"}),
                Some("nusa1ora"),
            ),
            (
                "/validator/stake",
                json!({"validator": "nusa1val"}),
                Some("nusa1val"),
            ),
            (
                "/validator/unstake",
                json!({"validator": "nusa1val"}),
                Some("nusa1val"),
            ),
            (
                "/validator/slash",
                json!({"reporter": "nusa1rep", "validator": "nusa1val"}),
                Some("nusa1rep"),
            ),
            (
                "/validator/slash-oracle",
                json!({"reporter": "nusa1rep", "validator": "nusa1val"}),
                Some("nusa1rep"),
            ),
            (
                "/validator/unsuspend",
                json!({"validator": "nusa1val", "operator": "nusa1op"}),
                Some("nusa1op"),
            ),
            (
                "/shielded/deposit",
                json!({"from": "nusa1dep", "commitment": "123"}),
                Some("nusa1dep"),
            ),
            // Withdraw: any relayer may sign; proof binds recipient.
            (
                "/shielded/withdraw",
                json!({"recipient": "nusa1dest", "root": "1", "nullifier": "2"}),
                None,
            ),
            (
                "/stablecoin/pause",
                json!({"operator": "nusa1op"}),
                Some("nusa1op"),
            ),
            (
                "/governance/vote",
                json!({"voter": "nusa1k"}),
                Some("nusa1k"),
            ),
            (
                "/governance/execute/3",
                json!({"executor": "nusa1l"}),
                Some("nusa1l"),
            ),
            // Cancel: signer must be the named proposer (escrow refund
            // goes to the proposer; handler re-checks ownership).
            (
                "/governance/cancel/3",
                json!({"proposer": "nusa1prop"}),
                Some("nusa1prop"),
            ),
            (
                "/rollups/bridge/withdraw",
                json!({"address": "nusa1m"}),
                Some("nusa1m"),
            ),
            (
                "/rollups/deploy",
                json!({"operator": "nusa1n"}),
                Some("nusa1n"),
            ),
            (
                "/gamefi/player/reward",
                json!({"operator": "nusa1o", "player_address": "nusa1p"}),
                Some("nusa1o"),
            ),
            (
                "/gamefi/guild/join",
                json!({"id": "g1", "player_address": "nusa1p"}),
                Some("nusa1p"),
            ),
            (
                "/gamefi/game/launch",
                json!({"developer": "nusa1q"}),
                Some("nusa1q"),
            ),
            (
                "/gamefi/staking/claim/pool1/nusa1r",
                json!({}),
                Some("nusa1r"),
            ),
            // No specific actor: any valid signer.
            ("/token/create", json!({"name": "X"}), None),
            // Operator endpoint without operator field -> None here;
            // admission role check + handler require_operator reject.
            ("/stablecoin/pause", json!({}), None),
            ("/rollups/batch/create", json!({}), None),
            ("/marketplace/auction/end/abc", json!({}), None),
            ("/wasm/deploy", json!({}), None),
            // Batch 23: named deployer binds the signer on both
            // deploy routes (fee payer cannot be a victim).
            (
                "/wasm/deploy",
                json!({"deployer": "nusa1dep"}),
                Some("nusa1dep"),
            ),
            (
                "/v1/wasm/deploy",
                json!({"deployer": "nusa1dep"}),
                Some("nusa1dep"),
            ),
            // Missing actor field -> None (handler parsing rejects body).
            ("/token/transfer", json!({"to": "nusa1z"}), None),
        ];
        for (path, body, expected) in cases {
            assert_eq!(
                actor_for_path(path, body).as_deref(),
                *expected,
                "path {path}"
            );
        }
    }

    #[test]
    fn protected_path_spot_checks() {
        for path in [
            "/token/transfer",
            "/token/approve",
            "/token/transfer-from",
            "/token/create",
            "/nft/mint",
            "/nft/approve",
            "/nft/set-approval-for-all",
            "/nft/transfer-from",
            "/marketplace/buy",
            "/dex/swap",
            "/lending/borrow",
            "/stablecoin/pause",
            "/bridge/lock",
            "/governance/vote",
            "/governance/cancel/3",
            "/rollups/batch/create",
            "/gamefi/player/register",
            "/wasm/deploy",
            "/v1/wasm/execute",
            "/v1/contract/call",
            "/zkvm/execute",
            "/zkvm/compress",
            "/oracle/price",
            "/validator/stake",
            "/validator/slash",
            "/validator/slash-oracle",
            "/validator/unsuspend",
            "/shielded/deposit",
            "/shielded/withdraw",
        ] {
            assert!(is_protected_path("POST", path), "POST {path} protected");
            assert!(!is_protected_path("GET", path), "GET {path} not protected");
        }
        for path in [
            "/",
            "/health",
            "/metrics",
            "/v1/control/produce_block",
            "/bridge/fee/estimate",
            "/privacy/tx/create",
            "/zkvm/verify",
            "/zkvm/compress/verify",
            "/tokenx/transfer", // prefix must be a full segment
        ] {
            assert!(
                !is_protected_path("POST", path),
                "POST {path} not protected"
            );
        }
    }

    #[test]
    fn role_paths_and_address_lists() {
        assert_eq!(required_role("/oracle/price"), Some(Role::Oracle));
        for p in [
            "/bridge/mint",
            "/bridge/burn",
            "/gamefi/player/reward",
            "/gamefi/rewards/fund",
            "/gamefi/tournament/complete",
            "/stablecoin/pause",
            "/stablecoin/unpause",
            "/stablecoin/rebalance",
            "/validator/unsuspend",
        ] {
            assert_eq!(required_role(p), Some(Role::Operator), "{p}");
        }
        for p in [
            "/bridge/lock",
            "/dex/swap",
            "/token/transfer",
            "/validator/stake",
            "/validator/slash-oracle",
            "/shielded/deposit",
            "/shielded/withdraw",
        ] {
            assert_eq!(required_role(p), None, "{p}");
        }
        assert_eq!(
            parse_address_list(Some(" nusa1a, nusa1b ,,nusa1a ")),
            vec!["nusa1a".to_string(), "nusa1b".to_string()]
        );
        assert!(parse_address_list(None).is_empty());
        assert!(parse_address_list(Some("")).is_empty());
    }

    fn claim_sig(seed: u8, message: &str) -> ClaimSignature {
        let key = key(seed);
        ClaimSignature {
            signer: NusaTxV1::address_from_pubkey(&key.verifying_key().to_bytes()),
            pubkey: format!("0x{}", hex::encode(key.verifying_key().to_bytes())),
            signature: format!("0x{}", hex::encode(key.sign(message.as_bytes()).to_bytes())),
        }
    }

    #[test]
    fn bridge_claim_threshold_verification() {
        let msg = bridge_claim_message("mint", "tx-1", "claim-1", "nusa1dest", "", 500, "Ethereum");
        assert!(msg.starts_with(&format!(
            "nusa-bridge-claim:v3\n{}\n4:mint\n4:tx-1\n",
            crate::core::nusa_tx::NUSA_CHAIN_ID
        )));
        let a = claim_sig(11, &msg);
        let b = claim_sig(12, &msg);
        let allowed = |addr: &str| addr == a.signer || addr == b.signer;

        // Two distinct allowed signers reach threshold 2.
        let signers = verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            &[a.clone(), b.clone()],
            2,
            &allowed,
        )
        .unwrap();
        assert_eq!(signers.len(), 2);

        // Single operator is rejected at threshold 2.
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            std::slice::from_ref(&a),
            2,
            &allowed,
        )
        .is_err());
        // Duplicate signer does not count twice.
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            &[a.clone(), a.clone()],
            2,
            &allowed,
        )
        .is_err());
        // Signer outside the set is rejected even with a valid sig.
        let outsider = claim_sig(13, &msg);
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            &[a.clone(), outsider],
            2,
            &allowed,
        )
        .is_err());
        // Signature over a different amount does not verify.
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            501,
            "Ethereum",
            &[a.clone(), b.clone()],
            2,
            &allowed,
        )
        .is_err());
        // Pubkey/signer mismatch is rejected.
        let mut forged = b.clone();
        forged.signer = a.signer.clone();
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            &[forged],
            1,
            &allowed,
        )
        .is_err());
    }

    #[test]
    fn c3_11_bridge_claim_domain_and_delimiter_ambiguity_rejected() {
        let mint_msg = bridge_claim_message("mint", "tx-1", "a:b", "c", "", 100, "Ethereum");
        let a = claim_sig(11, &mint_msg);
        let a_signer = a.signer.clone();
        let allowed = |addr: &str| addr == a_signer;

        // Mint claim signature cannot replay under "unlock" action.
        assert!(verify_bridge_claim_with(
            "unlock",
            "tx-1",
            "a:b",
            "c",
            "nusa1holder",
            100,
            "Ethereum",
            std::slice::from_ref(&a),
            1,
            &allowed,
        )
        .is_err());

        // Length-prefix prevents delimiter shifting ("a:b" + "c" != "a" + "b:c").
        assert_ne!(
            bridge_claim_message("mint", "tx-1", "a:b", "c", "", 100, "Ethereum"),
            bridge_claim_message("mint", "tx-1", "a", "b:c", "", 100, "Ethereum")
        );
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "a",
            "b:c",
            "",
            100,
            "Ethereum",
            &[a],
            1,
            &allowed,
        )
        .is_err());
    }

    #[test]
    fn chain_id_mismatch_and_missing_rejected() {
        let headers = headers_map(sign_request_with_chain_id(
            &key(7),
            crate::core::nusa_tx::NUSA_CHAIN_ID + 1,
            "POST",
            "/token/transfer",
            b"{}",
            1,
            NOW,
        ));
        let err = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            b"{}",
            &headers,
            NOW,
            WINDOW,
            crate::core::nusa_tx::NUSA_CHAIN_ID,
            false,
        )
        .unwrap_err();
        assert_eq!(err.status, 401);
        assert!(err.message.contains("chain_id mismatch"));

        let mut missing_chain = headers.clone();
        missing_chain.remove(HEADER_CHAIN_ID);
        let err_missing = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            b"{}",
            &missing_chain,
            NOW,
            WINDOW,
            crate::core::nusa_tx::NUSA_CHAIN_ID,
            false,
        )
        .unwrap_err();
        assert_eq!(err_missing.status, 401);
    }

    #[test]
    fn hybrid_pq_auth_verifies_and_enforces_require_pq() {
        let ed = key(7);
        let (pq_pk, pq_sk) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
        let chain_id = crate::core::nusa_tx::NUSA_CHAIN_ID;
        let headers = headers_map(
            sign_request_hybrid(
                &ed,
                &pq_pk,
                &pq_sk,
                chain_id,
                "POST",
                "/token/transfer",
                br#"{"amount":5}"#,
                10,
                NOW,
            )
            .expect("ML-DSA signing failed"),
        );

        let verified = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            &headers,
            NOW,
            WINDOW,
            chain_id,
            true,
        )
        .expect("hybrid PQ auth must pass under require_pq=true");
        let expected =
            NusaTxV1::address_from_hybrid_pubkeys(&ed.verifying_key().to_bytes(), pq_pk.as_bytes());
        assert_eq!(verified.address, expected);
        assert_eq!(verified.nonce, 10);
        let mut legacy_pq = headers.clone();
        let value = legacy_pq.remove(HEADER_PQ_PUBKEY).unwrap();
        legacy_pq.insert("x-nusa-pq-pubkey".into(), value);
        assert!(verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            &legacy_pq,
            NOW,
            WINDOW,
            chain_id,
            false
        )
        .is_err());

        // Legacy Ed25519-only request must be rejected when require_pq=true.
        let legacy_headers = headers_map(sign_request_with_chain_id(
            &ed,
            chain_id,
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            11,
            NOW,
        ));
        let err = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            &legacy_headers,
            NOW,
            WINDOW,
            chain_id,
            true,
        )
        .unwrap_err();
        assert_eq!(err.status, 401);
        assert!(err.message.contains("PQ signature required"));

        // Swapping PQ pubkey fails address/key binding (403).
        let (other_pq_pk, _) = ml_dsa_44::keypair().expect("secure ML-DSA key generation");
        let mut swapped = headers.clone();
        swapped.insert(
            HEADER_PQ_PUBKEY.to_string(),
            format!("0x{}", hex::encode(other_pq_pk.as_bytes())),
        );
        let err_swap = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            &swapped,
            NOW,
            WINDOW,
            chain_id,
            true,
        )
        .unwrap_err();
        assert_eq!(err_swap.status, 403);

        // Tampering PQ signature fails (401).
        let mut tampered_sig = headers.clone();
        let mut bad_sig = decode_hex(&tampered_sig[HEADER_PQ_SIGNATURE]).unwrap();
        bad_sig[0] ^= 0xff;
        tampered_sig.insert(
            HEADER_PQ_SIGNATURE.to_string(),
            format!("0x{}", hex::encode(bad_sig)),
        );
        let err_sig = verify_signed_request_with_options(
            "POST",
            "/token/transfer",
            br#"{"amount":5}"#,
            &tampered_sig,
            NOW,
            WINDOW,
            chain_id,
            true,
        )
        .unwrap_err();
        assert_eq!(err_sig.status, 401);
    }

    #[test]
    fn bridge_claim_message_binds_chain_id() {
        let msg_a = bridge_claim_message_with_chain_id(
            1,
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
        );
        let msg_b = bridge_claim_message_with_chain_id(
            2,
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
        );
        assert_ne!(msg_a, msg_b);

        let a = claim_sig(11, &msg_b);
        let a_signer = a.signer.clone();
        let allowed = |addr: &str| addr == a_signer;
        // Signature created for chain_id=2 fails verification under active chain_id.
        assert!(verify_bridge_claim_with(
            "mint",
            "tx-1",
            "claim-1",
            "nusa1dest",
            "",
            500,
            "Ethereum",
            &[a],
            1,
            &allowed,
        )
        .is_err());
    }

    #[test]
    fn batch25_operator_not_auto_oracle_in_production() {
        let op = vec!["nusa1operator".to_string()];
        // Production + empty ORACLE_ADDRESSES: nobody is an oracle.
        assert!(resolve_oracle_addresses(vec![], op.clone(), true).is_empty());
        // Dev fallback retained.
        assert_eq!(resolve_oracle_addresses(vec![], op.clone(), false), op);
        // Explicit oracle set wins in both modes.
        let ora = vec!["nusa1ora".to_string()];
        assert_eq!(resolve_oracle_addresses(ora.clone(), op.clone(), true), ora);
        assert_eq!(resolve_oracle_addresses(ora.clone(), op, false), ora);
        // Lending pause is operator-only, signer-bound.
        assert_eq!(required_role("/lending/pause"), Some(Role::Operator));
        assert_eq!(required_role("/lending/unpause"), Some(Role::Operator));
        let body = serde_json::json!({"operator": "nusa1operator"});
        assert_eq!(
            actor_for_path("/lending/pause", &body).as_deref(),
            Some("nusa1operator")
        );
        // GameFi mint binds the paying caller, not the recipient.
        let body = serde_json::json!({"caller": "nusa1dev", "owner": "nusa1player"});
        assert_eq!(
            actor_for_path("/gamefi/nft/mint", &body).as_deref(),
            Some("nusa1dev")
        );
    }

    #[test]
    fn batch66_vesting_multisig_fail_closed_and_threshold() {
        let addr = |seed: u8| NusaTxV1::address_from_pubkey(&key(seed).verifying_key().to_bytes());
        let signers = [addr(21), addr(22), addr(23)];
        let founder = addr(24);
        let get = |k: &str| match k {
            "NUSA_DEV_FUND_MULTISIG_SIGNERS" => Some(signers.join(",")),
            "NUSA_FOUNDER_MULTISIG_SIGNERS" => Some(signers.join(",")),
            "NUSA_COMMUNITY_MULTISIG_SIGNERS" => Some(signers.join(",")),
            "NUSA_FOUNDER_ADDRESS" => Some(founder.clone()),
            _ => None,
        };
        // Production: fully configured 3-of-3 (default threshold) passes;
        // unconfigured fails closed; threshold floor 2 in production.
        assert!(validate_vesting_multisig_config(&get, true).is_ok());
        assert!(validate_vesting_multisig_config(&|_| None, true).is_err());
        assert!(validate_vesting_multisig_config(&|_| None, false).is_ok());
        assert_eq!(resolve_vesting_threshold(Some("1"), true), 2);
        assert_eq!(resolve_vesting_threshold(None, true), 3);
        assert_eq!(resolve_vesting_threshold(Some("1"), false), 1);

        let cfg = resolve_vesting_multisig("dev", &get, true).unwrap();
        let recipient = addr(25);
        let msg = vesting_release_message("dev", "rel-1", &recipient, 1000);
        let sigs = vec![
            claim_sig(21, &msg),
            claim_sig(22, &msg),
            claim_sig(23, &msg),
        ];
        assert_eq!(
            verify_vesting_release("dev", "rel-1", &recipient, 1000, &sigs, &cfg)
                .unwrap()
                .len(),
            3
        );
        // Below threshold, outsider, and amount-tampered all reject.
        assert!(
            verify_vesting_release("dev", "rel-1", &recipient, 1000, &sigs[..2], &cfg).is_err()
        );
        let outsider = claim_sig(26, &msg);
        assert!(verify_vesting_release(
            "dev",
            "rel-1",
            &recipient,
            1000,
            &[sigs[0].clone(), sigs[1].clone(), outsider],
            &cfg,
        )
        .is_err());
        assert!(verify_vesting_release("dev", "rel-1", &recipient, 2000, &sigs, &cfg).is_err());
        // Unconfigured bucket can never release.
        let empty = VestingMultisigConfig {
            signers: vec![],
            threshold: 3,
            founder_address: None,
        };
        assert!(verify_vesting_release("dev", "rel-1", &recipient, 1000, &sigs, &empty).is_err());
        // Founder bucket pays only the configured Founder address.
        let fcfg = resolve_vesting_multisig("founder", &get, true).unwrap();
        let fmsg = vesting_release_message("founder", "rel-2", &founder, 500);
        let fsigs = vec![
            claim_sig(21, &fmsg),
            claim_sig(22, &fmsg),
            claim_sig(23, &fmsg),
        ];
        assert!(verify_vesting_release("founder", "rel-2", &founder, 500, &fsigs, &fcfg).is_ok());
        assert!(
            verify_vesting_release("founder", "rel-2", &recipient, 500, &fsigs, &fcfg).is_err()
        );
        // Actor binding: submitter must sign the module op.
        let body = serde_json::json!({"submitter": "nusa1relay"});
        assert_eq!(
            actor_for_path("/vesting/release", &body).as_deref(),
            Some("nusa1relay")
        );
        assert!(is_protected_path("POST", "/vesting/release"));
    }
}
