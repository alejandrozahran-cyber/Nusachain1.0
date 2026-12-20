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
//! - **Oracle** (`ORACLE_ADDRESSES`, falling back to
//!   `OPERATOR_ADDRESSES` when unset/empty): may submit signed price
//!   observations to `POST /oracle/price`.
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

use crate::core::nusa_tx::NusaTxV1;

pub const HEADER_SIGNER: &str = "x-nusa-signer";
pub const HEADER_PUBKEY: &str = "x-nusa-pubkey";
pub const HEADER_NONCE: &str = "x-nusa-nonce";
pub const HEADER_TIMESTAMP: &str = "x-nusa-timestamp";
pub const HEADER_SIGNATURE: &str = "x-nusa-signature";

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

/// The exact bytes that get signed:
///
/// ```text
/// nusa-signed-request:v1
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
    let body_hash = hex::encode(Sha256::digest(body));
    format!(
        "nusa-signed-request:v1\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path,
        body_hash,
        nonce,
        timestamp
    )
    .into_bytes()
}

/// Sign one request and return the `x-nusa-*` headers to send with it:
/// signer address, `0x`-hex pubkey, nonce, timestamp and the `0x`-hex
/// ed25519 signature over [`canonical_payload`] bytes directly.
pub fn sign_request(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: u64,
    timestamp: i64,
) -> Vec<(String, String)> {
    let pubkey = signing_key.verifying_key().to_bytes();
    let address = NusaTxV1::address_from_pubkey(&pubkey);
    let payload = canonical_payload(method, path, body, nonce, timestamp);
    let signature = signing_key.sign(&payload);
    vec![
        (HEADER_SIGNER.to_string(), address),
        (
            HEADER_PUBKEY.to_string(),
            format!("0x{}", hex::encode(pubkey)),
        ),
        (HEADER_NONCE.to_string(), nonce.to_string()),
        (HEADER_TIMESTAMP.to_string(), timestamp.to_string()),
        (
            HEADER_SIGNATURE.to_string(),
            format!("0x{}", hex::encode(signature.to_bytes())),
        ),
    ]
}

fn decode_hex(value: &str) -> Result<Vec<u8>, AuthError> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(stripped).map_err(|_| AuthError::unauthorized("invalid hex in auth header"))
}

/// Verify the `x-nusa-*` headers of one request.
///
/// `headers` keys must be lowercase. Checks, in order: all five headers
/// present (401), nonce/timestamp parse (401), timestamp within
/// `now ± window_secs` (401), pubkey is 32 bytes / signature is 64 bytes /
/// hex is valid (401), the signer header equals the address derived from
/// the pubkey (403), and the ed25519 signature verifies strictly over
/// [`canonical_payload`] (401).
///
/// Does NOT check nonce replay or the actor field — see module docs.
pub fn verify_signed_request(
    method: &str,
    path: &str,
    body: &[u8],
    headers: &HashMap<String, String>,
    now: i64,
    window_secs: i64,
) -> Result<VerifiedSigner, AuthError> {
    let get = |name: &str| -> Result<&str, AuthError> {
        headers
            .get(name)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| AuthError::unauthorized(format!("missing header: {name}")))
    };

    let signer = get(HEADER_SIGNER)?;
    let pubkey_hex = get(HEADER_PUBKEY)?;
    let nonce_raw = get(HEADER_NONCE)?;
    let timestamp_raw = get(HEADER_TIMESTAMP)?;
    let signature_hex = get(HEADER_SIGNATURE)?;

    let nonce: u64 = nonce_raw
        .parse()
        .map_err(|_| AuthError::unauthorized("invalid nonce"))?;
    let timestamp: i64 = timestamp_raw
        .parse()
        .map_err(|_| AuthError::unauthorized("invalid timestamp"))?;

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

    let derived_address = NusaTxV1::address_from_pubkey(&pubkey);
    if derived_address != signer {
        return Err(AuthError::forbidden("signer address does not match pubkey"));
    }

    let verifying_key =
        VerifyingKey::from_bytes(&pubkey).map_err(|_| AuthError::unauthorized("invalid pubkey"))?;
    let signature = Signature::from_bytes(&signature_array);
    let payload = canonical_payload(method, path, body, nonce, timestamp);
    verifying_key
        .verify_strict(&payload, &signature)
        .map_err(|_| AuthError::unauthorized("invalid signature"))?;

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

    let field = match p {
        "token/transfer" | "nft/transfer" | "rollups/transaction/submit" => "from",
        "nft/mint" | "gamefi/nft/mint" => "owner",
        "marketplace/mint" | "token/create" => "creator",
        "marketplace/list" | "marketplace/auction/create" | "gamefi/marketplace/list" => "seller",
        "marketplace/buy" | "gamefi/marketplace/buy" => "buyer",
        "marketplace/auction/bid" => "bidder",
        "dex/liquidity/add" | "dex/liquidity/remove" => "provider",
        "dex/swap" => "trader",
        "lending/supply"
        | "lending/borrow"
        | "lending/collateral/deposit"
        | "lending/repay"
        | "lending/flashloan"
        | "stablecoin/mint"
        | "stablecoin/burn" => "user",
        "lending/liquidate" => "liquidator",
        "bridge/lock" => "from_address",
        // Phase 5: bridge mint/unlock are operator actions; the
        // operator named in the body must be the signer (and, checked
        // separately, a member of OPERATOR_ADDRESSES). The recipient
        // no longer signs.
        "bridge/mint" | "bridge/burn" => "operator",
        // Phase 5 oracle + validator staking (core workstream owns
        // the validator handlers; binding lives here).
        "oracle/price" => "oracle",
        "validator/stake" | "validator/unstake" => "validator",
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
        "rollups/deploy" => "operator",
        // Phase 5 operator endpoints: signer must be the named
        // operator (membership checked separately). rewards/fund
        // additionally requires funder == operator in the handler,
        // so an operator can only debit itself.
        "gamefi/rewards/fund"
        | "gamefi/player/reward"
        | "gamefi/tournament/complete"
        | "stablecoin/pause"
        | "stablecoin/unpause"
        | "stablecoin/rebalance" => "operator",
        // Escrow -> player payout; player signature stops third-party
        // triggering but is not operator auth (see fn docs).
        "gamefi/tournament/join"
        | "gamefi/guild/join"
        | "gamefi/staking/stake"
        | "gamefi/lootbox/open"
        | "gamefi/lootbox/claim" => "player_address",
        "gamefi/guild/create" => "leader",
        "gamefi/game/launch" => "developer",
        // Everything else (token/create, dex/pool/create,
        // lending/pool/create, stablecoin/rebalance|pause|unpause,
        // rollups/batch/*, rollups/proof/*, tournament/create|complete,
        // staking/create, lootbox/create, nft/upgrade,
        // marketplace/auction/end/{id}, wasm/contract/privacy/zkvm
        // deploys and calls, ...): any valid signer, no specific actor.
        _ => return None,
    };
    body_field(body_json, field)
}

/// Whether a request must carry a valid signed-request signature.
///
/// True only for `POST` to the mutating module prefixes. Read-only
/// exceptions inside those prefixes (`bridge/fee/estimate`,
/// `privacy/tx/verify`, `privacy/contract/state/read`, `zkvm/verify`)
/// are not protected. `GET` is never protected, and neither are the
/// JSON-RPC root (`/`), health/metrics, or
/// `/v1/control/produce_block` — the latter is internal control gated
/// separately by API key, not by user signatures.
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
        | "privacy/tx/verify"
        | "privacy/contract/state/read"
        | "zkvm/verify" => return false,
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
        "privacy/",
        "zkvm/",
        "oracle/",
        "validator/",
        "shielded/",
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

/// `OPERATOR_ADDRESSES` — the operator role set (empty = fail closed).
pub fn operator_addresses() -> Vec<String> {
    env_address_list("OPERATOR_ADDRESSES")
}

/// `ORACLE_ADDRESSES`, falling back to `OPERATOR_ADDRESSES` when the
/// oracle list is unset or empty.
pub fn oracle_addresses() -> Vec<String> {
    let oracle = env_address_list("ORACLE_ADDRESSES");
    if oracle.is_empty() {
        operator_addresses()
    } else {
        oracle
    }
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
        | "gamefi/player/reward"
        | "gamefi/rewards/fund"
        | "gamefi/tournament/complete"
        | "stablecoin/pause"
        | "stablecoin/unpause"
        | "stablecoin/rebalance"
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
        None => Err(
            "403: operator field required (signer must be in OPERATOR_ADDRESSES)".to_string(),
        ),
    }
}

/// Handler-side oracle check on the body's `oracle` field.
pub fn require_oracle(oracle: Option<&str>) -> Result<String, String> {
    match oracle.map(str::trim).filter(|s| !s.is_empty()) {
        Some(addr) if is_oracle(addr) => Ok(addr.to_string()),
        Some(addr) => Err(format!(
            "403: {} is not an oracle (ORACLE_ADDRESSES/OPERATOR_ADDRESSES)",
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
/// nusa-bridge-claim:v1:{claim_id}:{recipient}:{amount}:{source_chain}
/// ```
///
/// `amount` is the decimal base-unit amount, `recipient` the
/// destination address string, `source_chain` the chain the assets
/// came from (e.g. `Ethereum`). Binding claim id + recipient + amount
/// + source chain prevents replaying a signature set for a different
/// payout; the bridge additionally persists processed claim ids.
pub fn bridge_claim_message(
    claim_id: &str,
    recipient: &str,
    amount: u128,
    source_chain: &str,
) -> String {
    format!(
        "nusa-bridge-claim:v1:{}:{}:{}:{}",
        claim_id, recipient, amount, source_chain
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
    claim_id: &str,
    recipient: &str,
    amount: u128,
    source_chain: &str,
    signatures: &[ClaimSignature],
    threshold: usize,
) -> Result<Vec<String>, String> {
    verify_bridge_claim_with(
        claim_id,
        recipient,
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
    claim_id: &str,
    recipient: &str,
    amount: u128,
    source_chain: &str,
    signatures: &[ClaimSignature],
    threshold: usize,
    allowed: &dyn Fn(&str) -> bool,
) -> Result<Vec<String>, String> {
    let threshold = threshold.max(1);
    let message = bridge_claim_message(claim_id, recipient, amount, source_chain);
    let mut signers: Vec<String> = Vec::new();
    for entry in signatures {
        let signer = entry.signer.trim();
        if signers.iter().any(|s| s == signer) {
            return Err(format!("duplicate bridge claim signer {}", signer));
        }
        if !allowed(signer) {
            return Err(format!(
                "403: bridge claim signer {} is not an operator/validator",
                signer
            ));
        }
        let pubkey_bytes = decode_hex(&entry.pubkey)
            .map_err(|_| format!("bridge claim signer {}: invalid pubkey hex", signer))?;
        let pubkey: [u8; 32] = pubkey_bytes
            .try_into()
            .map_err(|_| format!("bridge claim signer {}: pubkey must be 32 bytes", signer))?;
        if NusaTxV1::address_from_pubkey(&pubkey) != signer {
            return Err(format!(
                "bridge claim signer {} does not match pubkey",
                signer
            ));
        }
        let signature_bytes = decode_hex(&entry.signature)
            .map_err(|_| format!("bridge claim signer {}: invalid signature hex", signer))?;
        let signature_array: [u8; 64] = signature_bytes.try_into().map_err(|_| {
            format!("bridge claim signer {}: signature must be 64 bytes", signer)
        })?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey)
            .map_err(|_| format!("bridge claim signer {}: invalid pubkey", signer))?;
        verifying_key
            .verify_strict(message.as_bytes(), &Signature::from_bytes(&signature_array))
            .map_err(|_| format!("bridge claim signer {}: invalid signature", signer))?;
        signers.push(signer.to_string());
    }
    if signers.len() < threshold {
        return Err(format!(
            "bridge claim needs at least {} distinct operator/validator signatures, got {}",
            threshold,
            signers.len()
        ));
    }
    Ok(signers)
}

/// `BRIDGE_THRESHOLD` env (default 2, minimum 1). Identical on every
/// validator, like the role lists.
pub fn bridge_threshold() -> usize {
    std::env::var("BRIDGE_THRESHOLD")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(2)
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
            "nusa-signed-request:v1\nPOST\n/dex/swap\n{}\n9\n123",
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
            ("/nft/mint", json!({"owner": "nusa1b"}), Some("nusa1b")),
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
            "/token/create",
            "/nft/mint",
            "/marketplace/buy",
            "/dex/swap",
            "/lending/borrow",
            "/stablecoin/pause",
            "/bridge/lock",
            "/governance/vote",
            "/rollups/batch/create",
            "/gamefi/player/register",
            "/wasm/deploy",
            "/v1/wasm/execute",
            "/v1/contract/call",
            "/privacy/tx/create",
            "/zkvm/execute",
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
            "/privacy/tx/verify",
            "/privacy/contract/state/read",
            "/zkvm/verify",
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
        let msg = bridge_claim_message("claim-1", "nusa1dest", 500, "Ethereum");
        assert_eq!(msg, "nusa-bridge-claim:v1:claim-1:nusa1dest:500:Ethereum");
        let a = claim_sig(11, &msg);
        let b = claim_sig(12, &msg);
        let allowed = |addr: &str| addr == a.signer || addr == b.signer;

        // Two distinct allowed signers reach threshold 2.
        let signers = verify_bridge_claim_with(
            "claim-1", "nusa1dest", 500, "Ethereum",
            &[a.clone(), b.clone()], 2, &allowed,
        )
        .unwrap();
        assert_eq!(signers.len(), 2);

        // Single operator is rejected at threshold 2.
        assert!(verify_bridge_claim_with(
            "claim-1", "nusa1dest", 500, "Ethereum", &[a.clone()], 2, &allowed,
        )
        .is_err());
        // Duplicate signer does not count twice.
        assert!(verify_bridge_claim_with(
            "claim-1", "nusa1dest", 500, "Ethereum",
            &[a.clone(), a.clone()], 2, &allowed,
        )
        .is_err());
        // Signer outside the set is rejected even with a valid sig.
        let outsider = claim_sig(13, &msg);
        assert!(verify_bridge_claim_with(
            "claim-1", "nusa1dest", 500, "Ethereum",
            &[a.clone(), outsider], 2, &allowed,
        )
        .is_err());
        // Signature over a different amount does not verify.
        assert!(verify_bridge_claim_with(
            "claim-1", "nusa1dest", 501, "Ethereum",
            &[a.clone(), b.clone()], 2, &allowed,
        )
        .is_err());
        // Pubkey/signer mismatch is rejected.
        let mut forged = b.clone();
        forged.signer = a.signer.clone();
        assert!(verify_bridge_claim_with(
            "claim-1", "nusa1dest", 500, "Ethereum",
            &[forged], 1, &allowed,
        )
        .is_err());
    }
}
