// ZRAX Cross-Chain Bridge RPC Wrapper
// REST API for universal bridge supporting 6+ chains
//
// Phase 2 (persistence + real balance effects):
// - All amounts are native ZRAX base units (1 ZRAX = 1_000_000_000_000 units).
// - `lock_assets` debits the user into the bridge escrow account
//   (`system:bridge:locked`); `burn_and_unlock` credits escrow -> user,
//   capped by the locked bookkeeping for that tx. Both validate first,
//   transfer second, mutate bookkeeping last, so a failed transfer leaves
//   bridge state unchanged.
// - `mint_wrapped` credits a real wrapped-native balance: WZRAX
//   (12 decimals, like native ZRAX) held in the shared TokenRegistry.
//   The full WZRAX supply cap sits in the bridge reserve
//   (`system:bridge:reserve:WZRAX`); mint moves reserve -> recipient
//   and `burn_and_unlock` moves holder -> reserve before unlocking
//   native, so outstanding WZRAX (cap - reserve balance) must always
//   equal the locked backing of minted transactions. That invariant
//   is checked before and after every mint/burn and fails closed
//   (e.g. a counterfeit front-run WZRAX token, or a pre-fix
//   bookkeeping-only mint restored from an old snapshot, cannot be
//   burned/unlocked until the wrapped balance really exists).
//   Phase 5 makes mint/unlock threshold-authorized: the operator
//   submitting the request must be in `OPERATOR_ADDRESSES` (body
//   `operator`, bound to the signer), AND the body must carry at
//   least `BRIDGE_THRESHOLD` (default 2) distinct Ed25519
//   co-signatures from operators/validators over the canonical claim
//   `nusa-bridge-claim:v3 (chain/action/tx/claim/recipient/from/amount/source, length-prefixed)`
//   (see `core::auth::bridge_claim_message`). A single operator
//   cannot mint/unlock alone. Processed `claim_id`s are persisted in
//   the bridge snapshot; replaying a claim is rejected. This proves
//   threshold authorization by this chain's operator/validator set —
//   it does NOT verify a lock/burn on the source chain by itself.
//
// Phase 6 light client (test external chain format): when a trusted
// checkpoint is configured (env below, or `with_checkpoint`), mint
// additionally requires a `light_client` proof bundle: a header
// chain continuous from the checkpoint (height/prev_hash linkage,
// each header carrying >= threshold signatures from checkpoint
// validators) plus a Merkle inclusion proof of the lock event
// against the event header's `events_root`. Operator say-so /
// threshold claim signatures alone are then NOT sufficient. When no
// checkpoint is configured the phase 5 threshold-only path remains
// (dev/legacy); `BRIDGE_REQUIRE_LIGHT_CLIENT=1` without a complete
// checkpoint fails closed. This is NOT a real Ethereum light
// client: the external chain is a documented test format (Ed25519
// validator set, sha256 Merkle tree); a production Ethereum client
// would need sync-committee BLS verification, SSZ, etc.
//
// External formats (canonical strings, sha256 hex with 0x prefix):
// - header hash: sha256("nusa-ext-header:v1\n{chain_id}\n{height}\n
//   {prev_hash}\n{events_root}\n{timestamp}")
// - validator signature: Ed25519 over
//   "nusa-ext-header-sig:v1:{chain_id}:{header_hash}"
// - lock event leaf: sha256("nusa-ext-leaf:v1\n" +
//   "nusa-ext-lock:v1:{chain_id}:{event_id}:{recipient}:{amount}:{source_chain}")
// - Merkle node: sha256("nusa-ext-node:v1\n{left_hex}\n{right_hex}");
//   unpaired nodes are promoted unchanged; empty tree root is
//   sha256("nusa-ext-empty:v1"). Proof steps: {"hash":"0x..",
//   "side":"left"|"right"} = sibling position.
// Env (identical on all validators): BRIDGE_EXTERNAL_CHAIN_ID,
// BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT, BRIDGE_EXTERNAL_CHECKPOINT_HASH,
// BRIDGE_EXTERNAL_VALIDATORS (comma-separated 0x Ed25519 pubkeys),
// BRIDGE_EXTERNAL_THRESHOLD (default 2), BRIDGE_REQUIRE_LIGHT_CLIENT.
//
// Phase 7 EVM light-client commitments + verified assets:
// - `ExternalHeader` may carry `state_root` + `receipts_root` (both or
//   neither). Such headers hash under the domain-separated
//   `nusa-ext-header:v2` format so the committee signature binds both
//   roots; v1 headers are unchanged. This is a COMMITTEE-ATTESTED
//   header model: the authorized relayer committee signs the EVM
//   header commitments and the deposit-events Merkle root. Raw
//   Ethereum Merkle-Patricia (keccak/RLP) receipt proofs are NOT
//   verified on-chain; sync-committee BLS verification is out of scope.
// - `MAX_CHECKPOINT_AGE_BLOCKS` (env `BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS`)
//   bounds how far past the trusted checkpoint a proof may reach and
//   how many headers it may carry, so a stale checkpoint must be
//   rotated instead of being replayed forever.
// - Canonical wrapped assets USDC/USDT (6 decimals) and WETH (18) are
//   minted ONLY through `deposit_external` (operator + threshold
//   claim + light-client proof bound to the asset symbol). The claim
//   id is chain-qualified (`{external_chain_id}:{event_id}`), so an
//   event can never be replayed and equal event ids on different
//   chains never collide. Those symbols are reserved in
//   `TokenRegistry` so nobody can front-run a counterfeit token.
// - Outflow (native unlock + wrapped withdrawal) is capped per asset
//   per UTC day by `MAX_DAILY_BRIDGE_OUTFLOW` (whole tokens, default
//   1_000_000, scaled by each asset's decimals).
// - The calculated bridge fee is informational only; it is not charged.
// - Internal state can be persisted via `snapshot`/`restore` (versioned
//   JSON, `{"v":1,...}`; restore fully replaces current state). Escrow
//   balances themselves live in WorldState and persist with it.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::auth::{self, ClaimSignature};
use crate::core::WorldState;
use crate::rpc::token::{CreateTokenRequest, TokenRegistry, NATIVE_DECIMALS};

/// Native-balance escrow holding assets locked through the bridge.
pub const BRIDGE_ESCROW: &str = "system:bridge:locked";

/// Max blocks a light-client proof may reach past the trusted
/// checkpoint (also bounds the number of headers per proof).
pub const MAX_CHECKPOINT_AGE_BLOCKS: u64 = 1024;
/// Max Merkle inclusion proof depth accepted.
const MAX_MERKLE_PROOF_STEPS: usize = 64;
/// Default daily outflow cap in WHOLE tokens per asset.
pub const DEFAULT_MAX_DAILY_BRIDGE_OUTFLOW: u128 = 1_000_000;
/// Seconds per outflow accounting window (UTC day).
const OUTFLOW_WINDOW_SECS: u64 = 86_400;
/// Wrapped-asset supply cap in whole tokens (held by the reserve).
const WRAPPED_SUPPLY_CAP_WHOLE: u128 = 1_000_000_000;

/// A verified cross-chain asset with canonical decimals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalAsset {
    pub symbol: &'static str,
    pub name: &'static str,
    pub decimals: u8,
}

/// Registry of verified cross-chain assets.
pub const CANONICAL_ASSETS: [CanonicalAsset; 3] = [
    CanonicalAsset {
        symbol: "USDC",
        name: "USD Coin (bridged)",
        decimals: 6,
    },
    CanonicalAsset {
        symbol: "USDT",
        name: "Tether USD (bridged)",
        decimals: 6,
    },
    CanonicalAsset {
        symbol: "WETH",
        name: "Wrapped Ether (bridged)",
        decimals: 18,
    },
];

/// Look up a canonical asset by symbol (case-insensitive; also accepts
/// the `0xTOKEN_{SYMBOL}` token address form).
pub fn canonical_asset(symbol: &str) -> Option<&'static CanonicalAsset> {
    let s = symbol.trim();
    let s = s.strip_prefix("0xTOKEN_").unwrap_or(s);
    CANONICAL_ASSETS
        .iter()
        .find(|a| a.symbol.eq_ignore_ascii_case(s))
}

/// True when `symbol` is reserved for the bridge (front-run guard used
/// by `TokenRegistry::create_token`).
pub fn is_canonical_bridge_symbol(symbol: &str) -> bool {
    CANONICAL_ASSETS
        .iter()
        .any(|a| a.symbol.eq_ignore_ascii_case(symbol.trim()))
}

/// Reserve holder of a wrapped asset's supply (mint = reserve -> user,
/// withdraw = user -> reserve).
pub fn wrapped_reserve_account(symbol: &str) -> String {
    format!("system:bridge:reserve:{}", symbol)
}

/// Wrapped-native token symbol credited by `mint_wrapped` against
/// native ZRAX locked in `BRIDGE_ESCROW` (12 decimals, 1:1 base units).
pub const WRAPPED_NATIVE_SYMBOL: &str = "WZRAX";

/// WZRAX supply cap in base units (held by the reserve; outstanding
/// = cap - reserve balance).
fn wrapped_native_cap() -> u128 {
    WRAPPED_SUPPLY_CAP_WHOLE * 10u128.pow(NATIVE_DECIMALS as u32)
}

/// Whole-token daily outflow cap (`MAX_DAILY_BRIDGE_OUTFLOW`).
pub fn resolve_max_daily_bridge_outflow(raw: Option<&str>) -> u128 {
    raw.and_then(|v| v.trim().parse::<u128>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(WRAPPED_SUPPLY_CAP_WHOLE))
        .unwrap_or(DEFAULT_MAX_DAILY_BRIDGE_OUTFLOW)
}
pub fn max_daily_bridge_outflow_whole() -> u128 {
    resolve_max_daily_bridge_outflow(std::env::var("MAX_DAILY_BRIDGE_OUTFLOW").ok().as_deref())
}

/// System escrow accounts must never be usable as a user-side source or
/// destination, otherwise bookkeeping could be created against other
/// users' escrowed funds.
fn is_system_address(addr: &str) -> bool {
    addr.starts_with("system:")
}

// ===== Data Structures =====

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Chain {
    Ethereum,
    Bitcoin,
    Solana,
    Polygon,
    BSC,
    Avalanche,
    ZRAX,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BridgeStatus {
    Pending,
    Locked,
    Validated,
    Minted,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeTransaction {
    pub id: String,
    pub from_chain: Chain,
    pub to_chain: Chain,
    pub from_address: String,
    pub to_address: String,
    pub amount: String,
    pub token: String,
    pub status: BridgeStatus,
    pub timestamp: u64,
    pub fee: String,
    pub validators: Vec<String>,
}

// ===== Request/Response Types =====

#[derive(Debug, Deserialize)]
pub struct LockAssetsRequest {
    pub tx_id: String,
    pub from_chain: Chain,
    pub from_address: String,
    pub to_chain: Chain,
    pub to_address: String,
    pub amount: String,
    pub token: String,
}

/// One claim co-signature entry. Legacy plain-string entries still
/// parse but are always rejected (unverifiable).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ClaimSignatureInput {
    Signed(ClaimSignature),
    Legacy(String),
}

// ===== Phase 6 light client (test external chain) =====

/// One external validator signature over a header hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSignature {
    /// Ed25519 public key, `0x` hex (32 bytes); must be in the
    /// checkpoint validator set.
    pub pubkey: String,
    /// Ed25519 signature, `0x` hex (64 bytes).
    pub signature: String,
}

/// External chain header (test format, see module doc).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalHeader {
    pub height: u64,
    pub prev_hash: String,
    pub events_root: String,
    pub timestamp: i64,
    /// EVM state root commitment (`0x` + 32 bytes hex). Must be set
    /// together with `receipts_root`; selects the v2 header hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root: Option<String>,
    /// EVM receipts root commitment (`0x` + 32 bytes hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipts_root: Option<String>,
    #[serde(default)]
    pub signatures: Vec<ExternalSignature>,
}

/// A lock event on the external chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalLockEvent {
    pub event_id: String,
    pub recipient: String,
    /// Base-unit amount as decimal string.
    pub amount: String,
    pub source_chain: String,
    /// Cross-chain asset symbol (USDC/USDT/WETH). `None` = native
    /// ZRAX lock event (legacy v1 leaf format).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
}

/// One Merkle proof step; `side` is the sibling's position.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleStep {
    pub hash: String,
    pub side: String, // "left" | "right"
}

/// Light-client proof bundle carried by `MintWrappedRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightClientProof {
    /// Headers continuous from the trusted checkpoint, in height
    /// order. The first header is either the checkpoint header
    /// itself (height/hash == checkpoint) or its child
    /// (height = checkpoint+1, prev_hash = checkpoint hash).
    pub headers: Vec<ExternalHeader>,
    pub event: ExternalLockEvent,
    #[serde(default)]
    pub merkle_proof: Vec<MerkleStep>,
    /// Height of the header whose events_root commits the event.
    /// Defaults to the last header.
    #[serde(default)]
    pub event_height: Option<u64>,
}

/// Trusted external checkpoint (env-configured, see module doc).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCheckpoint {
    pub chain_id: String,
    pub height: u64,
    pub hash: String,
    /// Validator Ed25519 pubkeys, `0x` hex.
    pub validators: Vec<String>,
    pub threshold: usize,
    /// Max blocks a proof may reach past this checkpoint (0 = default
    /// `MAX_CHECKPOINT_AGE_BLOCKS`).
    #[serde(default)]
    pub max_age_blocks: u64,
    /// Require every header to carry EVM `state_root`/`receipts_root`.
    #[serde(default)]
    pub require_evm_roots: bool,
}

fn sha256_hex(material: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("0x{}", hex::encode(Sha256::digest(material.as_bytes())))
}

/// Canonical external header hash (module doc). Headers without EVM
/// roots use the original v1 format; headers with both roots use the
/// domain-separated v2 format binding `state_root` and `receipts_root`.
pub fn external_header_hash(chain_id: &str, header: &ExternalHeader) -> String {
    match (&header.state_root, &header.receipts_root) {
        (Some(state_root), Some(receipts_root)) => sha256_hex(&format!(
            "nusa-ext-header:v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            chain_id,
            header.height,
            header.prev_hash,
            header.events_root,
            state_root,
            receipts_root,
            header.timestamp
        )),
        _ => sha256_hex(&format!(
            "nusa-ext-header:v1\n{}\n{}\n{}\n{}\n{}",
            chain_id, header.height, header.prev_hash, header.events_root, header.timestamp
        )),
    }
}

/// Canonical lock-event leaf hash (module doc). Asset-bearing events
/// use the v2 leaf so a proof for one asset can never be replayed as
/// another asset (or as a native ZRAX event).
pub fn external_event_leaf(chain_id: &str, event: &ExternalLockEvent) -> String {
    match &event.asset {
        Some(asset) => sha256_hex(&format!(
            "nusa-ext-leaf:v1\nnusa-ext-lock:v2:{}:{}:{}:{}:{}:{}",
            chain_id, event.event_id, event.recipient, event.amount, event.source_chain, asset
        )),
        None => sha256_hex(&format!(
            "nusa-ext-leaf:v1\nnusa-ext-lock:v1:{}:{}:{}:{}:{}",
            chain_id, event.event_id, event.recipient, event.amount, event.source_chain
        )),
    }
}

/// `0x` + 64 hex chars.
fn is_root_hex(v: &str) -> bool {
    v.len() == 66 && v.starts_with("0x") && v[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn merkle_node(left: &str, right: &str) -> String {
    sha256_hex(&format!("nusa-ext-node:v1\n{}\n{}", left, right))
}

/// Merkle root over lock events (promote-unpaired; empty tree root
/// is sha256 of the empty marker). Helper for building test chains.
pub fn external_events_root(chain_id: &str, events: &[ExternalLockEvent]) -> String {
    if events.is_empty() {
        return sha256_hex("nusa-ext-empty:v1");
    }
    let mut level: Vec<String> = events
        .iter()
        .map(|e| external_event_leaf(chain_id, e))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_node(&level[i], &level[i + 1]));
                i += 2;
            } else {
                next.push(level[i].clone());
                i += 1;
            }
        }
        level = next;
    }
    level[0].clone()
}

/// Merkle inclusion proof for `events[index]`. Helper for building
/// test chains / acceptance fixtures.
pub fn external_merkle_proof(
    chain_id: &str,
    events: &[ExternalLockEvent],
    index: usize,
) -> Result<Vec<MerkleStep>, String> {
    if index >= events.len() {
        return Err("merkle proof index out of range".to_string());
    }
    let mut level: Vec<String> = events
        .iter()
        .map(|e| external_event_leaf(chain_id, e))
        .collect();
    let mut idx = index;
    let mut proof = Vec::new();
    while level.len() > 1 {
        if idx % 2 == 1 {
            proof.push(MerkleStep {
                hash: level[idx - 1].clone(),
                side: "left".to_string(),
            });
        } else if idx + 1 < level.len() {
            proof.push(MerkleStep {
                hash: level[idx + 1].clone(),
                side: "right".to_string(),
            });
        }
        // else: unpaired, promoted — no proof step at this level.
        let mut next = Vec::new();
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_node(&level[i], &level[i + 1]));
                i += 2;
            } else {
                next.push(level[i].clone());
                i += 1;
            }
        }
        level = next;
        idx /= 2;
    }
    Ok(proof)
}

/// Verify a Merkle inclusion proof against an events root.
pub fn verify_merkle_proof(
    chain_id: &str,
    event: &ExternalLockEvent,
    proof: &[MerkleStep],
    events_root: &str,
) -> Result<(), String> {
    let mut current = external_event_leaf(chain_id, event);
    for step in proof {
        current = match step.side.as_str() {
            "left" => merkle_node(&step.hash, &current),
            "right" => merkle_node(&current, &step.hash),
            other => return Err(format!("invalid merkle step side {:?}", other)),
        };
    }
    if current != events_root {
        return Err(format!(
            "merkle inclusion proof does not reach events_root {} (got {})",
            events_root, current
        ));
    }
    Ok(())
}

/// Sign an external header with a validator key (test-chain helper).
pub fn sign_external_header(
    chain_id: &str,
    header: &ExternalHeader,
    signing_key: &ed25519_dalek::SigningKey,
) -> ExternalSignature {
    use ed25519_dalek::Signer;
    let hash = external_header_hash(chain_id, header);
    let message = format!("nusa-ext-header-sig:v1:{}:{}", chain_id, hash);
    ExternalSignature {
        pubkey: format!("0x{}", hex::encode(signing_key.verifying_key().to_bytes())),
        signature: format!(
            "0x{}",
            hex::encode(signing_key.sign(message.as_bytes()).to_bytes())
        ),
    }
}

/// Build a signed test external chain: headers for
/// `checkpoint_height+1 ..= checkpoint_height+events_per_header.len()`,
/// each committing its events and signed by every validator key.
/// Returns (checkpoint at `checkpoint_height` with hash
/// `checkpoint_hash`, headers). Acceptance/test helper.
pub fn build_test_external_chain(
    chain_id: &str,
    checkpoint_height: u64,
    checkpoint_hash: &str,
    validator_keys: &[ed25519_dalek::SigningKey],
    threshold: usize,
    events_per_header: &[Vec<ExternalLockEvent>],
    start_timestamp: i64,
) -> (ExternalCheckpoint, Vec<ExternalHeader>) {
    build_test_chain_inner(
        chain_id,
        checkpoint_height,
        checkpoint_hash,
        validator_keys,
        threshold,
        events_per_header,
        start_timestamp,
        false,
    )
}

/// Like [`build_test_external_chain`] but every header carries EVM
/// `state_root` / `receipts_root` commitments (v2 header hash) and the
/// checkpoint requires them. Acceptance/test helper.
#[allow(dead_code)]
pub fn build_test_evm_chain(
    chain_id: &str,
    checkpoint_height: u64,
    checkpoint_hash: &str,
    validator_keys: &[ed25519_dalek::SigningKey],
    threshold: usize,
    events_per_header: &[Vec<ExternalLockEvent>],
    start_timestamp: i64,
) -> (ExternalCheckpoint, Vec<ExternalHeader>) {
    build_test_chain_inner(
        chain_id,
        checkpoint_height,
        checkpoint_hash,
        validator_keys,
        threshold,
        events_per_header,
        start_timestamp,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_test_chain_inner(
    chain_id: &str,
    checkpoint_height: u64,
    checkpoint_hash: &str,
    validator_keys: &[ed25519_dalek::SigningKey],
    threshold: usize,
    events_per_header: &[Vec<ExternalLockEvent>],
    start_timestamp: i64,
    evm: bool,
) -> (ExternalCheckpoint, Vec<ExternalHeader>) {
    let checkpoint = ExternalCheckpoint {
        chain_id: chain_id.to_string(),
        height: checkpoint_height,
        hash: checkpoint_hash.to_string(),
        validators: validator_keys
            .iter()
            .map(|k| format!("0x{}", hex::encode(k.verifying_key().to_bytes())))
            .collect(),
        threshold,
        max_age_blocks: 0,
        require_evm_roots: evm,
    };
    let mut headers = Vec::new();
    let mut prev_hash = checkpoint_hash.to_string();
    for (i, events) in events_per_header.iter().enumerate() {
        let height = checkpoint_height + 1 + i as u64;
        let mut header = ExternalHeader {
            height,
            prev_hash: prev_hash.clone(),
            events_root: external_events_root(chain_id, events),
            timestamp: start_timestamp + i as i64,
            state_root: if evm {
                Some(sha256_hex(&format!(
                    "evm-state-root:{}:{}",
                    chain_id, height
                )))
            } else {
                None
            },
            receipts_root: if evm {
                Some(sha256_hex(&format!(
                    "evm-receipts-root:{}:{}",
                    chain_id, height
                )))
            } else {
                None
            },
            signatures: Vec::new(),
        };
        header.signatures = validator_keys
            .iter()
            .map(|k| sign_external_header(chain_id, &header, k))
            .collect();
        prev_hash = external_header_hash(chain_id, &header);
        headers.push(header);
    }
    (checkpoint, headers)
}

impl ExternalCheckpoint {
    /// Checkpoint from env (module doc). `Ok(None)` = not configured
    /// and not required (legacy threshold-only mint). Partial config
    /// or `BRIDGE_REQUIRE_LIGHT_CLIENT=1` without full config errors.
    pub fn from_env() -> Result<Option<Self>, String> {
        // Invalid Unicode must never be interpreted as an unset security
        // policy or as a missing checkpoint. Read only these named settings.
        let mut settings = HashMap::new();
        for name in [
            "BRIDGE_REQUIRE_LIGHT_CLIENT",
            "BRIDGE_EXTERNAL_CHAIN_ID",
            "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT",
            "BRIDGE_EXTERNAL_CHECKPOINT_HASH",
            "BRIDGE_EXTERNAL_VALIDATORS",
            "BRIDGE_EXTERNAL_THRESHOLD",
            "BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS",
            "BRIDGE_EXTERNAL_EVM",
        ] {
            match std::env::var(name) {
                Ok(value) => {
                    settings.insert(name, value);
                }
                Err(std::env::VarError::NotPresent) => (),
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(format!("{name} is not valid Unicode"))
                }
            }
        }
        Self::from_lookup(|k| settings.get(k).cloned())
    }

    /// Share the exact environment parsing with disposable configuration tests.
    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        // Preserve the documented 1/0 policy (and explicit false
        // spelling), but never turn a previously unrecognized value into
        // an enabled policy or silently downgrade an apparent true intent.
        let flag = |name: &str| -> Result<bool, String> {
            match get(name).as_deref() {
                None | Some("0") => Ok(false),
                Some("1") => Ok(true),
                Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
                _ => Err(format!("{name} must be 0 or 1 (false also disables)")),
            }
        };
        let required = flag("BRIDGE_REQUIRE_LIGHT_CLIENT")?;
        let require_evm_roots = flag("BRIDGE_EXTERNAL_EVM")?;
        let threshold = match get("BRIDGE_EXTERNAL_THRESHOLD") {
            None => 2,
            Some(value) => value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=128).contains(n))
                .ok_or("BRIDGE_EXTERNAL_THRESHOLD must be an integer in 1..=128")?,
        };
        // Zero is the existing explicit default-age sentinel. Preserve it;
        // reject malformed/over-limit values rather than silently clamping.
        let max_age_blocks =
            match get("BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS") {
                None => MAX_CHECKPOINT_AGE_BLOCKS,
                Some(value) => match value.parse::<u64>() {
                    Ok(0) => MAX_CHECKPOINT_AGE_BLOCKS,
                    Ok(n) if n <= MAX_CHECKPOINT_AGE_BLOCKS => n,
                    _ => return Err(format!(
                        "BRIDGE_MAX_CHECKPOINT_AGE_BLOCKS must be 0..={MAX_CHECKPOINT_AGE_BLOCKS}"
                    )),
                },
            };
        let chain_id = get("BRIDGE_EXTERNAL_CHAIN_ID");
        let height = get("BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT");
        let hash = get("BRIDGE_EXTERNAL_CHECKPOINT_HASH");
        let validators = get("BRIDGE_EXTERNAL_VALIDATORS");
        if chain_id.is_none() && height.is_none() && hash.is_none() && validators.is_none() {
            if required || require_evm_roots {
                let name = if required {
                    "BRIDGE_REQUIRE_LIGHT_CLIENT"
                } else {
                    "BRIDGE_EXTERNAL_EVM"
                };
                return Err(format!(
                    "{name}=1 but no BRIDGE_EXTERNAL_* checkpoint configured"
                ));
            }
            return Ok(None);
        }
        let (chain_id, height, hash, validators) = match (chain_id, height, hash, validators) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => {
                return Err(
                    "incomplete BRIDGE_EXTERNAL_* checkpoint config (need CHAIN_ID,                      CHECKPOINT_HEIGHT, CHECKPOINT_HASH, VALIDATORS)"
                        .to_string(),
                )
            }
        };
        if !is_root_hex(&hash) {
            return Err("BRIDGE_EXTERNAL_CHECKPOINT_HASH must be 0x plus 64 hex digits".into());
        }
        let checkpoint = ExternalCheckpoint {
            chain_id,
            height: height
                .parse()
                .map_err(|_| "BRIDGE_EXTERNAL_CHECKPOINT_HEIGHT is not a number".to_string())?,
            hash,
            validators: validators
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect(),
            threshold,
            max_age_blocks,
            require_evm_roots,
        };
        checkpoint.committee_keys()?;
        Ok(Some(checkpoint))
    }

    /// A committee threshold counts cryptographic identities, never text
    /// aliases. Reject malformed keys and duplicate decoded public keys even
    /// when distinct spellings appear in an operator's configured list.
    /// Keep exact configured text membership for existing valid proofs.
    fn committee_keys(&self) -> Result<HashMap<&str, [u8; 32]>, String> {
        if self.threshold == 0 || self.threshold > self.validators.len() {
            return Err("external checkpoint threshold exceeds its committee or is zero".into());
        }
        let mut identities = HashSet::with_capacity(self.validators.len());
        let mut keys = HashMap::with_capacity(self.validators.len());
        for value in &self.validators {
            let bytes: [u8; 32] = hex::decode(value.strip_prefix("0x").unwrap_or(value))
                .map_err(|_| "external validator pubkey is not hex")?
                .try_into()
                .map_err(|_| "external validator pubkey must be 32 bytes")?;
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|_| "invalid external validator pubkey")?;
            // Dalek may decompress alternate encodings of the same point.
            // Require canonical compressed Edwards bytes and reject weak keys
            // up front (strict signature verification already rejects weak keys).
            if verifying.to_edwards().compress().to_bytes() != bytes {
                return Err("noncanonical external validator public key".into());
            }
            if verifying.is_weak() {
                return Err("weak external validator public key".into());
            }
            if !identities.insert(bytes) {
                return Err("duplicate external validator public key identity".into());
            }
            keys.insert(value.as_str(), bytes);
        }
        Ok(keys)
    }

    /// Effective max proof span past the checkpoint, in blocks.
    fn effective_max_age(&self) -> u64 {
        if self.max_age_blocks == 0 {
            MAX_CHECKPOINT_AGE_BLOCKS
        } else {
            self.max_age_blocks
        }
    }

    /// Verify a proof bundle against this checkpoint: header-chain
    /// continuity from the checkpoint, threshold validator
    /// signatures per header, and Merkle inclusion of the event in
    /// the event header. Returns the event header height. EVM header
    /// roots are required iff the checkpoint is configured with
    /// `require_evm_roots`.
    pub fn verify_proof(&self, proof: &LightClientProof) -> Result<u64, String> {
        self.verify_proof_with(proof, self.require_evm_roots)
    }

    /// [`Self::verify_proof`] with an explicit EVM-roots requirement
    /// (cross-chain asset deposits always require them).
    pub fn verify_proof_with(
        &self,
        proof: &LightClientProof,
        require_evm_roots: bool,
    ) -> Result<u64, String> {
        use ed25519_dalek::{Signature, VerifyingKey};
        if proof.headers.is_empty() {
            return Err("light client proof has no headers".to_string());
        }
        // Explicitly constructed checkpoints must satisfy the same invariant
        // as environment-derived checkpoints; do not trust a caller's count.
        let committee = self.committee_keys()?;
        // Bound proof size/age before any signature work (DoS + stale
        // checkpoint guard).
        let max_age = self.effective_max_age();
        if proof.headers.len() as u64 > max_age.saturating_add(1) {
            return Err(format!(
                "light client proof carries {} headers, MAX_CHECKPOINT_AGE_BLOCKS is {}",
                proof.headers.len(),
                max_age
            ));
        }
        if proof.merkle_proof.len() > MAX_MERKLE_PROOF_STEPS {
            return Err(format!(
                "merkle proof has {} steps, max is {}",
                proof.merkle_proof.len(),
                MAX_MERKLE_PROOF_STEPS
            ));
        }
        let last_height = proof
            .headers
            .last()
            .map(|h| h.height)
            .unwrap_or(self.height);
        if last_height.saturating_sub(self.height) > max_age {
            return Err(format!(
                "checkpoint too old: proof reaches height {} but checkpoint {} is more than \
                 MAX_CHECKPOINT_AGE_BLOCKS ({}) behind; rotate the trusted checkpoint",
                last_height, self.height, max_age
            ));
        }
        // Continuity from checkpoint.
        let first = &proof.headers[0];
        let first_hash = external_header_hash(&self.chain_id, first);
        let starts_at_checkpoint = first.height == self.height && first_hash == self.hash;
        let starts_after_checkpoint =
            Some(first.height) == self.height.checked_add(1) && first.prev_hash == self.hash;
        if !starts_at_checkpoint && !starts_after_checkpoint {
            return Err(format!(
                "header chain does not continue from checkpoint (height {} hash {}):                  first header height {} prev_hash {} hash {}",
                self.height, self.hash, first.height, first.prev_hash, first_hash
            ));
        }
        let mut prev: Option<(u64, String)> = None;
        for header in &proof.headers {
            // EVM header commitments: both roots or neither; required
            // roots must be well-formed 32-byte hex.
            match (&header.state_root, &header.receipts_root) {
                (Some(s), Some(r)) => {
                    if !is_root_hex(s) || !is_root_hex(r) {
                        return Err(format!(
                            "external header {} has malformed state_root/receipts_root",
                            header.height
                        ));
                    }
                }
                (None, None) => {
                    if require_evm_roots {
                        return Err(format!(
                            "external header {} lacks EVM state_root/receipts_root commitments",
                            header.height
                        ));
                    }
                }
                _ => {
                    return Err(format!(
                        "external header {} must commit both state_root and receipts_root",
                        header.height
                    ))
                }
            }
            let hash = external_header_hash(&self.chain_id, header);
            if let Some((prev_height, prev_hash)) = &prev {
                if Some(header.height) != prev_height.checked_add(1)
                    || header.prev_hash != *prev_hash
                {
                    return Err(format!(
                        "header chain discontinuity at height {} (prev height {} hash {})",
                        header.height, prev_height, prev_hash
                    ));
                }
            }
            // Threshold distinct checkpoint-validator signatures.
            let message = format!("nusa-ext-header-sig:v1:{}:{}", self.chain_id, hash);
            let mut seen = HashSet::new();
            for sig in &header.signatures {
                let pubkey_bytes = *committee.get(sig.pubkey.as_str()).ok_or_else(|| {
                    format!(
                        "external header {} signed by non-checkpoint validator {}",
                        header.height, sig.pubkey
                    )
                })?;
                if seen.contains(&pubkey_bytes) {
                    continue;
                }
                let sig_bytes: [u8; 64] = hex::decode(sig.signature.trim_start_matches("0x"))
                    .map_err(|_| "external header signature is not hex".to_string())?
                    .try_into()
                    .map_err(|_| "external header signature must be 64 bytes".to_string())?;
                let verifying = VerifyingKey::from_bytes(&pubkey_bytes)
                    .map_err(|_| "invalid external validator pubkey".to_string())?;
                verifying
                    .verify_strict(message.as_bytes(), &Signature::from_bytes(&sig_bytes))
                    .map_err(|_| {
                        format!(
                            "invalid external header signature at height {}",
                            header.height
                        )
                    })?;
                seen.insert(pubkey_bytes);
            }
            if seen.len() < self.threshold {
                return Err(format!(
                    "external header {} has {} validator signatures, threshold is {}",
                    header.height,
                    seen.len(),
                    self.threshold
                ));
            }
            prev = Some((header.height, hash));
        }
        // Event inclusion in the event header (default: last).
        let event_height = proof
            .event_height
            .unwrap_or_else(|| proof.headers.last().unwrap().height);
        let event_header = proof
            .headers
            .iter()
            .find(|h| h.height == event_height)
            .ok_or_else(|| format!("event header height {} not in proof", event_height))?;
        verify_merkle_proof(
            &self.chain_id,
            &proof.event,
            &proof.merkle_proof,
            &event_header.events_root,
        )?;
        Ok(event_height)
    }
}

#[derive(Debug, Deserialize)]
pub struct MintWrappedRequest {
    pub tx_id: String,
    pub to_chain: Chain,
    pub to_address: String,
    pub amount: String,
    /// Operator submitting the mint (signer; OPERATOR_ADDRESSES).
    #[serde(default)]
    pub operator: Option<String>,
    /// Unique claim id bound into the signed claim message.
    /// Defaults to `tx_id`.
    #[serde(default)]
    pub claim_id: Option<String>,
    /// Chain the assets came from, bound into the claim message.
    /// Defaults to the locked tx's `from_chain`.
    #[serde(default)]
    pub source_chain: Option<String>,
    /// >= BRIDGE_THRESHOLD distinct operator/validator co-signatures
    /// over `nusa-bridge-claim:v3 (see core::auth::bridge_claim_message; unlock binds from_address)`.
    #[serde(default)]
    pub signatures: Vec<ClaimSignatureInput>,
    /// Phase 6: light-client proof bundle. Required when a trusted
    /// external checkpoint is configured; event must match
    /// claim_id/recipient/amount/source_chain.
    #[serde(default)]
    pub light_client: Option<LightClientProof>,
}

#[derive(Debug, Deserialize)]
pub struct BurnUnlockRequest {
    pub tx_id: String,
    pub from_address: String,
    pub to_address: String,
    pub amount: String,
    pub wrapped_token_id: String,
    /// Operator submitting the unlock (signer; OPERATOR_ADDRESSES).
    #[serde(default)]
    pub operator: Option<String>,
    /// Unique claim id (replay-protected). Defaults to
    /// `{tx_id}:unlock:{amount}` — partial unlocks of the same
    /// amount must pass distinct claim ids explicitly.
    #[serde(default)]
    pub claim_id: Option<String>,
    /// Chain the wrapped assets were burned on. Defaults to the
    /// locked tx's `to_chain`.
    #[serde(default)]
    pub source_chain: Option<String>,
    /// >= BRIDGE_THRESHOLD distinct co-signatures over the claim
    /// message (recipient = `to_address`, batch 23: `from_address`
    /// — the WZRAX holder debited — is bound into the signed
    /// payload and cannot be swapped after signing).
    #[serde(default)]
    pub signatures: Vec<ClaimSignatureInput>,
    /// External chain proof of the burn event (required when a
    /// checkpoint is configured via `resolve_checkpoint()`).
    #[serde(default)]
    pub light_client: Option<LightClientProof>,
}

#[derive(Debug, Serialize)]
pub struct LockAssetsResponse {
    pub success: bool,
    pub tx_id: String,
    pub from_chain: Chain,
    pub to_chain: Chain,
    pub amount: String,
    pub status: BridgeStatus,
    pub fee: String,
}

#[derive(Debug, Serialize)]
pub struct MintWrappedResponse {
    pub success: bool,
    pub tx_id: String,
    pub wrapped_token_id: String,
    pub amount: String,
    pub to_address: String,
    /// Wrapped-native token credited to `to_address` (WZRAX).
    pub wrapped_symbol: String,
    /// Recipient's WZRAX balance after the mint.
    pub recipient_wrapped_balance: String,
    /// Total WZRAX outstanding after the mint (== `total_backing`).
    pub total_wrapped_outstanding: String,
    /// Total locked native backing minted transactions after the mint.
    pub total_backing: String,
    pub validators_count: usize,
    /// Phase 6: true when a light-client proof was verified.
    pub light_client_verified: bool,
    /// Phase 6: external height of the lock-event header, if verified.
    pub external_height: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct BurnUnlockResponse {
    pub success: bool,
    pub tx_id: String,
    pub amount_unlocked: String,
    pub to_address: String,
    /// WZRAX debited from `from_address` back to the reserve.
    pub wrapped_burned: String,
    /// Total WZRAX outstanding after the burn (== `total_backing`).
    pub total_wrapped_outstanding: String,
    /// Total locked native backing minted transactions after the burn.
    pub total_backing: String,
    pub status: BridgeStatus,
    pub light_client_verified: bool,
    pub external_height: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct BridgeStats {
    pub total_transactions: usize,
    pub total_volume: String,
    pub active_bridges: usize,
    pub supported_chains: Vec<String>,
    pub locked_assets: HashMap<String, String>,
    pub validators_count: usize,
    /// Wrapped-native token symbol (WZRAX).
    pub wrapped_symbol: String,
    /// WZRAX outstanding (cap - reserve balance); 0 before first mint.
    pub total_wrapped_outstanding: String,
    /// Locked native backing minted transactions. Must equal
    /// `total_wrapped_outstanding`; a mismatch is reported honestly
    /// here and makes mint/burn fail closed.
    pub total_backing: String,
}

#[derive(Debug, Serialize)]
pub struct FeeEstimate {
    pub from_chain: Chain,
    pub to_chain: Chain,
    pub amount: String,
    pub base_fee: String,
    pub percentage_fee: String,
    pub total_fee: String,
}

// ===== Internal Structures =====

/// One day-window of outflow for an asset (base units).
#[derive(Debug, Clone, Default)]
struct OutflowWindow {
    day: u64,
    amount: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OutflowEntry {
    day: u64,
    amount: String,
}

/// A ZaraX -> EVM withdrawal of a wrapped asset awaiting relayer
/// release on the external chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalWithdrawal {
    pub id: String,
    pub from_address: String,
    pub asset: String,
    pub amount: String,
    pub evm_recipient: String,
    pub destination_chain: String,
    pub timestamp: u64,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct ExternalDepositRequest {
    /// Unique ZaraX-side bridge tx id for this deposit.
    pub tx_id: String,
    /// Canonical asset symbol (USDC/USDT/WETH).
    pub asset: String,
    pub to_address: String,
    /// Base units in the asset's canonical decimals.
    pub amount: String,
    /// Operator submitting the deposit (signer; OPERATOR_ADDRESSES).
    #[serde(default)]
    pub operator: Option<String>,
    /// Defaults to "Ethereum".
    #[serde(default)]
    pub source_chain: Option<String>,
    /// >= BRIDGE_THRESHOLD distinct co-signatures over the claim
    /// (`action=mint`, claim_id=`{chain_id}:{event_id}`,
    /// source=`{source_chain}#{ASSET}`).
    #[serde(default)]
    pub signatures: Vec<ClaimSignatureInput>,
    /// Committee-attested EVM header chain + asset-bound event proof.
    #[serde(default)]
    pub light_client: Option<LightClientProof>,
}

#[derive(Debug, Serialize)]
pub struct ExternalDepositResponse {
    pub success: bool,
    pub tx_id: String,
    pub asset: String,
    pub amount: String,
    pub to_address: String,
    pub claim_id: String,
    pub token_address: String,
    pub validators_count: usize,
    pub external_height: u64,
}

#[derive(Debug, Deserialize)]
pub struct ExternalWithdrawRequest {
    pub withdrawal_id: String,
    pub from_address: String,
    pub asset: String,
    pub amount: String,
    /// `0x` + 40 hex EVM recipient.
    pub evm_recipient: String,
    #[serde(default)]
    pub destination_chain: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ExternalWithdrawResponse {
    pub success: bool,
    pub withdrawal_id: String,
    pub asset: String,
    pub amount: String,
    pub evm_recipient: String,
    pub outflow_today: String,
    pub daily_limit: String,
}

fn parse_source_chain(name: &str) -> Chain {
    match name.trim().to_ascii_lowercase().as_str() {
        "bitcoin" => Chain::Bitcoin,
        "solana" => Chain::Solana,
        "polygon" => Chain::Polygon,
        "bsc" => Chain::BSC,
        "avalanche" => Chain::Avalanche,
        "zarax" | "nusa" => Chain::ZRAX,
        _ => Chain::Ethereum,
    }
}

/// `0x` + 40 hex chars.
fn is_evm_address(v: &str) -> bool {
    v.len() == 42 && v.starts_with("0x") && v[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone)]
struct BridgeData {
    transactions: HashMap<String, BridgeTransaction>,
    /// Claim ids already consumed by mint/unlock (replay protection).
    processed_claims: std::collections::HashSet<String>,
    locked_assets: HashMap<String, u128>,
    wrapped_tokens: HashMap<String, String>,
    validators: Vec<String>,
    min_validators: usize,
    total_volume: u128,
    /// Per-asset outflow in the current UTC-day window.
    outflow: HashMap<String, OutflowWindow>,
    /// ZaraX -> EVM wrapped-asset withdrawals.
    withdrawals: HashMap<String, ExternalWithdrawal>,
}

impl BridgeData {
    fn new() -> Self {
        Self {
            transactions: HashMap::new(),
            processed_claims: std::collections::HashSet::new(),
            locked_assets: HashMap::new(),
            wrapped_tokens: HashMap::new(),
            validators: vec![
                "validator1".to_string(),
                "validator2".to_string(),
                "validator3".to_string(),
            ],
            min_validators: 2, // 2/3 consensus
            total_volume: 0,
            outflow: HashMap::new(),
            withdrawals: HashMap::new(),
        }
    }
}

// ===== Bridge Service =====

pub struct BridgeService {
    data: Arc<RwLock<BridgeData>>,
    state: Arc<WorldState>,
    /// Shared token registry holding wrapped cross-chain assets.
    tokens: TokenRegistry,
    /// Optional per-instance override for `MAX_DAILY_BRIDGE_OUTFLOW`
    /// in whole tokens (avoids global env-var races across tests).
    daily_outflow_override: Arc<std::sync::Mutex<Option<u128>>>,
    /// Phase 6 checkpoint override: `None` = resolve from env on
    /// each mint; `Some(None)` = explicitly no checkpoint (legacy);
    /// `Some(Some(cp))` = use `cp`. Tests/coordinator injection.
    checkpoint: Arc<std::sync::Mutex<Option<Option<ExternalCheckpoint>>>>,
}

impl Clone for BridgeService {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            state: self.state.clone(),
            tokens: self.tokens.clone(),
            daily_outflow_override: self.daily_outflow_override.clone(),
            checkpoint: self.checkpoint.clone(),
        }
    }
}

/// Versioned snapshot of all bridge bookkeeping. u128 amounts are encoded
/// as strings: serde_json::Value cannot represent integers above u64::MAX,
/// and base-unit amounts can exceed that.
#[derive(Debug, Serialize, Deserialize)]
struct BridgeSnapshot {
    v: u32,
    transactions: HashMap<String, BridgeTransaction>,
    #[serde(default)]
    processed_claims: Vec<String>,
    locked_assets: HashMap<String, String>,
    wrapped_tokens: HashMap<String, String>,
    validators: Vec<String>,
    min_validators: usize,
    total_volume: String,
    /// Daily outflow windows per asset (absent in pre-phase-7 snapshots).
    #[serde(default)]
    outflow: HashMap<String, OutflowEntry>,
    /// Wrapped-asset withdrawals (absent in pre-phase-7 snapshots).
    #[serde(default)]
    withdrawals: HashMap<String, ExternalWithdrawal>,
}

impl BridgeService {
    pub fn new(state: Arc<WorldState>) -> Self {
        let tokens = TokenRegistry::new(state.clone());
        Self {
            data: Arc::new(RwLock::new(BridgeData::new())),
            state,
            tokens,
            daily_outflow_override: Arc::new(std::sync::Mutex::new(None)),
            checkpoint: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Phase 6: bridge with an explicit external checkpoint
    /// (overrides env). `None` forces the legacy threshold-only path.
    #[allow(dead_code)]
    pub fn with_checkpoint(state: Arc<WorldState>, checkpoint: Option<ExternalCheckpoint>) -> Self {
        let svc = Self::new(state);
        *svc.checkpoint.lock().unwrap() = Some(checkpoint);
        svc
    }

    /// Phase 7: bridge sharing the node's `TokenRegistry` (wrapped
    /// USDC/USDT/WETH live there) with an explicit checkpoint.
    pub fn with_deps(
        state: Arc<WorldState>,
        tokens: TokenRegistry,
        checkpoint: Option<ExternalCheckpoint>,
    ) -> Self {
        let svc = Self {
            data: Arc::new(RwLock::new(BridgeData::new())),
            state,
            tokens,
            daily_outflow_override: Arc::new(std::sync::Mutex::new(None)),
            checkpoint: Arc::new(std::sync::Mutex::new(None)),
        };
        *svc.checkpoint.lock().unwrap() = Some(checkpoint);
        svc
    }

    /// Override `MAX_DAILY_BRIDGE_OUTFLOW` (whole tokens) for this
    /// instance without mutating process-wide env vars.
    #[allow(dead_code)]
    pub fn set_daily_outflow_limit_whole(&self, whole: Option<u128>) {
        *self.daily_outflow_override.lock().unwrap() = whole;
    }

    fn effective_daily_outflow_whole(&self) -> u128 {
        match *self.daily_outflow_override.lock().unwrap() {
            Some(v) => v,
            None => max_daily_bridge_outflow_whole(),
        }
    }

    fn effective_daily_limit_units(&self, decimals: u8) -> u128 {
        self.effective_daily_outflow_whole()
            .saturating_mul(10u128.pow(decimals as u32))
    }

    fn resolve_checkpoint(&self) -> Result<Option<ExternalCheckpoint>, String> {
        match &*self.checkpoint.lock().unwrap() {
            Some(cp) => Ok(cp.clone()),
            None => ExternalCheckpoint::from_env(),
        }
    }

    /// Snapshot all internal state as versioned JSON (`{"v":1,...}`).
    /// Takes the read lock, so it cannot observe a half-applied
    /// lock/unlock (those hold the write lock across the balance transfer).
    pub async fn snapshot(&self) -> serde_json::Value {
        let data = self.data.read().await;
        let mut processed_claims: Vec<String> = data.processed_claims.iter().cloned().collect();
        processed_claims.sort();
        let snap = BridgeSnapshot {
            v: 1,
            transactions: data.transactions.clone(),
            processed_claims,
            locked_assets: data
                .locked_assets
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect(),
            wrapped_tokens: data.wrapped_tokens.clone(),
            validators: data.validators.clone(),
            min_validators: data.min_validators,
            total_volume: data.total_volume.to_string(),
            outflow: data
                .outflow
                .iter()
                .map(|(k, w)| {
                    (
                        k.clone(),
                        OutflowEntry {
                            day: w.day,
                            amount: w.amount.to_string(),
                        },
                    )
                })
                .collect(),
            withdrawals: data.withdrawals.clone(),
        };
        // Infallible: every field is a string, small integer, or map/vec
        // thereof (u128s were string-encoded above).
        serde_json::to_value(snap).expect("bridge snapshot serialization")
    }

    /// Restore a snapshot produced by `snapshot`, fully replacing all
    /// internal state. Parses and validates everything before touching
    /// live state, so a bad snapshot leaves the service unchanged.
    ///
    /// Batch 64 restore invariants. Internal coherence: every
    /// locked/wrapped entry points at a real transaction in the
    /// matching status (Locked = full amount locked, no wrapped;
    /// Minted = wrapped issued, 0 < locked <= amount, native token;
    /// Completed/other = no locked, no wrapped), claim ids are
    /// non-empty and unique (replay set), withdrawals/outflow name
    /// only canonical assets with live-path shapes, and the
    /// committee list is non-empty/unique with a sane threshold.
    /// Cross-ledger (data IS available at every production restore
    /// point: boot and rollback restore the token registry before
    /// the bridge and account balances are already final/rolled
    /// back): total locked native must be covered by the escrow
    /// balance, WZRAX outstanding must equal minted backing (a
    /// minted bookkeeping entry without the WZRAX token is
    /// phantom), and each canonical asset's circulating supply
    /// must not exceed net deposits-minus-withdrawals recorded
    /// here. A snapshot violating any of these could otherwise
    /// unlock/mint against backing that does not exist.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let snap: BridgeSnapshot =
            serde_json::from_value(v).map_err(|e| format!("Invalid bridge snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!("Unsupported bridge snapshot version: {}", snap.v));
        }
        let mut locked_assets = HashMap::with_capacity(snap.locked_assets.len());
        for (tx_id, amount) in &snap.locked_assets {
            let amount: u128 = amount
                .parse()
                .map_err(|_| format!("Invalid locked amount for tx {}", tx_id))?;
            locked_assets.insert(tx_id.clone(), amount);
        }
        let total_volume: u128 = snap
            .total_volume
            .parse()
            .map_err(|_| "Invalid total_volume in bridge snapshot".to_string())?;
        let mut outflow = HashMap::with_capacity(snap.outflow.len());
        for (asset, entry) in &snap.outflow {
            if asset != "ZRAX" && canonical_asset(asset).is_none() {
                return Err(format!(
                    "bridge snapshot outflow for unknown asset {:?}",
                    asset
                ));
            }
            let amount: u128 = entry
                .amount
                .parse()
                .map_err(|_| format!("Invalid outflow amount for asset {}", asset))?;
            outflow.insert(
                asset.clone(),
                OutflowWindow {
                    day: entry.day,
                    amount,
                },
            );
        }

        // Committee sanity (authorization itself comes from env
        // operators/validators, never from this list; a corrupt
        // list is still rejected rather than silently installed).
        if snap.validators.is_empty()
            || snap.min_validators == 0
            || snap.min_validators > snap.validators.len()
        {
            return Err("bridge snapshot committee/min_validators invalid".to_string());
        }
        let mut seen_validators = std::collections::HashSet::new();
        for validator in &snap.validators {
            if validator.trim().is_empty() || !seen_validators.insert(validator) {
                return Err("bridge snapshot validators empty/duplicate".to_string());
            }
        }
        // Replay set: empty or duplicated claim ids are corrupt
        // (live verify_claim rejects empty; insertion is a set).
        let mut processed_claims = std::collections::HashSet::new();
        for claim_id in &snap.processed_claims {
            if claim_id.trim().is_empty() || !processed_claims.insert(claim_id.clone()) {
                return Err("bridge snapshot processed_claims empty/duplicate".to_string());
            }
        }

        // Transaction / locked / wrapped coherence.
        let mut locked_total: u128 = 0;
        let mut volume_floor: u128 = 0;
        for (tx_id, tx) in &snap.transactions {
            if tx.id != *tx_id || tx.from_address.is_empty() || tx.to_address.is_empty() {
                return Err(format!(
                    "bridge snapshot transaction {} id/address mismatch",
                    tx_id
                ));
            }
            let amount: u128 = tx
                .amount
                .parse()
                .map_err(|_| format!("bridge snapshot tx {} invalid amount", tx_id))?;
            if amount == 0 {
                return Err(format!("bridge snapshot tx {} zero amount", tx_id));
            }
            tx.fee
                .parse::<u128>()
                .map_err(|_| format!("bridge snapshot tx {} invalid fee", tx_id))?;
            let locked = locked_assets.get(tx_id).copied();
            let wrapped = snap.wrapped_tokens.get(tx_id);
            match tx.status {
                BridgeStatus::Locked => {
                    if locked != Some(amount) || wrapped.is_some() {
                        return Err(format!(
                            "bridge snapshot locked tx {} locked/wrapped incoherent",
                            tx_id
                        ));
                    }
                    volume_floor = volume_floor
                        .checked_add(amount)
                        .ok_or("bridge snapshot volume overflow")?;
                }
                BridgeStatus::Minted => {
                    if !tx.token.eq_ignore_ascii_case("ZRAX")
                        || wrapped.map(|w| w.is_empty()).unwrap_or(true)
                        || locked.map(|l| l == 0 || l > amount).unwrap_or(true)
                    {
                        return Err(format!(
                            "bridge snapshot minted tx {} locked/wrapped incoherent",
                            tx_id
                        ));
                    }
                    volume_floor = volume_floor
                        .checked_add(amount)
                        .ok_or("bridge snapshot volume overflow")?;
                }
                _ => {
                    if locked.is_some() || wrapped.is_some() {
                        return Err(format!(
                            "bridge snapshot tx {} not locked/minted but carries locked/wrapped entry",
                            tx_id
                        ));
                    }
                }
            }
            if let Some(l) = locked {
                locked_total = locked_total
                    .checked_add(l)
                    .ok_or("bridge snapshot locked total overflow")?;
            }
        }
        for tx_id in locked_assets.keys() {
            if !snap.transactions.contains_key(tx_id) {
                return Err(format!(
                    "bridge snapshot locked_assets for unknown tx {}",
                    tx_id
                ));
            }
        }
        for tx_id in snap.wrapped_tokens.keys() {
            if !snap.transactions.contains_key(tx_id) {
                return Err(format!(
                    "bridge snapshot wrapped_tokens for unknown tx {}",
                    tx_id
                ));
            }
        }
        if total_volume < volume_floor {
            return Err(format!(
                "bridge snapshot total_volume {} below locked/minted volume {}",
                total_volume, volume_floor
            ));
        }

        // Withdrawals: live-path shape only.
        for (id, w) in &snap.withdrawals {
            let amount: u128 = w
                .amount
                .parse()
                .map_err(|_| format!("bridge snapshot withdrawal {} invalid amount", id))?;
            if w.id != *id
                || id.trim().is_empty()
                || id.len() > 128
                || canonical_asset(&w.asset).map(|a| a.symbol) != Some(w.asset.as_str())
                || amount == 0
                || w.from_address.is_empty()
                || is_system_address(&w.from_address)
                || !is_evm_address(&w.evm_recipient)
                || w.destination_chain.is_empty()
                || w.status != "pending"
            {
                return Err(format!("bridge snapshot withdrawal {} incoherent", id));
            }
        }

        // Cross-ledger escrow/backing checks (see doc comment).
        let escrow_balance = self
            .state
            .try_get_balance(BRIDGE_ESCROW)
            .await?
            .unwrap_or(0);
        if locked_total > escrow_balance {
            return Err(format!(
                "bridge snapshot locked total {} exceeds escrow balance {} (phantom lock rejected)",
                locked_total, escrow_balance
            ));
        }
        let candidate = BridgeData {
            transactions: snap.transactions.clone(),
            processed_claims: processed_claims.clone(),
            locked_assets: locked_assets.clone(),
            wrapped_tokens: snap.wrapped_tokens.clone(),
            validators: snap.validators.clone(),
            min_validators: snap.min_validators,
            total_volume,
            outflow: outflow.clone(),
            withdrawals: snap.withdrawals.clone(),
        };
        let backing = Self::wrapped_backing(&candidate)?;
        match self.wrapped_token_supply(WRAPPED_NATIVE_SYMBOL).await? {
            Some((decimals, supply)) => {
                if decimals != NATIVE_DECIMALS || supply != wrapped_native_cap() {
                    return Err(format!(
                        "bridge restore: {} token decimals/supply {}/{} != canonical {}/{}",
                        WRAPPED_NATIVE_SYMBOL,
                        decimals,
                        supply,
                        NATIVE_DECIMALS,
                        wrapped_native_cap()
                    ));
                }
                let outstanding = self.wrapped_native_outstanding().await?;
                if outstanding != backing {
                    return Err(format!(
                        "bridge snapshot WZRAX outstanding {} != locked backing {} (phantom mint rejected)",
                        outstanding, backing
                    ));
                }
            }
            None => {
                if backing != 0 {
                    return Err(format!(
                        "bridge snapshot minted backing {} but {} token does not exist (phantom mint rejected)",
                        backing, WRAPPED_NATIVE_SYMBOL
                    ));
                }
            }
        }
        for asset in CANONICAL_ASSETS.iter() {
            let cap = WRAPPED_SUPPLY_CAP_WHOLE
                .checked_mul(10u128.pow(asset.decimals as u32))
                .ok_or("wrapped supply cap overflow")?;
            let mut net: i128 = 0;
            for tx in snap.transactions.values() {
                if matches!(tx.status, BridgeStatus::Completed)
                    && tx.token.eq_ignore_ascii_case(asset.symbol)
                {
                    let amount: u128 = tx.amount.parse().unwrap_or(0);
                    net = net
                        .checked_add(
                            i128::try_from(amount).map_err(|_| {
                                "bridge snapshot deposit amount overflow".to_string()
                            })?,
                        )
                        .ok_or("bridge snapshot net deposit overflow")?;
                }
            }
            for w in snap.withdrawals.values() {
                if w.asset == asset.symbol {
                    let amount: u128 = w.amount.parse().unwrap_or(0);
                    net = net
                        .checked_sub(i128::try_from(amount).map_err(|_| {
                            "bridge snapshot withdrawal amount overflow".to_string()
                        })?)
                        .ok_or("bridge snapshot net deposit overflow")?;
                }
            }
            if net < 0 {
                return Err(format!(
                    "bridge snapshot {} withdrawals exceed deposits",
                    asset.symbol
                ));
            }
            match self.wrapped_token_supply(asset.symbol).await? {
                Some((decimals, supply)) => {
                    if decimals != asset.decimals || supply != cap {
                        return Err(format!(
                            "bridge restore: {} token decimals/supply {}/{} != canonical {}/{}",
                            asset.symbol, decimals, supply, asset.decimals, cap
                        ));
                    }
                    let reserve = self
                        .tokens
                        .erc20_balance_amount(
                            &format!("0xTOKEN_{}", asset.symbol),
                            &wrapped_reserve_account(asset.symbol),
                        )
                        .await?;
                    let circulating = cap.checked_sub(reserve).ok_or_else(|| {
                        format!("bridge restore: {} reserve exceeds cap", asset.symbol)
                    })?;
                    if i128::try_from(circulating).unwrap_or(i128::MAX) > net {
                        return Err(format!(
                            "bridge snapshot {} circulating {} exceeds net recorded deposits {} (phantom mint rejected)",
                            asset.symbol, circulating, net
                        ));
                    }
                }
                None => {
                    if net != 0 {
                        return Err(format!(
                            "bridge snapshot {} net deposits {} but token does not exist",
                            asset.symbol, net
                        ));
                    }
                }
            }
        }

        let mut data = self.data.write().await;
        *data = candidate;
        Ok(())
    }

    /// `(decimals, total_supply)` of a wrapped token in the shared
    /// registry, or `None` when it has not been created yet.
    async fn wrapped_token_supply(&self, symbol: &str) -> Result<Option<(u8, u128)>, String> {
        if self.tokens.resolve_erc20(symbol).await.is_err() {
            return Ok(None);
        }
        let decimals = self.tokens.token_decimals(symbol).await?;
        let listed = self.tokens.list_erc20_tokens().await?;
        let supply = listed["tokens"]
            .as_array()
            .and_then(|tokens| tokens.iter().find(|t| t["symbol"].as_str() == Some(symbol)))
            .and_then(|t| t["total_supply"].as_str())
            .and_then(|s| s.parse::<u128>().ok())
            .ok_or_else(|| format!("wrapped token {} supply not found", symbol))?;
        Ok(Some((decimals, supply)))
    }

    fn chain_name(chain: &Chain) -> &'static str {
        match chain {
            Chain::Ethereum => "Ethereum",
            Chain::Bitcoin => "Bitcoin",
            Chain::Solana => "Solana",
            Chain::Polygon => "Polygon",
            Chain::BSC => "BSC",
            Chain::Avalanche => "Avalanche",
            Chain::ZRAX => "ZRAX",
        }
    }

    /// Verify threshold claim co-signatures and claim-id freshness.
    /// Does not consume the claim; callers insert it into
    /// `processed_claims` only after the operation succeeds.
    fn verify_claim(
        data: &BridgeData,
        action: &str,
        tx_id: &str,
        claim_id: &str,
        recipient: &str,
        from_address: &str,
        amount: u128,
        source_chain: &str,
        signatures: &[ClaimSignatureInput],
    ) -> Result<Vec<String>, String> {
        if claim_id.trim().is_empty() {
            return Err("claim_id must not be empty".to_string());
        }
        if data.processed_claims.contains(claim_id) {
            return Err(format!(
                "bridge claim {} already processed (replay rejected)",
                claim_id
            ));
        }
        let mut signed: Vec<ClaimSignature> = Vec::new();
        for entry in signatures {
            match entry {
                ClaimSignatureInput::Signed(sig) => signed.push(sig.clone()),
                ClaimSignatureInput::Legacy(_) => {
                    return Err("legacy string signatures are not accepted: provide \
                         {signer,pubkey,signature} Ed25519 co-signatures"
                        .to_string())
                }
            }
        }
        auth::verify_bridge_claim(
            action,
            tx_id,
            claim_id,
            recipient,
            from_address,
            amount,
            source_chain,
            &signed,
            auth::bridge_threshold(),
        )
    }

    fn verify_light_client_checkpoint(
        &self,
        light_client: Option<&LightClientProof>,
        event_id: &str,
        recipient: &str,
        amount: u128,
        source_chain: &str,
    ) -> Result<(bool, Option<u64>), String> {
        match self.resolve_checkpoint()? {
            Some(checkpoint) => {
                let proof = light_client.ok_or(
                    "light_client proof required: external checkpoint configured, \
                     operator/threshold signatures alone cannot finalize bridge claim",
                )?;
                if proof.event.event_id != event_id
                    || proof.event.recipient != recipient
                    || proof.event.amount != amount.to_string()
                    || proof.event.source_chain != source_chain
                    // Native flows never accept an asset-bound event
                    // (USDC/WETH deposit proofs cannot unlock ZRAX).
                    || proof.event.asset.is_some()
                {
                    return Err(format!(
                        "light client event does not match claim (event_id/recipient/amount/source_chain, native asset): \
                         event {:?} vs claim {} / {} / {} / {}",
                        proof.event, event_id, recipient, amount, source_chain
                    ));
                }
                let height = checkpoint.verify_proof(proof)?;
                Ok((true, Some(height)))
            }
            None => Ok((false, None)),
        }
    }

    // ===== Phase 7: verified cross-chain assets (USDC / USDT / WETH) =====

    /// Make sure the canonical wrapped token exists with canonical
    /// decimals. The full supply cap is held by the bridge reserve
    /// account; deposits move reserve -> user and withdrawals the
    /// reverse, so circulating supply = cap - reserve balance.
    async fn ensure_wrapped_token(&self, asset: &CanonicalAsset) -> Result<(), String> {
        if self.tokens.resolve_erc20(asset.symbol).await.is_ok() {
            let dec = self.tokens.token_decimals(asset.symbol).await?;
            if dec != asset.decimals {
                return Err(format!(
                    "token {} exists with decimals {} but canonical bridge decimals are {}",
                    asset.symbol, dec, asset.decimals
                ));
            }
            return Ok(());
        }
        let cap = WRAPPED_SUPPLY_CAP_WHOLE
            .checked_mul(10u128.pow(asset.decimals as u32))
            .ok_or("wrapped supply cap overflow")?;
        self.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some(wrapped_reserve_account(asset.symbol)),
                name: asset.name.to_string(),
                symbol: asset.symbol.to_string(),
                total_supply: cap,
                token_type: "ERC20".to_string(),
                decimals: Some(asset.decimals),
            })
            .await
            .map(|_| ())
            .map_err(|e| format!("creating canonical {} token failed: {}", asset.symbol, e))
    }

    /// Make sure the WZRAX wrapped-native token exists with native
    /// decimals and exactly the reserve supply cap. An existing
    /// WZRAX with different decimals/supply is a counterfeit
    /// front-run and is rejected (WZRAX is not in TokenRegistry's
    /// reserved-symbol list, so supply is verified here).
    async fn ensure_wrapped_native_token(&self) -> Result<(), String> {
        let cap = wrapped_native_cap();
        if self
            .tokens
            .resolve_erc20(WRAPPED_NATIVE_SYMBOL)
            .await
            .is_ok()
        {
            let dec = self.tokens.token_decimals(WRAPPED_NATIVE_SYMBOL).await?;
            if dec != NATIVE_DECIMALS {
                return Err(format!(
                    "token {} exists with decimals {} but wrapped-native decimals are {}",
                    WRAPPED_NATIVE_SYMBOL, dec, NATIVE_DECIMALS
                ));
            }
            let listed = self.tokens.list_erc20_tokens().await?;
            let supply = listed["tokens"]
                .as_array()
                .and_then(|tokens| {
                    tokens
                        .iter()
                        .find(|t| t["symbol"].as_str() == Some(WRAPPED_NATIVE_SYMBOL))
                })
                .and_then(|t| t["total_supply"].as_str())
                .and_then(|s| s.parse::<u128>().ok())
                .ok_or("wrapped-native token supply not found")?;
            if supply != cap {
                return Err(format!(
                    "token {} exists with total supply {} but wrapped-native cap is {} (counterfeit front-run rejected)",
                    WRAPPED_NATIVE_SYMBOL, supply, cap
                ));
            }
            return Ok(());
        }
        self.tokens
            .create_system_token(CreateTokenRequest {
                creator: Some(wrapped_reserve_account(WRAPPED_NATIVE_SYMBOL)),
                name: "Wrapped ZRAX (bridged)".to_string(),
                symbol: WRAPPED_NATIVE_SYMBOL.to_string(),
                total_supply: cap,
                token_type: "ERC20".to_string(),
                decimals: Some(NATIVE_DECIMALS),
            })
            .await
            .map(|_| ())
            .map_err(|e| format!("creating {} token failed: {}", WRAPPED_NATIVE_SYMBOL, e))
    }

    /// WZRAX outstanding = cap - reserve balance (0 if the token
    /// has not been created yet).
    async fn wrapped_native_outstanding(&self) -> Result<u128, String> {
        if self
            .tokens
            .resolve_erc20(WRAPPED_NATIVE_SYMBOL)
            .await
            .is_err()
        {
            return Ok(0);
        }
        let reserve = self
            .tokens
            .erc20_balance_amount(
                &format!("0xTOKEN_{}", WRAPPED_NATIVE_SYMBOL),
                &wrapped_reserve_account(WRAPPED_NATIVE_SYMBOL),
            )
            .await?;
        wrapped_native_cap().checked_sub(reserve).ok_or_else(|| {
            format!(
                "wrapped-native reserve balance {} exceeds supply cap {}",
                reserve,
                wrapped_native_cap()
            )
        })
    }

    /// Locked native backing minted (wrapped-outstanding)
    /// transactions: sum of `locked_assets` over txs that have a
    /// wrapped token issued and not yet fully burned.
    fn wrapped_backing(data: &BridgeData) -> Result<u128, String> {
        let mut total: u128 = 0;
        for tx_id in data.wrapped_tokens.keys() {
            let locked = data.locked_assets.get(tx_id).copied().unwrap_or(0);
            total = total
                .checked_add(locked)
                .ok_or("wrapped backing accounting overflow")?;
        }
        Ok(total)
    }

    /// Supply invariant: WZRAX outstanding must equal locked
    /// backing. Returns (outstanding, backing).
    async fn verify_wrapped_invariant(&self, data: &BridgeData) -> Result<(u128, u128), String> {
        let outstanding = self.wrapped_native_outstanding().await?;
        let backing = Self::wrapped_backing(data)?;
        if outstanding != backing {
            return Err(format!(
                "wrapped supply invariant violated: {} outstanding {} != locked backing {} (failing closed)",
                WRAPPED_NATIVE_SYMBOL, outstanding, backing
            ));
        }
        Ok((outstanding, backing))
    }

    /// New outflow window state after spending `amount` of `asset`, or
    /// an error when the daily cap would be exceeded. Pure: callers
    /// commit the returned window only after the payout succeeded.
    fn outflow_after(
        outflow: &HashMap<String, OutflowWindow>,
        asset: &str,
        amount: u128,
        limit: u128,
        now_secs: u64,
    ) -> Result<OutflowWindow, String> {
        let day = now_secs / OUTFLOW_WINDOW_SECS;
        let used = match outflow.get(asset) {
            Some(w) if w.day == day => w.amount,
            _ => 0,
        };
        let total = used
            .checked_add(amount)
            .ok_or("bridge outflow accounting overflow")?;
        if total > limit {
            return Err(format!(
                "daily bridge outflow limit exceeded for {}: used {} + {} > limit {} (MAX_DAILY_BRIDGE_OUTFLOW)",
                asset, used, amount, limit
            ));
        }
        Ok(OutflowWindow { day, amount: total })
    }

    /// EVM -> ZaraX: mint a canonical wrapped asset against a verified
    /// deposit. Requires (1) a submitting operator, (2) >= threshold
    /// distinct claim co-signatures bound to the asset, and (3) a
    /// light-client proof from the configured checkpoint whose header
    /// chain carries EVM `state_root`/`receipts_root` commitments and
    /// whose event leaf is bound to the asset symbol. Fails closed when
    /// no checkpoint is configured. The claim id is chain-qualified
    /// (`{external_chain_id}:{event_id}`), so an event can never be
    /// replayed and identical ids on distinct chains do not collide.
    pub async fn deposit_external(
        &self,
        req: ExternalDepositRequest,
    ) -> Result<ExternalDepositResponse, String> {
        auth::require_operator(req.operator.as_deref())?;
        let asset = canonical_asset(&req.asset)
            .ok_or_else(|| format!("unsupported bridge asset {:?} (USDC/USDT/WETH)", req.asset))?;
        let amount: u128 = req.amount.parse().map_err(|_| "Invalid amount")?;
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if req.tx_id.trim().is_empty() || req.tx_id.len() > 128 {
            return Err("tx_id must be 1..=128 chars".to_string());
        }
        if req.to_address.is_empty() || is_system_address(&req.to_address) {
            return Err("Invalid to_address".to_string());
        }
        let source_chain = req
            .source_chain
            .clone()
            .unwrap_or_else(|| "Ethereum".to_string());

        let checkpoint = self.resolve_checkpoint()?.ok_or(
            "external asset deposits require a configured light-client checkpoint (BRIDGE_EXTERNAL_*)",
        )?;
        let proof = req
            .light_client
            .as_ref()
            .ok_or("light_client proof required for external asset deposits")?;
        let ev = &proof.event;
        if ev.event_id.trim().is_empty() || ev.event_id.len() > 128 {
            return Err("light client event_id must be 1..=128 chars".to_string());
        }
        let event_asset_ok = ev
            .asset
            .as_deref()
            .map(|a| a.eq_ignore_ascii_case(asset.symbol))
            .unwrap_or(false);
        if !event_asset_ok
            || ev.recipient != req.to_address
            || ev.amount != amount.to_string()
            || ev.source_chain != source_chain
        {
            return Err(format!(
                "light client event does not match deposit (asset/recipient/amount/source_chain): \
                 event {:?} vs {} / {} / {} / {}",
                ev, asset.symbol, req.to_address, amount, source_chain
            ));
        }
        // Chain-qualified claim id: cross-chain replay detection.
        let claim_id = format!("{}:{}", checkpoint.chain_id, ev.event_id);
        let external_height = checkpoint.verify_proof_with(proof, true)?;

        let mut data = self.data.write().await;
        if data.transactions.contains_key(&req.tx_id) {
            return Err("Transaction ID already exists".to_string());
        }
        // The claim message binds the asset through the source field.
        let claim_source = format!("{}#{}", source_chain, asset.symbol);
        let signers = Self::verify_claim(
            &data,
            "mint",
            &req.tx_id,
            &claim_id,
            &req.to_address,
            // Deposit debits no holder; sign the empty from.
            "",
            amount,
            &claim_source,
            &req.signatures,
        )?;

        self.ensure_wrapped_token(asset).await?;
        // Reserve -> user; fails (state unchanged) when the reserve
        // cannot cover the supply cap.
        self.tokens
            .transfer_asset(
                asset.symbol,
                &wrapped_reserve_account(asset.symbol),
                &req.to_address,
                amount,
            )
            .await
            .map_err(|e| format!("wrapped {} mint failed: {}", asset.symbol, e))?;

        data.processed_claims.insert(claim_id.clone());
        data.transactions.insert(
            req.tx_id.clone(),
            BridgeTransaction {
                id: req.tx_id.clone(),
                from_chain: parse_source_chain(&source_chain),
                to_chain: Chain::ZRAX,
                from_address: ev.event_id.clone(),
                to_address: req.to_address.clone(),
                amount: amount.to_string(),
                token: asset.symbol.to_string(),
                status: BridgeStatus::Completed,
                timestamp: crate::core::module_log::deterministic_now_secs() as u64,
                fee: "0".to_string(),
                validators: signers.clone(),
            },
        );

        Ok(ExternalDepositResponse {
            success: true,
            tx_id: req.tx_id,
            asset: asset.symbol.to_string(),
            amount: amount.to_string(),
            to_address: req.to_address,
            claim_id,
            token_address: format!("0xTOKEN_{}", asset.symbol),
            validators_count: signers.len(),
            external_height,
        })
    }

    /// ZaraX -> EVM: burn a canonical wrapped asset (user -> reserve)
    /// and queue a withdrawal for the relayers to release. Subject to
    /// the per-asset daily outflow cap (`MAX_DAILY_BRIDGE_OUTFLOW`).
    pub async fn withdraw_external(
        &self,
        req: ExternalWithdrawRequest,
    ) -> Result<ExternalWithdrawResponse, String> {
        let asset = canonical_asset(&req.asset)
            .ok_or_else(|| format!("unsupported bridge asset {:?} (USDC/USDT/WETH)", req.asset))?;
        let amount: u128 = req.amount.parse().map_err(|_| "Invalid amount")?;
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if req.withdrawal_id.trim().is_empty() || req.withdrawal_id.len() > 128 {
            return Err("withdrawal_id must be 1..=128 chars".to_string());
        }
        if req.from_address.is_empty() || is_system_address(&req.from_address) {
            return Err("Invalid from_address".to_string());
        }
        if !is_evm_address(&req.evm_recipient) {
            return Err("evm_recipient must be 0x + 40 hex chars".to_string());
        }
        let mut data = self.data.write().await;
        if data.withdrawals.contains_key(&req.withdrawal_id) {
            return Err("withdrawal_id already exists".to_string());
        }
        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let limit = self.effective_daily_limit_units(asset.decimals);
        let window = Self::outflow_after(&data.outflow, asset.symbol, amount, limit, now)?;

        self.tokens
            .transfer_asset(
                asset.symbol,
                &req.from_address,
                &wrapped_reserve_account(asset.symbol),
                amount,
            )
            .await
            .map_err(|e| format!("wrapped {} burn failed: {}", asset.symbol, e))?;

        let outflow_today = window.amount;
        data.outflow.insert(asset.symbol.to_string(), window);
        data.withdrawals.insert(
            req.withdrawal_id.clone(),
            ExternalWithdrawal {
                id: req.withdrawal_id.clone(),
                from_address: req.from_address,
                asset: asset.symbol.to_string(),
                amount: amount.to_string(),
                evm_recipient: req.evm_recipient.clone(),
                destination_chain: req
                    .destination_chain
                    .unwrap_or_else(|| "Ethereum".to_string()),
                timestamp: now,
                status: "pending".to_string(),
            },
        );
        Ok(ExternalWithdrawResponse {
            success: true,
            withdrawal_id: req.withdrawal_id,
            asset: asset.symbol.to_string(),
            amount: amount.to_string(),
            evm_recipient: req.evm_recipient,
            outflow_today: outflow_today.to_string(),
            daily_limit: limit.to_string(),
        })
    }

    /// Pending/processed wrapped-asset withdrawals (for relayers).
    pub async fn list_withdrawals(&self) -> Vec<ExternalWithdrawal> {
        let data = self.data.read().await;
        let mut v: Vec<ExternalWithdrawal> = data.withdrawals.values().cloned().collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// Registry of verified bridge assets with live outflow usage.
    pub async fn list_assets(&self) -> serde_json::Value {
        let data = self.data.read().await;
        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let day = now / OUTFLOW_WINDOW_SECS;
        let mut assets = Vec::new();
        for a in CANONICAL_ASSETS.iter() {
            let used = match data.outflow.get(a.symbol) {
                Some(w) if w.day == day => w.amount,
                _ => 0,
            };
            let created = self.tokens.resolve_erc20(a.symbol).await.is_ok();
            let reserve_balance = if created {
                self.tokens
                    .erc20_balance_amount(
                        &format!("0xTOKEN_{}", a.symbol),
                        &wrapped_reserve_account(a.symbol),
                    )
                    .await
                    .unwrap_or(0)
            } else {
                0
            };
            let cap = WRAPPED_SUPPLY_CAP_WHOLE.saturating_mul(10u128.pow(a.decimals as u32));
            assets.push(serde_json::json!({
                "symbol": a.symbol,
                "name": a.name,
                "decimals": a.decimals,
                "token_address": format!("0xTOKEN_{}", a.symbol),
                "created": created,
                "reserve_account": wrapped_reserve_account(a.symbol),
                "circulating": if created { cap.saturating_sub(reserve_balance).to_string() } else { "0".to_string() },
                "daily_outflow_limit": self.effective_daily_limit_units(a.decimals).to_string(),
                "outflow_today": used.to_string(),
            }));
        }
        let native_used = match data.outflow.get("ZRAX") {
            Some(w) if w.day == day => w.amount,
            _ => 0,
        };
        serde_json::json!({
            "assets": assets,
            "native": {
                "symbol": "ZRAX",
                "decimals": NATIVE_DECIMALS,
                "daily_outflow_limit": self.effective_daily_limit_units(NATIVE_DECIMALS).to_string(),
                "outflow_today": native_used.to_string(),
            },
            "max_daily_bridge_outflow_whole": self.effective_daily_outflow_whole().to_string(),
            "max_checkpoint_age_blocks": MAX_CHECKPOINT_AGE_BLOCKS,
        })
    }

    // Lock native ZRAX: debit `from_address` into the bridge escrow
    // (`system:bridge:locked`), then record the lock. The write lock is
    // held across the transfer so concurrent lock/unlock/snapshot cannot
    // observe or create inconsistent bookkeeping. On transfer failure
    // (e.g. insufficient balance) no bookkeeping is recorded.
    pub async fn lock_assets(&self, req: LockAssetsRequest) -> Result<LockAssetsResponse, String> {
        let mut data = self.data.write().await;

        // Validate amount
        let amount: u128 = req.amount.parse().map_err(|_| "Invalid amount")?;

        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        if req.from_address.is_empty() || is_system_address(&req.from_address) {
            return Err("Invalid from_address".to_string());
        }
        if req.to_address.is_empty() {
            return Err("Invalid to_address".to_string());
        }

        // Check if transaction already exists
        if data.transactions.contains_key(&req.tx_id) {
            return Err("Transaction ID already exists".to_string());
        }
        let new_total_volume = data
            .total_volume
            .checked_add(amount)
            .ok_or("Total volume overflow")?;

        // Calculate bridge fee (informational only, not charged)
        let fee = self.calculate_fee_internal(amount, &req.from_chain, &req.to_chain);

        // Real balance effect: user -> escrow. Nothing above mutated state,
        // so a failure here leaves the bridge unchanged.
        self.state
            .transfer_balance(&req.from_address, BRIDGE_ESCROW, amount)
            .await?;

        // Lock assets
        data.locked_assets.insert(req.tx_id.clone(), amount);

        // Create bridge transaction
        let tx = BridgeTransaction {
            id: req.tx_id.clone(),
            from_chain: req.from_chain.clone(),
            to_chain: req.to_chain.clone(),
            from_address: req.from_address,
            to_address: req.to_address,
            amount: amount.to_string(),
            token: req.token,
            status: BridgeStatus::Locked,
            // Phase 4: block timestamp during replicated execution,
            // so every node stamps the identical value.
            timestamp: crate::core::module_log::deterministic_now_secs() as u64,
            fee: fee.to_string(),
            validators: vec![],
        };

        data.transactions.insert(req.tx_id.clone(), tx.clone());
        data.total_volume = new_total_volume;

        Ok(LockAssetsResponse {
            success: true,
            tx_id: req.tx_id,
            from_chain: req.from_chain,
            to_chain: req.to_chain,
            amount: amount.to_string(),
            status: BridgeStatus::Locked,
            fee: fee.to_string(),
        })
    }

    // Mint wrapped-native (WZRAX) against locked native ZRAX: real
    // reserve -> recipient token credit in the shared TokenRegistry.
    //
    // Phase 5 authorization: submitting operator must be in
    // OPERATOR_ADDRESSES and the claim must carry >= BRIDGE_THRESHOLD
    // distinct operator/validator Ed25519 co-signatures over
    // `nusa-bridge-claim:v3 (see core::auth::bridge_claim_message; unlock binds from_address)`.
    // Amount must match the locked bookkeeping, the tx must still be
    // Locked (a second mint — double-mint — is rejected even with a
    // fresh claim id), and the claim id is consumed (replay rejected,
    // persisted in the snapshot). Phase 6: with a checkpoint
    // configured, a verified light-client proof of the matching lock
    // event is additionally required (module doc). The WZRAX supply
    // invariant (outstanding == locked backing) is verified before
    // and after the credit; bookkeeping is mutated only after the
    // credit succeeds, and a post-credit invariant failure credits
    // the reserve back.
    pub async fn mint_wrapped(
        &self,
        req: MintWrappedRequest,
    ) -> Result<MintWrappedResponse, String> {
        auth::require_operator(req.operator.as_deref())?;
        let mut data = self.data.write().await;

        let tx = data
            .transactions
            .get(&req.tx_id)
            .ok_or("Transaction not found")?;
        let status = tx.status.clone();
        let from_chain = Self::chain_name(&tx.from_chain).to_string();
        let locked_token = tx.token.clone();

        if !matches!(status, BridgeStatus::Locked) {
            return Err("Transaction not in locked state (already minted or completed; double-mint rejected)".to_string());
        }
        if !locked_token.eq_ignore_ascii_case("ZRAX") {
            return Err(format!(
                "mint_wrapped only wraps locked native ZRAX, tx token is {:?} (canonical assets mint via deposit_external)",
                locked_token
            ));
        }
        if req.to_address.is_empty() || is_system_address(&req.to_address) {
            return Err("Invalid to_address".to_string());
        }

        let amount: u128 = req.amount.parse().map_err(|_| "Invalid amount")?;
        let locked = data
            .locked_assets
            .get(&req.tx_id)
            .copied()
            .ok_or("No locked assets found")?;
        if amount == 0 || amount != locked {
            return Err("Amount mismatch with locked assets".to_string());
        }

        let claim_id = req.claim_id.clone().unwrap_or_else(|| req.tx_id.clone());
        let source_chain = req.source_chain.clone().unwrap_or(from_chain);
        let signers = Self::verify_claim(
            &data,
            "mint",
            &req.tx_id,
            &claim_id,
            &req.to_address,
            // Mint debits no holder; sign the empty from.
            "",
            amount,
            &source_chain,
            &req.signatures,
        )?;

        let (light_client_verified, external_height) = self.verify_light_client_checkpoint(
            req.light_client.as_ref(),
            &claim_id,
            &req.to_address,
            amount,
            &source_chain,
        )?;

        // Real wrapped credit, invariant-checked on both sides.
        self.ensure_wrapped_native_token().await?;
        self.verify_wrapped_invariant(&data).await?;
        let reserve = wrapped_reserve_account(WRAPPED_NATIVE_SYMBOL);
        self.tokens
            .transfer_asset(WRAPPED_NATIVE_SYMBOL, &reserve, &req.to_address, amount)
            .await
            .map_err(|e| format!("wrapped {} mint failed: {}", WRAPPED_NATIVE_SYMBOL, e))?;

        // Bookkeeping last; if the post-mint invariant somehow fails,
        // credit the reserve back and leave the tx Locked/unclaimed.
        let wrapped_token_id = format!("w{:?}-{}", req.to_chain, req.tx_id);
        data.wrapped_tokens
            .insert(req.tx_id.clone(), wrapped_token_id.clone());
        let invariant = self.verify_wrapped_invariant(&data).await;
        let (outstanding, backing) = match invariant {
            Ok(pair) => pair,
            Err(e) => {
                data.wrapped_tokens.remove(&req.tx_id);
                let rollback = self
                    .tokens
                    .transfer_asset(WRAPPED_NATIVE_SYMBOL, &req.to_address, &reserve, amount)
                    .await;
                return Err(match rollback {
                    Ok(()) => e,
                    Err(re) => format!("{} (ROLLBACK ALSO FAILED: {})", e, re),
                });
            }
        };
        data.processed_claims.insert(claim_id);

        let tx = data
            .transactions
            .get_mut(&req.tx_id)
            .ok_or("Transaction not found")?;
        tx.status = BridgeStatus::Minted;
        tx.validators = signers.clone();

        let recipient_wrapped_balance = self
            .tokens
            .erc20_balance_amount(
                &format!("0xTOKEN_{}", WRAPPED_NATIVE_SYMBOL),
                &req.to_address,
            )
            .await
            .unwrap_or(0);

        Ok(MintWrappedResponse {
            success: true,
            tx_id: req.tx_id,
            wrapped_token_id,
            amount: amount.to_string(),
            to_address: req.to_address,
            wrapped_symbol: WRAPPED_NATIVE_SYMBOL.to_string(),
            recipient_wrapped_balance: recipient_wrapped_balance.to_string(),
            total_wrapped_outstanding: outstanding.to_string(),
            total_backing: backing.to_string(),
            validators_count: signers.len(),
            light_client_verified,
            external_height,
        })
    }

    // Burn wrapped and unlock original assets: debit WZRAX
    // holder -> reserve, then credit native escrow -> user.
    // Phase 5: operator-only submission plus >= BRIDGE_THRESHOLD
    // distinct co-signatures over the claim message (recipient =
    // to_address); claim id consumed on success (replay rejected).
    // The unlocked amount is capped by the locked bookkeeping for
    // this tx (partial unlocks allowed, each with its own claim)
    // and by the holder's real WZRAX balance — unlocking without
    // burning wrapped is impossible. Everything is validated
    // (including the WZRAX supply invariant) before either leg
    // moves; if the native leg fails after the burn, the wrapped
    // leg is credited back. Bookkeeping is mutated only after both
    // legs succeed.
    pub async fn burn_and_unlock(
        &self,
        req: BurnUnlockRequest,
    ) -> Result<BurnUnlockResponse, String> {
        auth::require_operator(req.operator.as_deref())?;
        let mut data = self.data.write().await;

        // Verify the wrapped token exists and is the one named in the
        // request (previously the id in the request was ignored).
        match data.wrapped_tokens.get(&req.tx_id) {
            Some(id) if id == &req.wrapped_token_id => {}
            Some(_) => return Err("Wrapped token ID mismatch".to_string()),
            None => return Err("Wrapped token not found".to_string()),
        }
        if req.from_address.is_empty() || is_system_address(&req.from_address) {
            return Err("Invalid from_address".to_string());
        }
        if req.to_address.is_empty() || is_system_address(&req.to_address) {
            return Err("Invalid to_address".to_string());
        }

        // Parse amount and cap it by the locked bookkeeping.
        let amount: u128 = req.amount.parse().map_err(|_| "Invalid amount")?;
        if amount == 0 {
            return Err("Amount must be greater than zero".to_string());
        }
        let locked_amount = data
            .locked_assets
            .get(&req.tx_id)
            .copied()
            .ok_or("No locked assets found")?;
        if amount > locked_amount {
            return Err("Amount exceeds locked assets".to_string());
        }

        let default_source = data
            .transactions
            .get(&req.tx_id)
            .map(|tx| Self::chain_name(&tx.to_chain).to_string())
            .unwrap_or_else(|| "ZRAX".to_string());
        let claim_id = req
            .claim_id
            .clone()
            .unwrap_or_else(|| format!("{}:unlock:{}", req.tx_id, amount));
        let source_chain = req.source_chain.clone().unwrap_or(default_source);
        // Batch 23: from_address (the WZRAX holder to debit) is
        // bound into the threshold claim payload, so signatures
        // collected for one holder cannot be replayed with the
        // holder swapped to someone else.
        Self::verify_claim(
            &data,
            "unlock",
            &req.tx_id,
            &claim_id,
            &req.to_address,
            &req.from_address,
            amount,
            &source_chain,
            &req.signatures,
        )?;

        let (light_client_verified, external_height) = self.verify_light_client_checkpoint(
            req.light_client.as_ref(),
            &claim_id,
            &req.to_address,
            amount,
            &source_chain,
        )?;

        // Daily outflow cap (native ZRAX leaving the escrow).
        let now = crate::core::module_log::deterministic_now_secs() as u64;
        let outflow_window = Self::outflow_after(
            &data.outflow,
            "ZRAX",
            amount,
            self.effective_daily_limit_units(NATIVE_DECIMALS),
            now,
        )?;

        // Invariant + holder balance validated before any leg moves.
        // (No ensure_*: a missing WZRAX token here means the mint
        // was bookkeeping-only/legacy — fail closed, do not invent
        // a wrapped balance to burn.)
        self.verify_wrapped_invariant(&data).await?;
        let holder_balance = self
            .tokens
            .erc20_balance_amount(
                &format!("0xTOKEN_{}", WRAPPED_NATIVE_SYMBOL),
                &req.from_address,
            )
            .await
            .map_err(|e| {
                format!(
                    "wrapped {} balance unavailable: {}",
                    WRAPPED_NATIVE_SYMBOL, e
                )
            })?;
        if holder_balance < amount {
            return Err(format!(
                "insufficient wrapped {} balance to burn: holder {} has {}, needs {}",
                WRAPPED_NATIVE_SYMBOL, req.from_address, holder_balance, amount
            ));
        }
        // Batch 41: corrupt escrow row errors distinctly;
        // absent escrow is genuinely 0.
        let escrow_balance = self
            .state
            .try_get_balance(BRIDGE_ESCROW)
            .await?
            .unwrap_or(0);
        if escrow_balance < amount {
            return Err(format!(
                "insufficient bridge escrow balance to unlock: has {}, needs {}",
                escrow_balance, amount
            ));
        }

        // Leg 1: burn WZRAX holder -> reserve.
        let reserve = wrapped_reserve_account(WRAPPED_NATIVE_SYMBOL);
        self.tokens
            .transfer_asset(WRAPPED_NATIVE_SYMBOL, &req.from_address, &reserve, amount)
            .await
            .map_err(|e| format!("wrapped {} burn failed: {}", WRAPPED_NATIVE_SYMBOL, e))?;

        // Leg 2: native escrow -> user. On failure credit the burn back.
        if let Err(e) = self
            .state
            .transfer_balance(BRIDGE_ESCROW, &req.to_address, amount)
            .await
        {
            let rollback = self
                .tokens
                .transfer_asset(WRAPPED_NATIVE_SYMBOL, &reserve, &req.from_address, amount)
                .await;
            return Err(match rollback {
                Ok(()) => format!("native unlock failed: {} (wrapped burn rolled back)", e),
                Err(re) => format!("native unlock failed: {} (ROLLBACK ALSO FAILED: {})", e, re),
            });
        }

        data.outflow.insert("ZRAX".to_string(), outflow_window);
        data.processed_claims.insert(claim_id);
        let remaining = locked_amount - amount;
        let status = if remaining == 0 {
            data.locked_assets.remove(&req.tx_id);
            data.wrapped_tokens.remove(&req.tx_id);
            BridgeStatus::Completed
        } else {
            data.locked_assets.insert(req.tx_id.clone(), remaining);
            BridgeStatus::Minted
        };

        // Update transaction status
        if let Some(tx) = data.transactions.get_mut(&req.tx_id) {
            tx.status = status.clone();
        }

        let (outstanding, backing) = self.verify_wrapped_invariant(&data).await?;

        Ok(BurnUnlockResponse {
            success: true,
            tx_id: req.tx_id,
            amount_unlocked: amount.to_string(),
            to_address: req.to_address,
            wrapped_burned: amount.to_string(),
            total_wrapped_outstanding: outstanding.to_string(),
            total_backing: backing.to_string(),
            status,
            light_client_verified,
            external_height,
        })
    }

    // Get bridge transaction by ID
    pub async fn get_transaction(&self, tx_id: &str) -> Result<BridgeTransaction, String> {
        let data = self.data.read().await;

        data.transactions
            .get(tx_id)
            .cloned()
            .ok_or("Transaction not found".to_string())
    }

    // List all bridge transactions
    pub async fn list_transactions(&self) -> Vec<BridgeTransaction> {
        let data = self.data.read().await;
        data.transactions.values().cloned().collect()
    }

    // Get bridge statistics
    pub async fn get_stats(&self) -> BridgeStats {
        let data = self.data.read().await;

        let locked_assets: HashMap<String, String> = data
            .locked_assets
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();

        BridgeStats {
            total_transactions: data.transactions.len(),
            total_volume: data.total_volume.to_string(),
            active_bridges: data.locked_assets.len(),
            supported_chains: vec![
                "Ethereum".to_string(),
                "Bitcoin".to_string(),
                "Solana".to_string(),
                "Polygon".to_string(),
                "BSC".to_string(),
                "Avalanche".to_string(),
                "ZRAX".to_string(),
            ],
            locked_assets,
            validators_count: data.validators.len(),
            wrapped_symbol: WRAPPED_NATIVE_SYMBOL.to_string(),
            total_wrapped_outstanding: self
                .wrapped_native_outstanding()
                .await
                .unwrap_or(0)
                .to_string(),
            total_backing: Self::wrapped_backing(&data).unwrap_or(0).to_string(),
        }
    }

    // Estimate bridge fee
    pub async fn estimate_fee(
        &self,
        amount: String,
        from_chain: Chain,
        to_chain: Chain,
    ) -> Result<FeeEstimate, String> {
        let amount_u128: u128 = amount.parse().map_err(|_| "Invalid amount")?;

        let (base_fee, percentage_fee, total_fee) =
            self.calculate_fee_breakdown(amount_u128, &from_chain, &to_chain);

        Ok(FeeEstimate {
            from_chain,
            to_chain,
            amount,
            base_fee: base_fee.to_string(),
            percentage_fee: percentage_fee.to_string(),
            total_fee: total_fee.to_string(),
        })
    }

    // Internal fee calculation
    fn calculate_fee_internal(&self, amount: u128, from_chain: &Chain, to_chain: &Chain) -> u128 {
        let (_, _, total_fee) = self.calculate_fee_breakdown(amount, from_chain, to_chain);
        total_fee
    }

    fn calculate_fee_breakdown(
        &self,
        amount: u128,
        from_chain: &Chain,
        to_chain: &Chain,
    ) -> (u128, u128, u128) {
        let base_fee = 1000u128; // Base fee in smallest unit

        // Dynamic multiplier based on chain
        let chain_multiplier = match (from_chain, to_chain) {
            (Chain::Ethereum, _) | (_, Chain::Ethereum) => 3, // ETH gas expensive
            (Chain::Bitcoin, _) | (_, Chain::Bitcoin) => 2,   // BTC slower
            (Chain::Solana, _) | (_, Chain::Solana) => 1,     // SOL cheap
            _ => 1,
        };

        // 0.1% of amount
        let percentage_fee = amount / 1000;

        let base_with_multiplier = base_fee * chain_multiplier;
        let total_fee = base_with_multiplier + percentage_fee;

        (base_with_multiplier, percentage_fee, total_fee)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn addr(seed: u8) -> String {
        crate::core::NusaTxV1::address_from_pubkey(&key(seed).verifying_key().to_bytes())
    }
    /// Operators = seeds 11+12 (also the claim co-signers).
    fn setup_env() {
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", addr(11), addr(12)));
        std::env::set_var("BRIDGE_THRESHOLD", "2");
    }
    fn claim_sigs(
        action: &str,
        tx_id: &str,
        claim_id: &str,
        recipient: &str,
        amount: u128,
        source: &str,
    ) -> Vec<ClaimSignatureInput> {
        // Fixture holder for unlock claims is "0xdest" (the minted
        // WZRAX holder in these tests); mint/deposit sign empty.
        let from = if action == "unlock" { "0xdest" } else { "" };
        claim_sigs_from(action, tx_id, claim_id, recipient, from, amount, source)
    }
    fn claim_sigs_from(
        action: &str,
        tx_id: &str,
        claim_id: &str,
        recipient: &str,
        from_address: &str,
        amount: u128,
        source: &str,
    ) -> Vec<ClaimSignatureInput> {
        let msg = auth::bridge_claim_message(
            action,
            tx_id,
            claim_id,
            recipient,
            from_address,
            amount,
            source,
        );
        [11u8, 12]
            .iter()
            .map(|seed| {
                let k = key(*seed);
                ClaimSignatureInput::Signed(ClaimSignature {
                    signer: addr(*seed),
                    pubkey: format!("0x{}", hex::encode(k.verifying_key().to_bytes())),
                    signature: format!("0x{}", hex::encode(k.sign(msg.as_bytes()).to_bytes())),
                })
            })
            .collect()
    }

    fn lock_req(tx_id: &str, from: &str, amount: u128) -> LockAssetsRequest {
        LockAssetsRequest {
            tx_id: tx_id.to_string(),
            from_chain: Chain::ZRAX,
            from_address: from.to_string(),
            to_chain: Chain::Ethereum,
            to_address: "0xdest".to_string(),
            amount: amount.to_string(),
            token: "ZRAX".to_string(),
        }
    }

    #[tokio::test]
    async fn lock_mint_unlock_with_threshold_claims() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());

        bridge
            .lock_assets(lock_req("tx1", "alice", 400))
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(600));
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, Some(400));

        // Legacy string signatures rejected.
        assert!(bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(11)),
                claim_id: Some("claim-mint-1".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: vec![
                    ClaimSignatureInput::Legacy("sig1".to_string()),
                    ClaimSignatureInput::Legacy("sig2".to_string()),
                ],
                light_client: None,
            })
            .await
            .is_err());
        // Single-operator signature set rejected (threshold 2).
        let mut one = claim_sigs("mint", "tx1", "claim-mint-1", "0xdest", 400, "ZRAX");
        one.truncate(1);
        assert!(bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(11)),
                claim_id: Some("claim-mint-1".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: one,
                light_client: None,
            })
            .await
            .is_err());
        // Non-operator submitter rejected even with valid claim sigs.
        assert!(bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(99)),
                claim_id: Some("claim-mint-1".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: claim_sigs("mint", "tx1", "claim-mint-1", "0xdest", 400, "ZRAX"),
                light_client: None,
            })
            .await
            .is_err());
        // Two distinct co-signatures: mint succeeds.
        let minted = bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(11)),
                claim_id: Some("claim-mint-1".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: claim_sigs("mint", "tx1", "claim-mint-1", "0xdest", 400, "ZRAX"),
                light_client: None,
            })
            .await
            .unwrap();
        assert_eq!(minted.validators_count, 2);
        // Real WZRAX credit: recipient balance + supply invariant.
        assert_eq!(minted.wrapped_symbol, "WZRAX");
        assert_eq!(minted.recipient_wrapped_balance, "400");
        assert_eq!(minted.total_wrapped_outstanding, "400");
        assert_eq!(minted.total_backing, "400");
        assert_eq!(
            bridge
                .tokens
                .erc20_balance_amount("0xTOKEN_WZRAX", "0xdest")
                .await
                .unwrap(),
            400
        );

        // Unlock above locked bookkeeping rejected, state unchanged.
        assert!(bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx1".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "401".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(11)),
                claim_id: Some("claim-unlock-big".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "unlock",
                    "tx1",
                    "claim-unlock-big",
                    "alice",
                    401,
                    "Ethereum"
                ),
                light_client: None,
            })
            .await
            .is_err());
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, Some(400));

        // Partial unlock with its own claim, then replay of the same
        // claim id is rejected, then remainder with a fresh claim.
        bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx1".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "150".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(12)),
                claim_id: Some("claim-unlock-1".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs("unlock", "tx1", "claim-unlock-1", "alice", 150, "Ethereum"),
                light_client: None,
            })
            .await
            .unwrap();
        assert_eq!(state.get_balance("alice").await, Some(750));
        // Burn debited WZRAX: 400 - 150 = 250 outstanding == backing.
        assert_eq!(
            bridge
                .tokens
                .erc20_balance_amount("0xTOKEN_WZRAX", "0xdest")
                .await
                .unwrap(),
            250
        );
        let stats = bridge.get_stats().await;
        assert_eq!(stats.total_wrapped_outstanding, "250");
        assert_eq!(stats.total_backing, "250");
        let replay = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx1".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "150".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(12)),
                claim_id: Some("claim-unlock-1".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs("unlock", "tx1", "claim-unlock-1", "alice", 150, "Ethereum"),
                light_client: None,
            })
            .await
            .unwrap_err();
        assert!(
            replay.contains("already processed"),
            "unexpected: {}",
            replay
        );
        assert_eq!(state.get_balance("alice").await, Some(750));

        let done = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx1".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "250".to_string(),
                wrapped_token_id: minted.wrapped_token_id,
                operator: Some(addr(11)),
                claim_id: Some("claim-unlock-2".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs("unlock", "tx1", "claim-unlock-2", "alice", 250, "Ethereum"),
                light_client: None,
            })
            .await
            .unwrap();
        assert!(matches!(done.status, BridgeStatus::Completed));
        assert_eq!(done.wrapped_burned, "250");
        assert_eq!(done.total_wrapped_outstanding, "0");
        assert_eq!(done.total_backing, "0");
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, Some(0));
        assert_eq!(
            bridge
                .tokens
                .erc20_balance_amount("0xTOKEN_WZRAX", "0xdest")
                .await
                .unwrap(),
            0
        );
    }

    /// Batch 23: threshold signatures bind `from_address`. Sigs
    /// collected for holder 0xdest cannot be replayed with
    /// from_address swapped to another WZRAX holder (victim),
    /// which previously burned the victim's WZRAX and unlocked
    /// native to the recipient.
    #[tokio::test]
    async fn batch23_burn_unlock_holder_swap_after_signatures_rejected() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());
        bridge
            .lock_assets(lock_req("txswap", "alice", 400))
            .await
            .unwrap();
        let minted = bridge
            .mint_wrapped(mint_req("txswap", "claim-swap-mint", "0xdest", 400))
            .await
            .unwrap();
        // Victim also holds WZRAX (received half from 0xdest).
        bridge
            .tokens
            .transfer_asset(WRAPPED_NATIVE_SYMBOL, "0xdest", "victim", 200)
            .await
            .unwrap();
        assert_eq!(wnusa(&bridge, "victim").await, 200);
        assert_eq!(wnusa(&bridge, "0xdest").await, 200);

        // Committee signs unlock of 200 from 0xdest to alice;
        // operator swaps the holder to victim.
        let sigs = claim_sigs_from(
            "unlock",
            "txswap",
            "claim-swap-unlock",
            "alice",
            "0xdest",
            200,
            "Ethereum",
        );
        let err = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "txswap".to_string(),
                from_address: "victim".to_string(),
                to_address: "alice".to_string(),
                amount: "200".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(11)),
                claim_id: Some("claim-swap-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: sigs.clone(),
                light_client: None,
            })
            .await
            .unwrap_err();
        assert!(
            err.contains("signature"),
            "swap must fail signature check: {err}"
        );
        // Nothing moved: victim WZRAX, escrow and alice intact.
        assert_eq!(wnusa(&bridge, "victim").await, 200);
        assert_eq!(wnusa(&bridge, "0xdest").await, 200);
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, Some(400));
        assert_eq!(state.get_balance("alice").await, Some(600));

        // The signed-for holder unlocks fine with the same claim
        // (failed swap did not consume it).
        let done = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "txswap".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "200".to_string(),
                wrapped_token_id: minted.wrapped_token_id,
                operator: Some(addr(11)),
                claim_id: Some("claim-swap-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: sigs,
                light_client: None,
            })
            .await
            .unwrap();
        assert_eq!(done.wrapped_burned, "200");
        assert_eq!(wnusa(&bridge, "victim").await, 200);
        assert_eq!(state.get_balance("alice").await, Some(800));
    }

    fn mint_req(tx_id: &str, claim_id: &str, to: &str, amount: u128) -> MintWrappedRequest {
        MintWrappedRequest {
            tx_id: tx_id.to_string(),
            to_chain: Chain::Ethereum,
            to_address: to.to_string(),
            amount: amount.to_string(),
            operator: Some(addr(11)),
            claim_id: Some(claim_id.to_string()),
            source_chain: Some("ZRAX".to_string()),
            signatures: claim_sigs("mint", tx_id, claim_id, to, amount, "ZRAX"),
            light_client: None,
        }
    }

    async fn wnusa(bridge: &BridgeService, holder: &str) -> u128 {
        bridge
            .tokens
            .erc20_balance_amount("0xTOKEN_WZRAX", holder)
            .await
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn mint_wrapped_credits_balance_invariant_and_rejects_double_and_unauthorized() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());
        bridge
            .lock_assets(lock_req("txw", "alice", 400))
            .await
            .unwrap();
        assert_eq!(wnusa(&bridge, "0xdest").await, 0);

        // Unauthorized: non-operator submitter, and single-signature
        // threshold failure — no wrapped credit either way.
        let mut req = mint_req("txw", "claim-w1", "0xdest", 400);
        req.operator = Some(addr(99));
        assert!(bridge.mint_wrapped(req).await.is_err());
        let mut req = mint_req("txw", "claim-w1", "0xdest", 400);
        req.signatures.truncate(1);
        assert!(bridge.mint_wrapped(req).await.is_err());
        assert_eq!(wnusa(&bridge, "0xdest").await, 0);
        let stats = bridge.get_stats().await;
        assert_eq!(stats.total_wrapped_outstanding, "0");
        assert_eq!(stats.total_backing, "0");

        // Authorized mint credits WZRAX; outstanding == backing.
        let minted = bridge
            .mint_wrapped(mint_req("txw", "claim-w1", "0xdest", 400))
            .await
            .unwrap();
        assert_eq!(wnusa(&bridge, "0xdest").await, 400);
        assert_eq!(minted.total_wrapped_outstanding, minted.total_backing);
        assert_eq!(
            wnusa(&bridge, &wrapped_reserve_account(WRAPPED_NATIVE_SYMBOL)).await,
            wrapped_native_cap() - 400
        );

        // Double-mint with a fresh claim id and valid signatures is
        // rejected; balance and invariant unchanged.
        let err = bridge
            .mint_wrapped(mint_req("txw", "claim-w2", "0xdest", 400))
            .await
            .unwrap_err();
        assert!(err.contains("double-mint"), "unexpected: {}", err);
        assert_eq!(wnusa(&bridge, "0xdest").await, 400);
        let stats = bridge.get_stats().await;
        assert_eq!(stats.total_wrapped_outstanding, "400");
        assert_eq!(stats.total_backing, "400");

        // Unlock without burning wrapped is impossible: a holder
        // with no WZRAX cannot unlock native.
        let err = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "txw".to_string(),
                from_address: "mallory".to_string(),
                to_address: "alice".to_string(),
                amount: "400".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(11)),
                claim_id: Some("claim-w-unlock-mallory".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs_from(
                    "unlock",
                    "txw",
                    "claim-w-unlock-mallory",
                    "alice",
                    "mallory",
                    400,
                    "Ethereum",
                ),
                light_client: None,
            })
            .await
            .unwrap_err();
        assert!(err.contains("insufficient wrapped"), "unexpected: {}", err);
        assert_eq!(state.get_balance("alice").await, Some(600));
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, Some(400));
        assert_eq!(wnusa(&bridge, "0xdest").await, 400);

        // Real holder burns and unlocks; invariant back to zero.
        let done = bridge
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "txw".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "400".to_string(),
                wrapped_token_id: minted.wrapped_token_id,
                operator: Some(addr(11)),
                claim_id: Some("claim-w-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs("unlock", "txw", "claim-w-unlock", "alice", 400, "Ethereum"),
                light_client: None,
            })
            .await
            .unwrap();
        assert_eq!(done.wrapped_burned, "400");
        assert_eq!(wnusa(&bridge, "0xdest").await, 0);
        assert_eq!(state.get_balance("alice").await, Some(1_000));
        let stats = bridge.get_stats().await;
        assert_eq!(stats.total_wrapped_outstanding, "0");
        assert_eq!(stats.total_backing, "0");
    }

    #[tokio::test]
    async fn mint_wrapped_rejects_counterfeit_front_run_token() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());
        // Attacker front-run of WZRAX is now rejected at creation
        // (reserved symbol); simulate a legacy counterfeit that predates
        // the reservation via the system path to prove mint still
        // fail-closes on it.
        assert!(bridge
            .tokens
            .create_token(CreateTokenRequest {
                creator: Some("mallory".to_string()),
                name: "Fake Wrapped".to_string(),
                symbol: WRAPPED_NATIVE_SYMBOL.to_string(),
                total_supply: 1_000_000,
                token_type: "ERC20".to_string(),
                decimals: Some(NATIVE_DECIMALS),
            })
            .await
            .is_err());
        bridge
            .tokens
            .create_system_token(CreateTokenRequest {
                creator: Some("mallory".to_string()),
                name: "Fake Wrapped".to_string(),
                symbol: WRAPPED_NATIVE_SYMBOL.to_string(),
                total_supply: 1_000_000,
                token_type: "ERC20".to_string(),
                decimals: Some(NATIVE_DECIMALS),
            })
            .await
            .unwrap();
        bridge
            .lock_assets(lock_req("txfake", "alice", 400))
            .await
            .unwrap();
        let err = bridge
            .mint_wrapped(mint_req("txfake", "claim-fake", "0xdest", 400))
            .await
            .unwrap_err();
        assert!(err.contains("counterfeit"), "unexpected: {}", err);
        assert_eq!(wnusa(&bridge, "0xdest").await, 0);
        // Tx remains Locked (not consumed by the failed mint).
        assert!(matches!(
            bridge.get_transaction("txfake").await.unwrap().status,
            BridgeStatus::Locked
        ));
    }

    #[tokio::test]
    async fn lock_with_insufficient_funds_leaves_state_unchanged() {
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("bob", 10).await;
        let bridge = BridgeService::new(state.clone());

        assert!(bridge
            .lock_assets(lock_req("tx-broke", "bob", 11))
            .await
            .is_err());
        assert_eq!(state.get_balance("bob").await, Some(10));
        assert_eq!(state.get_balance(BRIDGE_ESCROW).await, None);
        let stats = bridge.get_stats().await;
        assert_eq!(stats.total_transactions, 0);
        assert_eq!(stats.total_volume, "0");
        assert!(stats.locked_assets.is_empty());
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip_and_full_replace() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());
        bridge
            .lock_assets(lock_req("tx1", "alice", 400))
            .await
            .unwrap();
        bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(11)),
                claim_id: Some("claim-snap".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: claim_sigs("mint", "tx1", "claim-snap", "0xdest", 400, "ZRAX"),
                light_client: None,
            })
            .await
            .unwrap();

        let snap = bridge.snapshot().await;
        assert_eq!(snap["v"], 1);
        assert_eq!(snap["locked_assets"]["tx1"], "400");
        // Processed claims persist in the snapshot (replay protection
        // survives restart).
        assert_eq!(snap["processed_claims"][0], "claim-snap");

        // Batch 64: restore cross-checks escrow + WZRAX backing,
        // so the target must share the ledger the snapshot was
        // taken against (as boot/rollback restore order
        // guarantees), not a fresh mismatched one.
        state.set_balance("carol", 50).await;
        let restored = BridgeService::with_deps(state.clone(), bridge.tokens.clone(), None);
        restored
            .lock_assets(lock_req("tx-other", "carol", 50))
            .await
            .unwrap();
        restored.restore(snap).await.unwrap();

        let stats = restored.get_stats().await;
        assert_eq!(stats.total_transactions, 1);
        assert_eq!(stats.total_volume, "400");
        assert_eq!(
            stats.locked_assets.get("tx1").map(|s| s.as_str()),
            Some("400")
        );
        assert!(restored.get_transaction("tx-other").await.is_err());
        assert!(restored.get_transaction("tx1").await.is_ok());

        assert!(restored.restore(serde_json::json!({"v": 2})).await.is_err());
        assert_eq!(restored.get_stats().await.total_transactions, 1);
    }

    /// Batch 64: phantom bridge snapshots are rejected before live
    /// state is touched — locked total above escrow, minted
    /// backing without WZRAX outstanding, wrapped/locked entries
    /// pointing at unknown or wrong-status transactions, replay
    /// set corruption, committee corruption — while the valid
    /// snapshot restores and a later lock/mint cannot collide
    /// with restored ids/claims.
    #[tokio::test]
    async fn batch64_restore_rejects_phantom_bridge_state() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;
        let bridge = BridgeService::new(state.clone());
        bridge
            .lock_assets(lock_req("tx1", "alice", 400))
            .await
            .unwrap();
        bridge
            .mint_wrapped(MintWrappedRequest {
                tx_id: "tx1".to_string(),
                to_chain: Chain::Ethereum,
                to_address: "0xdest".to_string(),
                amount: "400".to_string(),
                operator: Some(addr(11)),
                claim_id: Some("claim-64".to_string()),
                source_chain: Some("ZRAX".to_string()),
                signatures: claim_sigs("mint", "tx1", "claim-64", "0xdest", 400, "ZRAX"),
                light_client: None,
            })
            .await
            .unwrap();
        let snap = bridge.snapshot().await;
        let before = snap.clone();

        // Phantom lock: inflate locked amount + tx amount together
        // (internally coherent, but escrow only holds 400).
        let mut bad = snap.clone();
        bad["locked_assets"]["tx1"] = serde_json::json!("900");
        bad["transactions"]["tx1"]["amount"] = serde_json::json!("900");
        bad["total_volume"] = serde_json::json!("900");
        assert!(bridge.restore(bad).await.is_err());
        // Phantom mint: backing shrinks below WZRAX outstanding.
        let mut bad = snap.clone();
        bad["locked_assets"]["tx1"] = serde_json::json!("100");
        assert!(bridge.restore(bad).await.is_err());
        // Wrapped entry for a nonexistent transaction.
        let mut bad = snap.clone();
        bad["wrapped_tokens"]["tx-ghost"] = serde_json::json!("wEthereum-tx-ghost");
        bad["locked_assets"]["tx-ghost"] = serde_json::json!("1");
        assert!(bridge.restore(bad).await.is_err());
        // Status flipped to Completed while locked/wrapped remain
        // (burn path keys off wrapped entry, not status).
        let mut bad = snap.clone();
        bad["transactions"]["tx1"]["status"] = serde_json::json!("Completed");
        assert!(bridge.restore(bad).await.is_err());
        // Replay-set corruption: duplicate claim id.
        let mut bad = snap.clone();
        bad["processed_claims"] = serde_json::json!(["claim-64", "claim-64"]);
        assert!(bridge.restore(bad).await.is_err());
        // Committee corruption: threshold above committee size.
        let mut bad = snap.clone();
        bad["min_validators"] = serde_json::json!(99);
        assert!(bridge.restore(bad).await.is_err());
        // Phantom withdrawal exceeding recorded deposits.
        let mut bad = snap.clone();
        bad["withdrawals"]["wd-ghost"] = serde_json::json!({
            "id": "wd-ghost", "from_address": "mallory", "asset": "USDC",
            "amount": "1000",
            "evm_recipient": "0x1111111111111111111111111111111111111111",
            "destination_chain": "Ethereum", "timestamp": 1,
            "status": "pending"
        });
        assert!(bridge.restore(bad).await.is_err());

        assert_eq!(bridge.snapshot().await, before, "live state untouched");

        // Valid snapshot restores; restored ids/claims still
        // collide-proof (re-lock same tx id and claim replay fail).
        bridge.restore(snap).await.unwrap();
        assert!(bridge
            .lock_assets(lock_req("tx1", "alice", 1))
            .await
            .is_err());
        assert_eq!(bridge.get_stats().await.locked_assets["tx1"], "400");
    }

    /// Phase 6 light client: 3-header external chain from a trusted
    /// checkpoint; mint requires continuity + inclusion + threshold.
    #[tokio::test]
    async fn light_client_mint_requires_proof() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        state.set_balance("alice", 1_000).await;

        // External validators seeds 21,22,23; threshold 2.
        let ext_keys = [key(21), key(22), key(23)];
        let event = ExternalLockEvent {
            event_id: "claim-lc-1".to_string(),
            recipient: "0xdest".to_string(),
            amount: "400".to_string(),
            source_chain: "Ethereum".to_string(),
            asset: None,
        };
        let other_event = ExternalLockEvent {
            event_id: "claim-other".to_string(),
            recipient: "0xelse".to_string(),
            amount: "7".to_string(),
            source_chain: "Ethereum".to_string(),
            asset: None,
        };
        // Checkpoint at height 10; lock event in header 13 (3rd header),
        // alongside another event so the Merkle proof is non-trivial.
        let checkpoint_hash = sha256_hex("ext-checkpoint-10");
        let (checkpoint, headers) = build_test_external_chain(
            "ext-test",
            10,
            &checkpoint_hash,
            &ext_keys,
            2,
            &[
                vec![],
                vec![other_event.clone()],
                vec![other_event.clone(), event.clone()],
            ],
            1_700_000_000,
        );
        let proof = LightClientProof {
            headers: headers.clone(),
            event: event.clone(),
            merkle_proof: external_merkle_proof(
                "ext-test",
                &[other_event.clone(), event.clone()],
                1,
            )
            .unwrap(),
            event_height: Some(13),
        };
        assert_eq!(checkpoint.verify_proof(&proof).unwrap(), 13);

        // Tampered Merkle proof rejected.
        let mut bad = proof.clone();
        bad.merkle_proof[0].hash = sha256_hex("forged");
        assert!(checkpoint.verify_proof(&bad).is_err());
        // Tampered header (events_root swapped) breaks signatures.
        let mut bad = proof.clone();
        bad.headers[2].events_root = sha256_hex("forged-root");
        assert!(checkpoint.verify_proof(&bad).is_err());
        // Fork from checkpoint: same heights, different prev linkage.
        let (_cp, fork_headers) = build_test_external_chain(
            "ext-test",
            10,
            &sha256_hex("different-checkpoint"),
            &ext_keys,
            2,
            &[vec![], vec![], vec![other_event.clone(), event.clone()]],
            1_700_000_000,
        );
        let fork = LightClientProof {
            headers: fork_headers,
            ..proof.clone()
        };
        let err = checkpoint.verify_proof(&fork).unwrap_err();
        assert!(err.contains("checkpoint"), "unexpected: {}", err);
        // Below-threshold header signatures rejected.
        let mut bad = proof.clone();
        bad.headers[1].signatures.truncate(1);
        assert!(checkpoint.verify_proof(&bad).is_err());

        // Mint flow with checkpoint configured.
        let bridge = BridgeService::with_checkpoint(state.clone(), Some(checkpoint.clone()));
        bridge
            .lock_assets(lock_req("tx-lc", "alice", 400))
            .await
            .unwrap();
        let mint_req = |light_client: Option<LightClientProof>| MintWrappedRequest {
            tx_id: "tx-lc".to_string(),
            to_chain: Chain::Ethereum,
            to_address: "0xdest".to_string(),
            amount: "400".to_string(),
            operator: Some(addr(11)),
            claim_id: Some("claim-lc-1".to_string()),
            source_chain: Some("Ethereum".to_string()),
            signatures: claim_sigs("mint", "tx-lc", "claim-lc-1", "0xdest", 400, "Ethereum"),
            light_client,
        };
        // Operator + threshold claim alone: NOT sufficient anymore.
        let err = bridge.mint_wrapped(mint_req(None)).await.unwrap_err();
        assert!(err.contains("light_client"), "unexpected: {}", err);
        // With verified proof: mints.
        let minted = bridge.mint_wrapped(mint_req(Some(proof))).await.unwrap();
        assert!(minted.light_client_verified);
        assert_eq!(minted.external_height, Some(13));

        // C3-10 & C3-11: Unlock with checkpoint ALSO requires light_client proof,
        // and rejects signatures created for "mint".
        let unlock_event = ExternalLockEvent {
            event_id: "claim-lc-unlock".to_string(),
            recipient: "alice".to_string(),
            amount: "400".to_string(),
            source_chain: "Ethereum".to_string(),
            asset: None,
        };
        let (cp2, unlock_headers) = build_test_external_chain(
            "ext-test",
            10,
            &checkpoint_hash,
            &ext_keys,
            2,
            &[vec![], vec![unlock_event.clone()]],
            1_700_000_100,
        );
        let unlock_proof = LightClientProof {
            headers: unlock_headers,
            event: unlock_event.clone(),
            merkle_proof: external_merkle_proof("ext-test", &[unlock_event], 0).unwrap(),
            event_height: Some(12),
        };
        let bridge_unlock =
            BridgeService::with_deps(state.clone(), bridge.tokens.clone(), Some(cp2));
        bridge_unlock
            .restore(bridge.snapshot().await)
            .await
            .unwrap();

        // Cross-action signature ("mint" instead of "unlock") must fail.
        let cross_err = bridge_unlock
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx-lc".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "400".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(11)),
                claim_id: Some("claim-lc-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "mint",
                    "tx-lc",
                    "claim-lc-unlock",
                    "alice",
                    400,
                    "Ethereum",
                ),
                light_client: Some(unlock_proof.clone()),
            })
            .await
            .unwrap_err();
        assert!(cross_err.contains("signature"), "unexpected: {}", cross_err);

        // Missing light_client proof must fail on unlock too.
        let lc_err = bridge_unlock
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx-lc".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "400".to_string(),
                wrapped_token_id: minted.wrapped_token_id.clone(),
                operator: Some(addr(11)),
                claim_id: Some("claim-lc-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "unlock",
                    "tx-lc",
                    "claim-lc-unlock",
                    "alice",
                    400,
                    "Ethereum",
                ),
                light_client: None,
            })
            .await
            .unwrap_err();
        assert!(lc_err.contains("light_client"), "unexpected: {}", lc_err);

        // Valid unlock signature + proof succeeds and returns light_client_verified = true.
        let unlocked = bridge_unlock
            .burn_and_unlock(BurnUnlockRequest {
                tx_id: "tx-lc".to_string(),
                from_address: "0xdest".to_string(),
                to_address: "alice".to_string(),
                amount: "400".to_string(),
                wrapped_token_id: minted.wrapped_token_id,
                operator: Some(addr(11)),
                claim_id: Some("claim-lc-unlock".to_string()),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "unlock",
                    "tx-lc",
                    "claim-lc-unlock",
                    "alice",
                    400,
                    "Ethereum",
                ),
                light_client: Some(unlock_proof),
            })
            .await
            .unwrap();
        assert!(unlocked.light_client_verified);
        assert_eq!(unlocked.external_height, Some(12));
    }

    #[tokio::test]
    async fn evm_light_client_roots_checkpoint_age_and_cross_chain_replay() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        let tokens = TokenRegistry::new(state.clone());
        let ext_keys = [key(21), key(22), key(23)];

        let usdc_event = ExternalLockEvent {
            event_id: "evm-ev-1".to_string(),
            recipient: "nusa1alice".to_string(),
            amount: "250000000".to_string(), // 250 USDC (6 decimals)
            source_chain: "Ethereum".to_string(),
            asset: Some("USDC".to_string()),
        };
        let other_event = ExternalLockEvent {
            event_id: "evm-ev-0".to_string(),
            recipient: "nusa1other".to_string(),
            amount: "1000000".to_string(),
            source_chain: "Ethereum".to_string(),
            asset: Some("USDC".to_string()),
        };

        let cp_hash = sha256_hex("evm-sepolia-cp-100");
        let (mut cp, headers) = build_test_evm_chain(
            "eth-sepolia",
            100,
            &cp_hash,
            &ext_keys,
            2,
            &[vec![other_event.clone(), usdc_event.clone()], vec![]],
            1_700_000_000,
        );
        assert!(cp.require_evm_roots);
        let proof = LightClientProof {
            headers: headers.clone(),
            event: usdc_event.clone(),
            merkle_proof: external_merkle_proof(
                "eth-sepolia",
                &[other_event.clone(), usdc_event.clone()],
                1,
            )
            .unwrap(),
            event_height: Some(101),
        };
        assert_eq!(cp.verify_proof(&proof).unwrap(), 101);

        // 1. Tampering EVM state_root or receipts_root invalidates header signatures.
        let mut tampered_state_root = proof.clone();
        tampered_state_root.headers[0].state_root = Some(sha256_hex("forged-state-root"));
        assert!(cp.verify_proof(&tampered_state_root).is_err());

        let mut tampered_receipts = proof.clone();
        tampered_receipts.headers[0].receipts_root = Some(sha256_hex("forged-receipts"));
        assert!(cp.verify_proof(&tampered_receipts).is_err());

        // 2. Partial/missing/malformed EVM roots are rejected when require_evm_roots=true.
        let mut partial_root = proof.clone();
        partial_root.headers[0].receipts_root = None;
        assert!(cp
            .verify_proof(&partial_root)
            .unwrap_err()
            .contains("must commit both"));

        let mut bad_hex_root = proof.clone();
        bad_hex_root.headers[0].state_root = Some("0xdeadbeef".to_string());
        assert!(cp
            .verify_proof(&bad_hex_root)
            .unwrap_err()
            .contains("malformed"));

        let mut missing_roots = proof.clone();
        missing_roots.headers[0].state_root = None;
        missing_roots.headers[0].receipts_root = None;
        assert!(cp
            .verify_proof(&missing_roots)
            .unwrap_err()
            .contains("lacks EVM"));

        // 3. MAX_CHECKPOINT_AGE_BLOCKS enforcement: max_age_blocks = 1 rejects height 102 (age 2).
        cp.max_age_blocks = 1;
        let age_err = cp.verify_proof(&proof).unwrap_err();
        assert!(
            age_err.contains("checkpoint too old"),
            "unexpected: {}",
            age_err
        );
        cp.max_age_blocks = 10;
        assert_eq!(cp.verify_proof(&proof).unwrap(), 101);

        // 4. Deposit mints real 0xTOKEN_USDC via BridgeService::deposit_external.
        let bridge = BridgeService::with_deps(state.clone(), tokens.clone(), Some(cp.clone()));
        let claim_id = "eth-sepolia:evm-ev-1";
        let resp = bridge
            .deposit_external(ExternalDepositRequest {
                tx_id: "dep-1".to_string(),
                asset: "USDC".to_string(),
                to_address: "nusa1alice".to_string(),
                amount: "250000000".to_string(),
                operator: Some(addr(11)),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "mint",
                    "dep-1",
                    claim_id,
                    "nusa1alice",
                    250_000_000,
                    "Ethereum#USDC",
                ),
                light_client: Some(proof.clone()),
            })
            .await
            .unwrap();
        assert_eq!(resp.asset, "USDC");
        assert_eq!(resp.external_height, 101);
        assert_eq!(
            tokens
                .erc20_balance_amount("0xTOKEN_USDC", "nusa1alice")
                .await
                .unwrap(),
            250_000_000
        );

        // 5. Same event_id replayed with new tx_id on same external chain is rejected.
        let replay_err = bridge
            .deposit_external(ExternalDepositRequest {
                tx_id: "dep-1-replay".to_string(),
                asset: "USDC".to_string(),
                to_address: "nusa1alice".to_string(),
                amount: "250000000".to_string(),
                operator: Some(addr(11)),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "mint",
                    "dep-1-replay",
                    claim_id,
                    "nusa1alice",
                    250_000_000,
                    "Ethereum#USDC",
                ),
                light_client: Some(proof.clone()),
            })
            .await
            .unwrap_err();
        assert!(
            replay_err.contains("already processed"),
            "unexpected: {}",
            replay_err
        );

        // 6. Asset mismatch (using USDC event proof to mint USDT) is rejected.
        assert!(bridge
            .deposit_external(ExternalDepositRequest {
                tx_id: "dep-usdt-mismatch".to_string(),
                asset: "USDT".to_string(),
                to_address: "nusa1alice".to_string(),
                amount: "250000000".to_string(),
                operator: Some(addr(11)),
                source_chain: Some("Ethereum".to_string()),
                signatures: claim_sigs(
                    "mint",
                    "dep-usdt-mismatch",
                    claim_id,
                    "nusa1alice",
                    250_000_000,
                    "Ethereum#USDT",
                ),
                light_client: Some(proof.clone()),
            })
            .await
            .is_err());

        // 7. Same event_id on a DIFFERENT external chain_id ("arb-one") does NOT collide.
        let (arb_cp, arb_headers) = build_test_evm_chain(
            "arb-one",
            200,
            &sha256_hex("arb-cp-200"),
            &ext_keys,
            2,
            &[vec![ExternalLockEvent {
                source_chain: "Polygon".to_string(),
                ..usdc_event.clone()
            }]],
            1_700_000_500,
        );
        let arb_proof = LightClientProof {
            headers: arb_headers,
            event: ExternalLockEvent {
                source_chain: "Polygon".to_string(),
                ..usdc_event.clone()
            },
            merkle_proof: Vec::new(),
            event_height: Some(201),
        };
        let arb_bridge = BridgeService::with_deps(state.clone(), tokens.clone(), Some(arb_cp));
        arb_bridge.restore(bridge.snapshot().await).await.unwrap();
        let arb_resp = arb_bridge
            .deposit_external(ExternalDepositRequest {
                tx_id: "dep-arb-1".to_string(),
                asset: "USDC".to_string(),
                to_address: "nusa1alice".to_string(),
                amount: "250000000".to_string(),
                operator: Some(addr(11)),
                source_chain: Some("Polygon".to_string()),
                signatures: claim_sigs(
                    "mint",
                    "dep-arb-1",
                    "arb-one:evm-ev-1",
                    "nusa1alice",
                    250_000_000,
                    "Polygon#USDC",
                ),
                light_client: Some(arb_proof),
            })
            .await
            .unwrap();
        assert_eq!(arb_resp.claim_id, "arb-one:evm-ev-1");
        assert_eq!(
            tokens
                .erc20_balance_amount("0xTOKEN_USDC", "nusa1alice")
                .await
                .unwrap(),
            500_000_000
        );
    }

    #[tokio::test]
    async fn canonical_assets_decimals_and_daily_outflow_rate_limit() {
        setup_env();
        let state = Arc::new(WorldState::new_in_memory());
        let tokens = TokenRegistry::new(state.clone());
        let ext_keys = [key(21), key(22)];
        let usdc_unit: u128 = 1_000_000; // 6 dec
        let weth_unit: u128 = 1_000_000_000_000_000_000; // 18 dec

        let ev_usdc = ExternalLockEvent {
            event_id: "ev-usdc-1".to_string(),
            recipient: "nusa1bob".to_string(),
            amount: (1_000 * usdc_unit).to_string(),
            source_chain: "Ethereum".to_string(),
            asset: Some("USDC".to_string()),
        };
        let ev_usdt = ExternalLockEvent {
            event_id: "ev-usdt-1".to_string(),
            recipient: "nusa1bob".to_string(),
            amount: (200 * usdc_unit).to_string(),
            source_chain: "Ethereum".to_string(),
            asset: Some("USDT".to_string()),
        };
        let ev_weth = ExternalLockEvent {
            event_id: "ev-weth-1".to_string(),
            recipient: "nusa1bob".to_string(),
            amount: (2 * weth_unit).to_string(),
            source_chain: "Ethereum".to_string(),
            asset: Some("WETH".to_string()),
        };
        let batch = vec![ev_usdc.clone(), ev_usdt.clone(), ev_weth.clone()];
        let (cp, headers) = build_test_evm_chain(
            "eth-mainnet",
            1,
            &sha256_hex("eth-1"),
            &ext_keys,
            2,
            std::slice::from_ref(&batch),
            1_700_000_000,
        );
        let bridge = BridgeService::with_deps(state.clone(), tokens.clone(), Some(cp));
        bridge.set_daily_outflow_limit_whole(Some(500));

        // Unsupported asset rejected.
        assert!(bridge
            .deposit_external(ExternalDepositRequest {
                tx_id: "tx-doge".to_string(),
                asset: "DOGE".to_string(),
                to_address: "nusa1bob".to_string(),
                amount: "100".to_string(),
                operator: Some(addr(11)),
                source_chain: Some("Ethereum".to_string()),
                signatures: Vec::new(),
                light_client: None,
            })
            .await
            .unwrap_err()
            .contains("unsupported bridge asset"));

        for (idx, (tx_id, ev, asset, amt)) in [
            ("tx-u", &ev_usdc, "USDC", 1_000 * usdc_unit),
            ("tx-t", &ev_usdt, "USDT", 200 * usdc_unit),
            ("tx-w", &ev_weth, "WETH", 2 * weth_unit),
        ]
        .iter()
        .enumerate()
        {
            let claim_id = format!("eth-mainnet:{}", ev.event_id);
            let proof = LightClientProof {
                headers: headers.clone(),
                event: (*ev).clone(),
                merkle_proof: external_merkle_proof("eth-mainnet", &batch, idx).unwrap(),
                event_height: Some(2),
            };
            bridge
                .deposit_external(ExternalDepositRequest {
                    tx_id: (*tx_id).to_string(),
                    asset: (*asset).to_string(),
                    to_address: "nusa1bob".to_string(),
                    amount: amt.to_string(),
                    operator: Some(addr(11)),
                    source_chain: Some("Ethereum".to_string()),
                    signatures: claim_sigs(
                        "mint",
                        tx_id,
                        &claim_id,
                        "nusa1bob",
                        *amt,
                        &format!("Ethereum#{}", asset),
                    ),
                    light_client: Some(proof),
                })
                .await
                .unwrap();
        }

        assert_eq!(tokens.token_decimals("USDC").await.unwrap(), 6);
        assert_eq!(tokens.token_decimals("USDT").await.unwrap(), 6);
        assert_eq!(tokens.token_decimals("WETH").await.unwrap(), 18);

        // Withdraw 300 + 200 = 500 USDC (at daily cap of 500 USDC).
        bridge
            .withdraw_external(ExternalWithdrawRequest {
                withdrawal_id: "wd-1".to_string(),
                from_address: "nusa1bob".to_string(),
                asset: "USDC".to_string(),
                amount: (300 * usdc_unit).to_string(),
                evm_recipient: "0x1111111111111111111111111111111111111111".to_string(),
                destination_chain: None,
            })
            .await
            .unwrap();
        let w2 = bridge
            .withdraw_external(ExternalWithdrawRequest {
                withdrawal_id: "wd-2".to_string(),
                from_address: "nusa1bob".to_string(),
                asset: "USDC".to_string(),
                amount: (200 * usdc_unit).to_string(),
                evm_recipient: "0x1111111111111111111111111111111111111111".to_string(),
                destination_chain: None,
            })
            .await
            .unwrap();
        assert_eq!(w2.outflow_today, (500 * usdc_unit).to_string());

        // Even 1 base unit more exceeds the daily outflow limit; state stays unchanged.
        let cap_err = bridge
            .withdraw_external(ExternalWithdrawRequest {
                withdrawal_id: "wd-3-over".to_string(),
                from_address: "nusa1bob".to_string(),
                asset: "USDC".to_string(),
                amount: "1".to_string(),
                evm_recipient: "0x1111111111111111111111111111111111111111".to_string(),
                destination_chain: None,
            })
            .await
            .unwrap_err();
        assert!(
            cap_err.contains("daily bridge outflow limit"),
            "unexpected: {}",
            cap_err
        );
        assert_eq!(
            tokens
                .erc20_balance_amount("0xTOKEN_USDC", "nusa1bob")
                .await
                .unwrap(),
            500 * usdc_unit
        );
        assert_eq!(bridge.list_withdrawals().await.len(), 2);

        // Snapshot preserves outflow & withdrawals; rolling window into previous UTC day resets capacity.
        let mut snap = bridge.snapshot().await;
        let prev_day = snap["outflow"]["USDC"]["day"]
            .as_u64()
            .unwrap()
            .saturating_sub(1);
        snap["outflow"]["USDC"]["day"] = serde_json::json!(prev_day);
        let bridge2 = BridgeService::with_deps(state.clone(), tokens.clone(), None);
        bridge2.set_daily_outflow_limit_whole(Some(500));
        bridge2.restore(snap).await.unwrap();
        assert_eq!(bridge2.list_withdrawals().await.len(), 2);

        let w3 = bridge2
            .withdraw_external(ExternalWithdrawRequest {
                withdrawal_id: "wd-3-nextday".to_string(),
                from_address: "nusa1bob".to_string(),
                asset: "USDC".to_string(),
                amount: (100 * usdc_unit).to_string(),
                evm_recipient: "0x1111111111111111111111111111111111111111".to_string(),
                destination_chain: None,
            })
            .await
            .unwrap();
        assert_eq!(w3.outflow_today, (100 * usdc_unit).to_string());

        let assets_info = bridge.list_assets().await;
        assert_eq!(assets_info["assets"].as_array().unwrap().len(), 3);
    }
}

#[cfg(test)]
#[path = "bridge_committee_guard_tests.rs"]
mod committee_guard_tests;

#[cfg(test)]
#[path = "bridge_checkpoint_config_tests.rs"]
mod checkpoint_config_tests;
