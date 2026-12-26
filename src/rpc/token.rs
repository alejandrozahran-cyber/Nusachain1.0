use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::state::WorldState;
use crate::core::token::{ERC20Token, ERC721Token};

pub const DEFAULT_DECIMALS: u8 = crate::core::token::DEFAULT_DECIMALS;
pub const MAX_DECIMALS: u8 = crate::core::token::MAX_DECIMALS;
pub const NATIVE_DECIMALS: u8 = 12;

/// Address the core `ERC20Token::new` credits the whole total supply to.
/// Kept in sync with `src/core/token.rs` (that file is not owned here).
const ERC20_SUPPLY_HOLDER: &str = "0x0000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTokenRequest {
    /// Phase 3: initial supply holder. Signed-request auth requires the
    /// signer to match this account. Defaults to the zero supply holder
    /// for backward compat (supply then cannot be moved by signed RPC).
    #[serde(default)]
    pub creator: Option<String>,
    pub name: String,
    pub symbol: String,
    pub total_supply: u128,
    pub token_type: String, // "ERC20" or "ERC721"
    /// Optional token decimals (0..=18). Defaults to 12 if omitted.
    #[serde(default)]
    pub decimals: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTokenRequest {
    pub token_address: String,
    pub from: String,
    pub to: String,
    pub amount: Option<u128>,   // For ERC20
    pub token_id: Option<u128>, // For ERC721
}

/// ERC-20-like approve (batch 14, roadmap 2.20 partial). The signed
/// request actor for `POST /token/approve` is `owner` (see
/// `core::auth::actor_for_path`), so only the owner can set/replace
/// their own allowance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveTokenRequest {
    pub token_address: String,
    pub owner: String,
    pub spender: String,
    pub amount: u128,
}

/// ERC-20-like transferFrom (batch 14). The signed request actor for
/// `POST /token/transfer-from` is `spender`: the spender signs, and
/// the registry additionally requires a sufficient owner->spender
/// allowance, decremented exactly by `amount`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFromTokenRequest {
    pub token_address: String,
    pub spender: String,
    pub from: String,
    pub to: String,
    pub amount: u128,
}

/// ERC-721-like per-token approve (batch 15, roadmap 2.20). The
/// signed request actor for `POST /nft/approve` is `caller`: the
/// registry additionally requires `caller` to be the token's current
/// owner or an operator approved-for-all by that owner. `spender:
/// None` clears/revokes the per-token approval (the ERC-721
/// approve-to-zero-address equivalent; the zero account itself is
/// rejected as a spender).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApproveNFTRequest {
    pub token_address: String,
    pub caller: String,
    pub token_id: u128,
    #[serde(default)]
    pub spender: Option<String>,
}

/// ERC-721-like setApprovalForAll (batch 15). The signed request
/// actor for `POST /nft/set-approval-for-all` is `owner`, so only
/// the owner can grant/revoke their own operators.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetApprovalForAllNFTRequest {
    pub token_address: String,
    pub owner: String,
    pub operator: String,
    pub approved: bool,
}

/// ERC-721-like transferFrom (batch 15). The signed request actor
/// for `POST /nft/transfer-from` is `spender`: the registry
/// additionally requires `spender` to be the current owner, the
/// per-token approved spender, or an operator of `from`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferFromNFTRequest {
    pub token_address: String,
    pub spender: String,
    pub from: String,
    pub to: String,
    pub token_id: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintNFTRequest {
    pub token_address: String,
    pub token_id: u128,
    pub owner: String,
    #[serde(default)]
    pub creator: Option<String>,
}

/// Token registry.
///
/// Persistence (phase 2): the core token structs in `src/core/token.rs`
/// keep balances/owners private and expose no way to enumerate them
/// (`balance_of` / `owner_of` only), so this registry mirrors every
/// balance/owner change it performs in shadow ledgers
/// (`erc20_balances` / `erc721_owners`). `snapshot()` serializes the
/// shadow ledgers plus token metadata; `restore()` rebuilds fresh core
/// token objects and replays the ledger into them. All mutations must go
/// through this registry for the shadow ledger to stay exact — nothing
/// else in the codebase holds references to the core token objects.
///
/// Lock ordering (never acquire in a different order):
/// `erc20_tokens` -> `erc721_tokens` -> `erc20_balances` -> `erc721_owners`
/// -> `erc20_allowances` -> `erc721_approvals` -> `erc721_operators`.
pub struct TokenRegistry {
    /// World state handle, stored for parity with the other phase-2
    /// modules and future native-balance effects. Token/NFT ledgers
    /// themselves persist via `snapshot()`/`restore()`; no native ZRAX
    /// moves in this module.
    #[allow(dead_code)]
    state: Arc<WorldState>,
    erc20_tokens: Arc<RwLock<HashMap<String, Arc<ERC20Token>>>>,
    erc721_tokens: Arc<RwLock<HashMap<String, Arc<ERC721Token>>>>,
    /// token_address -> holder -> balance (mirror of core ERC20 balances)
    erc20_balances: Arc<RwLock<HashMap<String, HashMap<String, u128>>>>,
    /// token_address -> token_id -> owner (mirror of core ERC721 owners)
    erc721_owners: Arc<RwLock<HashMap<String, HashMap<u128, String>>>>,
    /// token_address -> owner -> spender -> allowance (batch 14).
    /// Allowances live only in this registry (the core token has no
    /// allowance concept), persisted via the same snapshot/restore
    /// shadow pattern as balances. Zero allowances are pruned.
    erc20_allowances: Arc<RwLock<HashMap<String, HashMap<String, HashMap<String, u128>>>>>,
    /// token_address -> token_id -> approved spender (batch 15).
    /// Approvals live only in this registry (the core ERC721 token
    /// has no approval concept), persisted via the same
    /// snapshot/restore shadow pattern as owners. Cleared on every
    /// transfer of the token (plain or transferFrom).
    erc721_approvals: Arc<RwLock<HashMap<String, HashMap<u128, String>>>>,
    /// token_address -> owner -> operator -> approved (batch 15).
    /// Only `true` entries are stored; revoking prunes the entry.
    erc721_operators: Arc<RwLock<HashMap<String, HashMap<String, HashMap<String, bool>>>>>,
}

impl Clone for TokenRegistry {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            erc20_tokens: self.erc20_tokens.clone(),
            erc721_tokens: self.erc721_tokens.clone(),
            erc20_balances: self.erc20_balances.clone(),
            erc721_owners: self.erc721_owners.clone(),
            erc20_allowances: self.erc20_allowances.clone(),
            erc721_approvals: self.erc721_approvals.clone(),
            erc721_operators: self.erc721_operators.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Snapshot format v1 (all u128 values are decimal strings so values above
// u64::MAX survive serde_json, whose Number type cannot hold them):
//
// {
//   "v": 1,
//   "erc20": {
//     "<token_address>": {
//       "name": "...", "symbol": "...", "total_supply": "<u128>",
//       "balances": { "<holder>": "<u128>", ... }
//     }, ...
//   },
//   "erc721": {
//     "<token_address>": {
//       "name": "...", "symbol": "...",
//       "owners": { "<token_id as decimal>": "<owner>", ... }
//     }, ...
//   }
// }
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct TokenSnapshotV1 {
    v: u32,
    #[serde(default)]
    erc20: HashMap<String, Erc20SnapshotV1>,
    #[serde(default)]
    erc721: HashMap<String, Erc721SnapshotV1>,
}

fn default_erc20_decimals() -> u8 {
    DEFAULT_DECIMALS
}

#[derive(Debug, Serialize, Deserialize)]
struct Erc20SnapshotV1 {
    name: String,
    symbol: String,
    #[serde(default = "default_erc20_decimals")]
    decimals: u8,
    total_supply: String,
    #[serde(default)]
    balances: HashMap<String, String>,
    /// owner -> spender -> allowance (decimal string). Added batch 14;
    /// `default` keeps pre-batch-14 snapshots restorable and
    /// `skip_serializing_if` keeps snapshot bytes identical to the old
    /// format while no allowances exist.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    allowances: HashMap<String, HashMap<String, String>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Erc721SnapshotV1 {
    name: String,
    symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creator: Option<String>,
    #[serde(default)]
    owners: HashMap<String, String>,
    /// token_id (decimal string) -> approved spender. Added batch 15;
    /// `default` keeps pre-batch-15 snapshots restorable and
    /// `skip_serializing_if` keeps snapshot bytes identical to the old
    /// format while no approvals exist.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    approvals: HashMap<String, String>,
    /// owner -> approved operators. Added batch 15; same legacy
    /// compat as `approvals`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    operators: HashMap<String, Vec<String>>,
}

fn parse_u128(s: &str, what: &str) -> Result<u128, String> {
    s.parse::<u128>()
        .map_err(|_| format!("Invalid {} in snapshot: {:?}", what, s))
}

impl TokenRegistry {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self {
            state,
            erc20_tokens: Arc::new(RwLock::new(HashMap::new())),
            erc721_tokens: Arc::new(RwLock::new(HashMap::new())),
            erc20_balances: Arc::new(RwLock::new(HashMap::new())),
            erc721_owners: Arc::new(RwLock::new(HashMap::new())),
            erc20_allowances: Arc::new(RwLock::new(HashMap::new())),
            erc721_approvals: Arc::new(RwLock::new(HashMap::new())),
            erc721_operators: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Serialize ALL registry state (ERC20 + ERC721, including balances
    /// and owners) as a versioned JSON value. The coordinator persists
    /// this (module_state table) and feeds it back to `restore()` on
    /// startup.
    pub async fn snapshot(&self) -> serde_json::Value {
        let erc20_tokens = self.erc20_tokens.read().await;
        let erc721_tokens = self.erc721_tokens.read().await;
        let erc20_balances = self.erc20_balances.read().await;
        let erc721_owners = self.erc721_owners.read().await;
        let erc20_allowances = self.erc20_allowances.read().await;
        let erc721_approvals = self.erc721_approvals.read().await;
        let erc721_operators = self.erc721_operators.read().await;

        let erc20 = erc20_tokens
            .iter()
            .map(|(address, token)| {
                let balances = erc20_balances
                    .get(address)
                    .map(|holders| {
                        holders
                            .iter()
                            .map(|(holder, amount)| (holder.clone(), amount.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let allowances = erc20_allowances
                    .get(address)
                    .map(|owners| {
                        owners
                            .iter()
                            .map(|(owner, spenders)| {
                                (
                                    owner.clone(),
                                    spenders
                                        .iter()
                                        .map(|(spender, amount)| {
                                            (spender.clone(), amount.to_string())
                                        })
                                        .collect(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                (
                    address.clone(),
                    Erc20SnapshotV1 {
                        name: token.name().to_string(),
                        symbol: token.symbol().to_string(),
                        decimals: token.decimals(),
                        total_supply: token.total_supply().to_string(),
                        balances,
                        allowances,
                    },
                )
            })
            .collect();

        let erc721 = erc721_tokens
            .iter()
            .map(|(address, token)| {
                let owners = erc721_owners
                    .get(address)
                    .map(|owners| {
                        owners
                            .iter()
                            .map(|(token_id, owner)| (token_id.to_string(), owner.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                let approvals = erc721_approvals
                    .get(address)
                    .map(|approvals| {
                        approvals
                            .iter()
                            .map(|(token_id, spender)| (token_id.to_string(), spender.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                let operators = erc721_operators
                    .get(address)
                    .map(|owners| {
                        owners
                            .iter()
                            .filter_map(|(owner, ops)| {
                                let approved: Vec<String> = ops
                                    .iter()
                                    .filter(|(_, approved)| **approved)
                                    .map(|(operator, _)| operator.clone())
                                    .collect();
                                if approved.is_empty() {
                                    None
                                } else {
                                    Some((owner.clone(), approved))
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                (
                    address.clone(),
                    Erc721SnapshotV1 {
                        name: token.name().to_string(),
                        symbol: token.symbol().to_string(),
                        creator: token.creator().map(|s| s.to_string()),
                        owners,
                        approvals,
                        operators,
                    },
                )
            })
            .collect();

        // Serializing our own DTO (strings/maps/f64-free) cannot fail;
        // fall back to an empty v1 snapshot rather than panicking in RPC.
        serde_json::to_value(TokenSnapshotV1 {
            v: 1,
            erc20,
            erc721,
        })
        .unwrap_or_else(|_| json!({"v": 1, "erc20": {}, "erc721": {}}))
    }

    /// Replace ALL registry state with the contents of a snapshot
    /// previously produced by `snapshot()`. Intended to be called once
    /// at startup before serving traffic; concurrent mutations racing a
    /// restore may be overwritten by it.
    pub async fn restore(&self, v: serde_json::Value) -> Result<(), String> {
        let snap: TokenSnapshotV1 =
            serde_json::from_value(v).map_err(|e| format!("Invalid token snapshot: {}", e))?;
        if snap.v != 1 {
            return Err(format!("Unsupported token snapshot version: {}", snap.v));
        }

        // Build the replacement state fully before touching the live
        // maps, so a malformed snapshot leaves current state untouched.
        let mut new_erc20_tokens: HashMap<String, Arc<ERC20Token>> = HashMap::new();
        let mut new_erc20_balances: HashMap<String, HashMap<String, u128>> = HashMap::new();
        let mut new_erc20_allowances: HashMap<String, HashMap<String, HashMap<String, u128>>> =
            HashMap::new();
        for (address, entry) in snap.erc20 {
            // Batch 64 restore invariants: the create path derives
            // the address from the symbol (`0xTOKEN_{symbol}`), and
            // every module resolves assets through that binding. A
            // snapshot entry whose address does not match its
            // symbol (or a case-variant of a protocol-reserved
            // symbol, which users can never create and the system
            // only creates in canonical form) is a counterfeit /
            // shadow token the live paths could never have
            // produced — reject it instead of letting resolution
            // pick between two tokens claiming one symbol.
            if entry.symbol.trim().is_empty() || address != format!("0xTOKEN_{}", entry.symbol) {
                return Err(format!(
                    "ERC20 snapshot address {} does not match symbol {:?}",
                    address, entry.symbol
                ));
            }
            if Self::is_reserved_symbol(&entry.symbol)
                && entry.symbol != entry.symbol.trim().to_ascii_uppercase()
            {
                return Err(format!(
                    "ERC20 snapshot reserved symbol {:?} is not in canonical form",
                    entry.symbol
                ));
            }
            if entry.decimals > MAX_DECIMALS {
                return Err(format!(
                    "Invalid ERC20 decimals {} for {} in snapshot: must be in range 0..={}",
                    entry.decimals, address, MAX_DECIMALS
                ));
            }
            let total_supply = parse_u128(&entry.total_supply, "total_supply")?;
            let mut balances: HashMap<String, u128> = HashMap::new();
            let mut sum: u128 = 0;
            for (holder, amount) in &entry.balances {
                let amount = parse_u128(amount, "erc20 balance")?;
                sum = sum
                    .checked_add(amount)
                    .ok_or_else(|| format!("ERC20 balances overflow for {}", address))?;
                balances.insert(holder.clone(), amount);
            }
            // The core token starts with the whole supply at
            // ERC20_SUPPLY_HOLDER and only transfers move it around, so
            // balances must sum to total_supply exactly. Anything else
            // cannot be reconstructed faithfully — reject it loudly
            // instead of silently minting/burning the difference.
            if sum != total_supply {
                return Err(format!(
                    "ERC20 snapshot for {}: balances sum {} != total_supply {}",
                    address, sum, total_supply
                ));
            }
            let reserved_symbol = Self::is_reserved_symbol(&entry.symbol);
            let token = ERC20Token::new_with_decimals(
                entry.name,
                entry.symbol,
                total_supply,
                entry.decimals,
            );
            for (holder, amount) in &balances {
                if holder != ERC20_SUPPLY_HOLDER && *amount > 0 {
                    token
                        .transfer(ERC20_SUPPLY_HOLDER, holder, *amount)
                        .await
                        .map_err(|e| {
                            format!("Rebuilding ERC20 {} balance for {}: {}", address, holder, e)
                        })?;
                }
            }
            // Allowances (batch 14): parse strictly; a malformed entry
            // rejects the whole restore like a malformed balance does.
            // Zero entries are pruned to match live-state invariants.
            let mut allowances: HashMap<String, HashMap<String, u128>> = HashMap::new();
            // Batch 64: the live allowance path rejects reserved
            // tokens and system/zero delegators entirely
            // (`check_allowance_path_allowed`), so a snapshot
            // carrying such an allowance is phantom delegation
            // over escrow/reserve balances.
            if reserved_symbol && !entry.allowances.is_empty() {
                return Err(format!(
                    "ERC20 snapshot for {}: protocol-reserved token cannot carry allowances",
                    address
                ));
            }
            for (owner, spenders) in &entry.allowances {
                if owner.trim().is_empty()
                    || owner.starts_with("system:")
                    || owner == ERC20_SUPPLY_HOLDER
                {
                    return Err(format!(
                        "ERC20 snapshot for {}: allowance owner {:?} cannot delegate",
                        address, owner
                    ));
                }
                let mut parsed_spenders: HashMap<String, u128> = HashMap::new();
                for (spender, amount) in spenders {
                    if spender.trim().is_empty() {
                        return Err(format!(
                            "ERC20 snapshot for {}: empty allowance spender",
                            address
                        ));
                    }
                    let amount = parse_u128(amount, "erc20 allowance")?;
                    if amount > 0 {
                        parsed_spenders.insert(spender.clone(), amount);
                    }
                }
                if !parsed_spenders.is_empty() {
                    allowances.insert(owner.clone(), parsed_spenders);
                }
            }
            new_erc20_tokens.insert(address.clone(), Arc::new(token));
            new_erc20_allowances.insert(address.clone(), allowances);
            new_erc20_balances.insert(address, balances);
        }

        let mut new_erc721_tokens: HashMap<String, Arc<ERC721Token>> = HashMap::new();
        let mut new_erc721_owners: HashMap<String, HashMap<u128, String>> = HashMap::new();
        let mut new_erc721_approvals: HashMap<String, HashMap<u128, String>> = HashMap::new();
        let mut new_erc721_operators: HashMap<String, HashMap<String, HashMap<String, bool>>> =
            HashMap::new();
        for (address, entry) in snap.erc721 {
            // Batch 64: same address<->symbol binding as ERC20
            // (create derives `0xNFT_{symbol}`); a mismatched or
            // case-variant-reserved collection is counterfeit.
            if entry.symbol.trim().is_empty() || address != format!("0xNFT_{}", entry.symbol) {
                return Err(format!(
                    "ERC721 snapshot address {} does not match symbol {:?}",
                    address, entry.symbol
                ));
            }
            if Self::is_reserved_symbol(&entry.symbol)
                && entry.symbol != entry.symbol.trim().to_ascii_uppercase()
            {
                return Err(format!(
                    "ERC721 snapshot reserved symbol {:?} is not in canonical form",
                    entry.symbol
                ));
            }
            let reserved = Self::is_reserved_symbol(&entry.symbol);
            let token = ERC721Token::new_with_creator(entry.name, entry.symbol, entry.creator);
            let mut owners: HashMap<u128, String> = HashMap::new();
            for (token_id, owner) in &entry.owners {
                if owner.trim().is_empty() {
                    return Err(format!(
                        "ERC721 snapshot for {}: token {} has empty owner",
                        address, token_id
                    ));
                }
                let token_id = parse_u128(token_id, "erc721 token_id")?;
                token.mint(token_id, owner.clone()).await.map_err(|e| {
                    format!("Rebuilding ERC721 {} token {}: {}", address, token_id, e)
                })?;
                owners.insert(token_id, owner.clone());
            }
            // Approvals/operators (batch 15): parse strictly against
            // the same invariants the live paths enforce; anything the
            // live paths could never have produced rejects the whole
            // restore, like a malformed balance does.
            if reserved && (!entry.approvals.is_empty() || !entry.operators.is_empty()) {
                return Err(format!(
                    "ERC721 snapshot for {}: protocol-reserved collection cannot carry approvals/operators",
                    address
                ));
            }
            let mut approvals: HashMap<u128, String> = HashMap::new();
            for (token_id, spender) in &entry.approvals {
                let token_id = parse_u128(token_id, "erc721 approval token_id")?;
                let owner = owners.get(&token_id).ok_or_else(|| {
                    format!(
                        "ERC721 snapshot for {}: approval for nonexistent token {}",
                        address, token_id
                    )
                })?;
                Self::check_nft_delegator(owner).map_err(|e| {
                    format!("ERC721 snapshot for {} token {}: {}", address, token_id, e)
                })?;
                Self::check_nft_delegatee(spender, "spender").map_err(|e| {
                    format!("ERC721 snapshot for {} token {}: {}", address, token_id, e)
                })?;
                if spender == owner {
                    return Err(format!(
                        "ERC721 snapshot for {} token {}: spender is the current owner",
                        address, token_id
                    ));
                }
                approvals.insert(token_id, spender.clone());
            }
            let mut operators: HashMap<String, HashMap<String, bool>> = HashMap::new();
            for (owner, ops) in &entry.operators {
                Self::check_nft_delegator(owner)
                    .map_err(|e| format!("ERC721 snapshot for {}: {}", address, e))?;
                let mut parsed: HashMap<String, bool> = HashMap::new();
                for operator in ops {
                    Self::check_nft_delegatee(operator, "operator")
                        .map_err(|e| format!("ERC721 snapshot for {}: {}", address, e))?;
                    if operator == owner {
                        return Err(format!(
                            "ERC721 snapshot for {}: operator is the owner {}",
                            address, owner
                        ));
                    }
                    if parsed.insert(operator.clone(), true).is_some() {
                        return Err(format!(
                            "ERC721 snapshot for {}: duplicate operator {} for {}",
                            address, operator, owner
                        ));
                    }
                }
                if !parsed.is_empty() {
                    operators.insert(owner.clone(), parsed);
                }
            }
            new_erc721_tokens.insert(address.clone(), Arc::new(token));
            new_erc721_approvals.insert(address.clone(), approvals);
            new_erc721_operators.insert(address.clone(), operators);
            new_erc721_owners.insert(address, owners);
        }

        // Swap atomically with respect to registry operations (they all
        // take at least one of these locks, in this order).
        let mut erc20_tokens = self.erc20_tokens.write().await;
        let mut erc721_tokens = self.erc721_tokens.write().await;
        let mut erc20_balances = self.erc20_balances.write().await;
        let mut erc721_owners = self.erc721_owners.write().await;
        let mut erc20_allowances = self.erc20_allowances.write().await;
        let mut erc721_approvals = self.erc721_approvals.write().await;
        let mut erc721_operators = self.erc721_operators.write().await;
        *erc20_tokens = new_erc20_tokens;
        *erc721_tokens = new_erc721_tokens;
        *erc20_balances = new_erc20_balances;
        *erc721_owners = new_erc721_owners;
        *erc20_allowances = new_erc20_allowances;
        *erc721_approvals = new_erc721_approvals;
        *erc721_operators = new_erc721_operators;
        Ok(())
    }

    /// Create new ERC20 or ERC721 token (rejects protocol-reserved symbols).
    pub async fn create_token(&self, req: CreateTokenRequest) -> Result<serde_json::Value, String> {
        self.create_token_inner(req, false).await
    }

    /// Create a system-reserved token (e.g. ZRAXD at boot/genesis initialization).
    pub async fn create_system_token(
        &self,
        req: CreateTokenRequest,
    ) -> Result<serde_json::Value, String> {
        self.create_token_inner(req, true).await
    }

    async fn create_token_inner(
        &self,
        req: CreateTokenRequest,
        is_system_init: bool,
    ) -> Result<serde_json::Value, String> {
        if !is_system_init {
            let sym_upper = req.symbol.trim().to_ascii_uppercase();
            // ZRAXD/ZRAX plus the canonical bridged assets (USDC/USDT/WETH):
            // nobody may front-run a counterfeit token the stablecoin or
            // DEX would later treat as the real one.
            if matches!(sym_upper.as_str(), "ZRAXD" | "ZRAX" | "WZRAX")
                || crate::rpc::bridge::is_canonical_bridge_symbol(&sym_upper)
            {
                return Err(format!(
                    "Token symbol '{}' is reserved by the protocol",
                    req.symbol
                ));
            }
        }
        match req.token_type.as_str() {
            "ERC20" => {
                let decimals = req.decimals.unwrap_or(DEFAULT_DECIMALS);
                if decimals > MAX_DECIMALS {
                    return Err(format!(
                        "Invalid token decimals {}: must be in range 0..={}",
                        decimals, MAX_DECIMALS
                    ));
                }
                // Use symbol as address for simplicity (in production, generate proper address)
                let token_address = format!("0xTOKEN_{}", req.symbol);

                let mut tokens = self.erc20_tokens.write().await;
                if tokens.contains_key(&token_address) {
                    // Previously this silently overwrote the existing
                    // token, destroying its balance ledger. Reject.
                    return Err(format!("ERC20 token already exists: {}", token_address));
                }
                let token = Arc::new(ERC20Token::new_with_decimals(
                    req.name.clone(),
                    req.symbol.clone(),
                    req.total_supply,
                    decimals,
                ));
                tokens.insert(token_address.clone(), token.clone());

                // Credit initial supply to creator (phase 3) so signed
                // transfers work; core token starts at supply holder, so
                // move it in core too to keep shadow == core.
                let supply_holder = req
                    .creator
                    .clone()
                    .unwrap_or_else(|| ERC20_SUPPLY_HOLDER.to_string());
                if supply_holder != ERC20_SUPPLY_HOLDER && req.total_supply > 0 {
                    token
                        .transfer(ERC20_SUPPLY_HOLDER, &supply_holder, req.total_supply)
                        .await?;
                }
                let mut balances = self.erc20_balances.write().await;
                let mut holders = HashMap::new();
                holders.insert(supply_holder, req.total_supply);
                balances.insert(token_address.clone(), holders);

                Ok(json!({
                    "success": true,
                    "token_type": "ERC20",
                    "token_address": token_address,
                    "name": req.name,
                    "symbol": req.symbol,
                    "decimals": decimals,
                    "total_supply": req.total_supply.to_string(),
                    "message": "ERC20 token created successfully"
                }))
            }
            "ERC721" => {
                let token_address = format!("0xNFT_{}", req.symbol);

                let mut tokens = self.erc721_tokens.write().await;
                if tokens.contains_key(&token_address) {
                    return Err(format!("ERC721 token already exists: {}", token_address));
                }
                let token = Arc::new(ERC721Token::new_with_creator(
                    req.name.clone(),
                    req.symbol.clone(),
                    req.creator.clone(),
                ));
                tokens.insert(token_address.clone(), token);

                let mut owners = self.erc721_owners.write().await;
                owners.insert(token_address.clone(), HashMap::new());
                let mut approvals = self.erc721_approvals.write().await;
                approvals.insert(token_address.clone(), HashMap::new());
                let mut operators = self.erc721_operators.write().await;
                operators.insert(token_address.clone(), HashMap::new());

                Ok(json!({
                    "success": true,
                    "token_type": "ERC721",
                    "token_address": token_address,
                    "name": req.name,
                    "symbol": req.symbol,
                    "message": "ERC721 (NFT) token created successfully"
                }))
            }
            _ => Err(format!(
                "Invalid token type: {}. Use 'ERC20' or 'ERC721'",
                req.token_type
            )),
        }
    }

    /// Get ERC20 token balance
    pub async fn get_erc20_balance(
        &self,
        token_address: &str,
        owner: &str,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc20_tokens.read().await;

        if let Some(token) = tokens.get(token_address) {
            let balance = token.balance_of(owner).await;
            Ok(json!({
                "token_address": token_address,
                "owner": owner,
                "balance": balance.to_string(),
                "symbol": token.symbol(),
                "name": token.name(),
                "decimals": token.decimals()
            }))
        } else {
            Err(format!("ERC20 token not found: {}", token_address))
        }
    }

    /// Account boundary for direct user-facing token transfers. Protocol
    /// escrow and supply-holder balances are controlled by their module
    /// accounting, not by ordinary transfers. Dedicated module handlers
    /// retain the internal transfer_asset / transfer_erc20 path.
    fn check_user_token_account(account: &str, role: &str) -> Result<(), String> {
        if account.trim().is_empty() {
            return Err(format!("{} must not be empty", role));
        }
        if account.starts_with("system:") || account == ERC20_SUPPLY_HOLDER {
            return Err(format!("403: reserved protocol account cannot be {}", role));
        }
        Ok(())
    }

    pub async fn transfer_user_erc20(
        &self,
        token_address: &str,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<serde_json::Value, String> {
        Self::check_user_token_account(from, "sender")?;
        Self::check_user_token_account(to, "recipient")?;
        self.transfer_erc20(token_address, from, to, amount).await
    }

    /// Transfer ERC20 tokens. The core token checks the sender's token
    /// balance and rejects overdrafts; the shadow ledger is updated only
    /// after the core transfer succeeds, under the shadow write lock so
    /// a concurrent snapshot cannot observe one without the other.
    pub async fn transfer_erc20(
        &self,
        token_address: &str,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc20_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC20 token not found: {}", token_address))?
            .clone();

        let mut balances = self.erc20_balances.write().await;
        // Balance check happens inside core transfer; on error nothing
        // (core or shadow) has changed.
        token.transfer(from, to, amount).await?;

        let holders = balances.entry(token_address.to_string()).or_default();
        let from_balance = holders.get(from).copied().unwrap_or(0);
        holders.insert(from.to_string(), from_balance.saturating_sub(amount));
        let to_balance = holders.get(to).copied().unwrap_or(0);
        holders.insert(to.to_string(), to_balance.saturating_add(amount));

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "from": from,
            "to": to,
            "amount": amount.to_string(),
            "decimals": token.decimals(),
            "message": "ERC20 transfer successful"
        }))
    }

    /// Protocol-reserved symbols (same set `create_token` rejects for
    /// users: ZRAXD/ZRAX/WZRAX + canonical bridged USDC/USDT/WETH).
    fn is_reserved_symbol(symbol: &str) -> bool {
        let sym_upper = symbol.trim().to_ascii_uppercase();
        matches!(sym_upper.as_str(), "ZRAXD" | "ZRAX" | "WZRAX")
            || crate::rpc::bridge::is_canonical_bridge_symbol(&sym_upper)
    }

    /// Guard for the batch-14 allowance path. Plain `transfer_erc20`
    /// deliberately has no reserved-symbol guard (stablecoin/bridge
    /// move ZRAXD/WZRAX/USDC internally), but approve/transferFrom is a
    /// new user-facing delegation path: reserved system tokens are
    /// excluded from it entirely, and system escrow / zero supply-holder
    /// accounts can never be the delegating owner. Stricter than the
    /// plain transfer path, never weaker.
    fn check_allowance_path_allowed(
        token: &ERC20Token,
        token_address: &str,
        owner: &str,
    ) -> Result<(), String> {
        if Self::is_reserved_symbol(token.symbol()) {
            return Err(format!(
                "403: token {} ({}) is protocol-reserved and cannot be approved or spent via allowance",
                token_address,
                token.symbol()
            ));
        }
        if owner.trim().is_empty() {
            return Err("owner must not be empty".to_string());
        }
        if owner.starts_with("system:") || owner == ERC20_SUPPLY_HOLDER {
            return Err(format!(
                "403: account {} cannot delegate via allowance",
                owner
            ));
        }
        Ok(())
    }

    /// ERC-20-like approve: set (replace, never add to) the allowance
    /// `spender` may spend from `owner`. Amount may exceed the owner's
    /// balance (standard ERC-20 semantics; transferFrom still checks
    /// balance). Approving 0 revokes. Caller authentication is the
    /// signed-request layer: `POST /token/approve` binds signer ==
    /// `owner` (see `core::auth::actor_for_path`).
    pub async fn approve_erc20(
        &self,
        token_address: &str,
        owner: &str,
        spender: &str,
        amount: u128,
    ) -> Result<serde_json::Value, String> {
        if spender.trim().is_empty() {
            return Err("spender must not be empty".to_string());
        }
        let tokens = self.erc20_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC20 token not found: {}", token_address))?
            .clone();
        Self::check_allowance_path_allowed(&token, token_address, owner)?;

        let mut allowances = self.erc20_allowances.write().await;
        let owners = allowances.entry(token_address.to_string()).or_default();
        if amount == 0 {
            if let Some(spenders) = owners.get_mut(owner) {
                spenders.remove(spender);
                if spenders.is_empty() {
                    owners.remove(owner);
                }
            }
        } else {
            owners
                .entry(owner.to_string())
                .or_default()
                .insert(spender.to_string(), amount);
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "owner": owner,
            "spender": spender,
            "allowance": amount.to_string(),
            "decimals": token.decimals(),
            "message": "ERC20 approve successful"
        }))
    }

    /// Current allowance `spender` may still spend from `owner`
    /// (0 if none). Read-only.
    pub async fn get_erc20_allowance(
        &self,
        token_address: &str,
        owner: &str,
        spender: &str,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc20_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC20 token not found: {}", token_address))?;
        let allowances = self.erc20_allowances.read().await;
        let allowance = allowances
            .get(token_address)
            .and_then(|owners| owners.get(owner))
            .and_then(|spenders| spenders.get(spender))
            .copied()
            .unwrap_or(0);
        Ok(json!({
            "token_address": token_address,
            "owner": owner,
            "spender": spender,
            "allowance": allowance.to_string(),
            "symbol": token.symbol(),
            "decimals": token.decimals()
        }))
    }

    /// ERC-20-like transferFrom: `spender` moves `amount` from `from`
    /// to `to`, requiring allowance(from, spender) >= amount and
    /// balance(from) >= amount. The allowance is decremented by
    /// exactly `amount` (including self-transfers and spender == from;
    /// no infinite-allowance or self exemption). Any failure changes
    /// nothing: allowance is checked under its write lock (serializing
    /// concurrent spends of the same allowance) before the core
    /// transfer, and shadow balance + allowance update only after the
    /// core transfer succeeds. Zero amount is a no-op success that
    /// leaves the allowance untouched. Caller authentication is the
    /// signed-request layer: `POST /token/transfer-from` binds
    /// signer == `spender`.
    pub async fn transfer_from_erc20(
        &self,
        token_address: &str,
        spender: &str,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<serde_json::Value, String> {
        Self::check_user_token_account(spender, "spender")?;
        Self::check_user_token_account(to, "recipient")?;
        let tokens = self.erc20_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC20 token not found: {}", token_address))?
            .clone();
        Self::check_allowance_path_allowed(&token, token_address, from)?;

        let mut balances = self.erc20_balances.write().await;
        let mut allowances = self.erc20_allowances.write().await;

        let current_allowance = allowances
            .get(token_address)
            .and_then(|owners| owners.get(from))
            .and_then(|spenders| spenders.get(spender))
            .copied()
            .unwrap_or(0);
        if current_allowance < amount {
            return Err(format!(
                "Insufficient allowance: {} approved, {} requested",
                current_allowance, amount
            ));
        }

        if amount > 0 {
            // Core checks balance and rejects overdrafts; on error
            // neither shadow balances nor the allowance have changed.
            token.transfer(from, to, amount).await?;

            let holders = balances.entry(token_address.to_string()).or_default();
            let from_balance = holders.get(from).copied().unwrap_or(0);
            holders.insert(from.to_string(), from_balance.saturating_sub(amount));
            let to_balance = holders.get(to).copied().unwrap_or(0);
            holders.insert(to.to_string(), to_balance.saturating_add(amount));

            let remaining = current_allowance - amount;
            let owners = allowances.entry(token_address.to_string()).or_default();
            if remaining == 0 {
                if let Some(spenders) = owners.get_mut(from) {
                    spenders.remove(spender);
                    if spenders.is_empty() {
                        owners.remove(from);
                    }
                }
            } else if let Some(spenders) = owners.get_mut(from) {
                spenders.insert(spender.to_string(), remaining);
            }
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "spender": spender,
            "from": from,
            "to": to,
            "amount": amount.to_string(),
            "remaining_allowance": (current_allowance - amount).to_string(),
            "decimals": token.decimals(),
            "message": "ERC20 transferFrom successful"
        }))
    }

    // ===== Phase 5: non-native leg support for DEX/lending =====
    //
    // Other modules name a non-native asset by its token *symbol*
    // (e.g. pool "ZRAX-DEMO", lending asset "DEMO") or, equivalently,
    // by its token address ("0xTOKEN_DEMO"). `resolve_erc20` maps
    // either form to the canonical token address and fails if no such
    // ERC20 exists — modules must not invent ledger-only balances for
    // unknown assets. Escrow holders are the modules' existing
    // `system:...` account strings; token balances for them are
    // observable via GET /token/balance/{token_address}/{holder}.

    /// Resolve a symbol or token address to the canonical ERC20
    /// token address (`0xTOKEN_{symbol}`).
    pub async fn resolve_erc20(&self, asset: &str) -> Result<String, String> {
        let tokens = self.erc20_tokens.read().await;
        if tokens.contains_key(asset) {
            return Ok(asset.to_string());
        }
        let by_symbol = format!("0xTOKEN_{}", asset);
        if tokens.contains_key(&by_symbol) {
            return Ok(by_symbol);
        }
        Err(format!(
            "unknown non-native asset {:?}: no ERC20 token with that symbol/address (create it via POST /token/create first)",
            asset
        ))
    }

    /// Return token decimals for an asset: `NATIVE_DECIMALS` (12) for
    /// native ZRAX, or the ERC20 metadata `decimals` for a registered
    /// token (by symbol or `0xTOKEN_{symbol}` address).
    #[allow(dead_code)]
    pub async fn token_decimals(&self, asset: &str) -> Result<u8, String> {
        if asset.eq_ignore_ascii_case("ZRAX") {
            return Ok(NATIVE_DECIMALS);
        }
        let addr = self.resolve_erc20(asset).await?;
        let tokens = self.erc20_tokens.read().await;
        tokens
            .get(&addr)
            .map(|t| t.decimals())
            .ok_or_else(|| format!("ERC20 token not found: {}", addr))
    }

    pub async fn erc20_decimals(&self, asset: &str) -> Result<u8, String> {
        self.token_decimals(asset).await
    }
    pub async fn asset_decimals(&self, asset: &str) -> Result<u8, String> {
        self.token_decimals(asset).await
    }

    /// Return token decimals for an asset, falling back to
    /// `DEFAULT_DECIMALS` (12) if the token is not yet registered.
    pub async fn asset_decimals_or_default(&self, asset: &str) -> u8 {
        if asset.eq_ignore_ascii_case("ZRAX") {
            return NATIVE_DECIMALS;
        }
        let tokens = self.erc20_tokens.read().await;
        if let Some(t) = tokens.get(asset) {
            return t.decimals();
        }
        let by_symbol = format!("0xTOKEN_{}", asset);
        if let Some(t) = tokens.get(&by_symbol) {
            return t.decimals();
        }
        DEFAULT_DECIMALS
    }

    /// Floating-point scale factor `10^decimals`.
    pub fn scale_factor(decimals: u8) -> f64 {
        10f64.powi(decimals as i32)
    }

    /// Integer scale factor `10^decimals` for `0..=18`.
    #[allow(dead_code)]
    pub fn unit_scale_u128(decimals: u8) -> u128 {
        10u128.pow(decimals as u32)
    }

    /// Convert base-unit `amount` between `from_decimals` and `to_decimals`
    /// using exact integer arithmetic.
    #[allow(dead_code)]
    pub fn convert_decimals(
        amount: u128,
        from_decimals: u8,
        to_decimals: u8,
    ) -> Result<u128, String> {
        if from_decimals > MAX_DECIMALS || to_decimals > MAX_DECIMALS {
            return Err(format!(
                "Invalid token decimals ({} -> {}): must be in range 0..={}",
                from_decimals, to_decimals, MAX_DECIMALS
            ));
        }
        if from_decimals == to_decimals {
            return Ok(amount);
        }
        if to_decimals > from_decimals {
            let factor = Self::unit_scale_u128(to_decimals - from_decimals);
            amount
                .checked_mul(factor)
                .ok_or_else(|| "Overflow converting token decimals".to_string())
        } else {
            let factor = Self::unit_scale_u128(from_decimals - to_decimals);
            Ok(amount / factor)
        }
    }

    /// Raw ERC20 balance of `owner` (0 if never held any).
    pub async fn erc20_balance_amount(
        &self,
        token_address: &str,
        owner: &str,
    ) -> Result<u128, String> {
        let tokens = self.erc20_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC20 token not found: {}", token_address))?;
        Ok(token.balance_of(owner).await)
    }

    /// Move ERC20 `amount` of `asset` (symbol or address) between
    /// holders with a real balance check. Thin wrapper over
    /// `transfer_erc20` (core + shadow ledger stay in sync, and the
    /// token snapshot persists the result). Zero amounts are a no-op.
    pub async fn transfer_asset(
        &self,
        asset: &str,
        from: &str,
        to: &str,
        amount: u128,
    ) -> Result<(), String> {
        if amount == 0 {
            return Ok(());
        }
        let token_address = self.resolve_erc20(asset).await?;
        self.transfer_erc20(&token_address, from, to, amount)
            .await
            .map(|_| ())
            .map_err(|e| {
                format!(
                    "token transfer of {} {} from {} to {} failed: {}",
                    amount, asset, from, to, e
                )
            })
    }

    /// Mint ERC721 (NFT): if the collection recorded a `creator`, only
    /// that creator may mint new token_ids into it.
    pub async fn mint_nft(&self, req: MintNFTRequest) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(&req.token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", req.token_address))?
            .clone();

        if let Some(expected_creator) = token.creator() {
            if req.creator.as_deref() != Some(expected_creator) {
                return Err(format!(
                    "403: only collection creator {} can mint NFTs in {}",
                    expected_creator, req.token_address
                ));
            }
        }

        let mut owners = self.erc721_owners.write().await;
        // Core mint rejects duplicate token_ids; shadow updated only on success.
        token.mint(req.token_id, req.owner.clone()).await?;
        owners
            .entry(req.token_address.clone())
            .or_default()
            .insert(req.token_id, req.owner.clone());

        Ok(json!({
            "success": true,
            "token_address": req.token_address,
            "token_id": req.token_id,
            "owner": req.owner,
            "message": "NFT minted successfully"
        }))
    }

    /// Get NFT owner
    pub async fn get_nft_owner(
        &self,
        token_address: &str,
        token_id: u128,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;

        if let Some(token) = tokens.get(token_address) {
            if let Some(owner) = token.owner_of(token_id).await {
                Ok(json!({
                    "token_address": token_address,
                    "token_id": token_id,
                    "owner": owner
                }))
            } else {
                Err(format!("NFT #{} not found", token_id))
            }
        } else {
            Err(format!("ERC721 token not found: {}", token_address))
        }
    }

    /// Transfer NFT after verifying `from` is the current owner.
    /// Any per-token approval is cleared (ERC-721 semantics, batch
    /// 15): a spender approved by the previous owner must not retain
    /// rights over the new owner's token. Operator approvals are
    /// per-owner and unaffected.
    pub async fn transfer_nft(
        &self,
        token_address: &str,
        from: &str,
        token_id: u128,
        to: String,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", token_address))?
            .clone();

        let mut owners = self.erc721_owners.write().await;
        let mut approvals = self.erc721_approvals.write().await;
        token.transfer(token_id, from, to.clone()).await?;
        owners
            .entry(token_address.to_string())
            .or_default()
            .insert(token_id, to.clone());
        if let Some(collection) = approvals.get_mut(token_address) {
            collection.remove(&token_id);
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "token_id": token_id,
            "from": from,
            "new_owner": to,
            "message": "NFT transferred successfully"
        }))
    }

    /// Guard for the batch-15 NFT approval path, mirroring the
    /// batch-14 allowance guard: plain `transfer_nft` deliberately
    /// has no reserved-symbol guard (internal escrow moves stay
    /// possible), but approve/setApprovalForAll/transferFrom is a
    /// new user-facing delegation path, so protocol-reserved
    /// collections are excluded from it entirely. Stricter than the
    /// plain transfer path, never weaker.
    fn check_nft_approval_path_allowed(
        token: &ERC721Token,
        token_address: &str,
    ) -> Result<(), String> {
        if Self::is_reserved_symbol(token.symbol()) {
            return Err(format!(
                "403: token {} ({}) is protocol-reserved and cannot be approved or spent via NFT approval",
                token_address,
                token.symbol()
            ));
        }
        Ok(())
    }

    /// The delegating owner must be a real user account: system
    /// escrow / zero supply-holder accounts can never delegate
    /// (mirrors `check_allowance_path_allowed`).
    fn check_nft_delegator(owner: &str) -> Result<(), String> {
        if owner.trim().is_empty() {
            return Err("owner must not be empty".to_string());
        }
        if owner.starts_with("system:") || owner == ERC20_SUPPLY_HOLDER {
            return Err(format!(
                "403: account {} cannot delegate via NFT approval",
                owner
            ));
        }
        Ok(())
    }

    /// A spender/operator/recipient on the approval path must be a
    /// real user account, never empty, a system escrow, or the zero
    /// supply-holder (approving/transferring into those would strand
    /// or silently escrow the token).
    fn check_nft_delegatee(account: &str, what: &str) -> Result<(), String> {
        if account.trim().is_empty() {
            return Err(format!("{} must not be empty", what));
        }
        if account.starts_with("system:") || account == ERC20_SUPPLY_HOLDER {
            return Err(format!(
                "403: account {} cannot be {} via NFT approval",
                account, what
            ));
        }
        Ok(())
    }

    /// ERC-721-like approve: set (replace) the approved spender for
    /// one token, or clear it with `spender: None`. Only the current
    /// owner or an operator approved-for-all by the owner may call
    /// this (`caller` is bound to the signed-request signer by
    /// `core::auth::actor_for_path` for `POST /nft/approve`).
    /// Nonexistent tokens and non-owner/non-operator callers are
    /// rejected with no state change.
    pub async fn approve_nft(
        &self,
        token_address: &str,
        caller: &str,
        token_id: u128,
        spender: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        if let Some(spender) = spender {
            Self::check_nft_delegatee(spender, "spender")?;
        }
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", token_address))?
            .clone();
        Self::check_nft_approval_path_allowed(&token, token_address)?;

        // Owners write lock serializes against transfers/approvals
        // of the same token, so the ownership check and the approval
        // write are atomic with respect to registry operations.
        let owners = self.erc721_owners.write().await;
        let owner = owners
            .get(token_address)
            .and_then(|collection| collection.get(&token_id))
            .cloned()
            .ok_or_else(|| format!("NFT #{} not found", token_id))?;
        Self::check_nft_delegator(&owner)?;
        if let Some(spender) = spender {
            if spender == owner {
                return Err(format!(
                    "spender {} is already the owner of NFT #{}",
                    spender, token_id
                ));
            }
        }

        let mut approvals = self.erc721_approvals.write().await;
        let operators = self.erc721_operators.read().await;
        let caller_is_operator = operators
            .get(token_address)
            .and_then(|by_owner| by_owner.get(&owner))
            .and_then(|ops| ops.get(caller))
            .copied()
            .unwrap_or(false);
        if caller != owner && !caller_is_operator {
            return Err(format!(
                "403: caller {} is neither the owner ({}) nor an approved operator for NFT #{}",
                caller, owner, token_id
            ));
        }

        let collection = approvals.entry(token_address.to_string()).or_default();
        match spender {
            Some(spender) => {
                collection.insert(token_id, spender.to_string());
            }
            None => {
                collection.remove(&token_id);
            }
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "token_id": token_id,
            "owner": owner,
            "caller": caller,
            "approved": spender,
            "message": "NFT approve successful"
        }))
    }

    /// Currently approved spender for one token (`null` if none).
    /// Read-only; nonexistent tokens are an error, mirroring
    /// `get_nft_owner`.
    pub async fn get_nft_approved(
        &self,
        token_address: &str,
        token_id: u128,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        if !tokens.contains_key(token_address) {
            return Err(format!("ERC721 token not found: {}", token_address));
        }
        let owners = self.erc721_owners.read().await;
        if !owners
            .get(token_address)
            .map(|collection| collection.contains_key(&token_id))
            .unwrap_or(false)
        {
            return Err(format!("NFT #{} not found", token_id));
        }
        let approvals = self.erc721_approvals.read().await;
        let approved = approvals
            .get(token_address)
            .and_then(|collection| collection.get(&token_id))
            .cloned();
        Ok(json!({
            "token_address": token_address,
            "token_id": token_id,
            "approved": approved
        }))
    }

    /// ERC-721-like setApprovalForAll: grant/revoke `operator` over
    /// all of `owner`'s tokens in this collection. `owner` is bound
    /// to the signed-request signer (`POST /nft/set-approval-for-all`),
    /// so nobody can grant operators over someone else's tokens.
    pub async fn set_approval_for_all_nft(
        &self,
        token_address: &str,
        owner: &str,
        operator: &str,
        approved: bool,
    ) -> Result<serde_json::Value, String> {
        Self::check_nft_delegator(owner)?;
        Self::check_nft_delegatee(operator, "operator")?;
        if operator == owner {
            return Err(format!(
                "operator {} is the owner; self-approval-for-all is not allowed",
                operator
            ));
        }
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", token_address))?
            .clone();
        Self::check_nft_approval_path_allowed(&token, token_address)?;

        let mut operators = self.erc721_operators.write().await;
        let by_owner = operators.entry(token_address.to_string()).or_default();
        if approved {
            by_owner
                .entry(owner.to_string())
                .or_default()
                .insert(operator.to_string(), true);
        } else if let Some(ops) = by_owner.get_mut(owner) {
            ops.remove(operator);
            if ops.is_empty() {
                by_owner.remove(owner);
            }
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "owner": owner,
            "operator": operator,
            "approved": approved,
            "message": "NFT setApprovalForAll successful"
        }))
    }

    /// Whether `operator` is approved-for-all by `owner`. Read-only.
    pub async fn is_approved_for_all_nft(
        &self,
        token_address: &str,
        owner: &str,
        operator: &str,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        if !tokens.contains_key(token_address) {
            return Err(format!("ERC721 token not found: {}", token_address));
        }
        let operators = self.erc721_operators.read().await;
        let approved = operators
            .get(token_address)
            .and_then(|by_owner| by_owner.get(owner))
            .and_then(|ops| ops.get(operator))
            .copied()
            .unwrap_or(false);
        Ok(json!({
            "token_address": token_address,
            "owner": owner,
            "operator": operator,
            "approved": approved
        }))
    }

    /// ERC-721-like transferFrom: `spender` moves token `token_id`
    /// from `from` to `to`. Requires the token to exist, `from` to
    /// be its current owner, and `spender` to be the owner, the
    /// per-token approved spender, or an operator of `from`
    /// (`spender` is bound to the signed-request signer for
    /// `POST /nft/transfer-from`). The per-token approval is cleared
    /// on success; operator approvals persist. Any failure changes
    /// nothing: all checks run under the owners/approvals write
    /// locks (serializing concurrent spends of the same approval)
    /// before the core transfer, which re-verifies ownership.
    pub async fn transfer_from_nft(
        &self,
        token_address: &str,
        spender: &str,
        from: &str,
        to: &str,
        token_id: u128,
    ) -> Result<serde_json::Value, String> {
        Self::check_nft_delegatee(spender, "spender")?;
        Self::check_nft_delegatee(to, "recipient")?;
        Self::check_nft_delegator(from)?;
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", token_address))?
            .clone();
        Self::check_nft_approval_path_allowed(&token, token_address)?;

        let mut owners = self.erc721_owners.write().await;
        let owner = owners
            .get(token_address)
            .and_then(|collection| collection.get(&token_id))
            .cloned()
            .ok_or_else(|| format!("NFT #{} not found", token_id))?;
        if owner != from {
            return Err(format!(
                "403: from {} is not the owner ({}) of NFT #{}",
                from, owner, token_id
            ));
        }

        let mut approvals = self.erc721_approvals.write().await;
        let operators = self.erc721_operators.read().await;
        let approved_spender = approvals
            .get(token_address)
            .and_then(|collection| collection.get(&token_id))
            .cloned();
        let spender_is_operator = operators
            .get(token_address)
            .and_then(|by_owner| by_owner.get(from))
            .and_then(|ops| ops.get(spender))
            .copied()
            .unwrap_or(false);
        if spender != from && approved_spender.as_deref() != Some(spender) && !spender_is_operator {
            return Err(format!(
                "403: spender {} is neither the owner, the approved spender, nor an operator for NFT #{}",
                spender, token_id
            ));
        }

        // Core re-verifies existence + ownership; on error neither
        // the shadow owner nor the approval has changed.
        token.transfer(token_id, from, to.to_string()).await?;
        owners
            .entry(token_address.to_string())
            .or_default()
            .insert(token_id, to.to_string());
        if let Some(collection) = approvals.get_mut(token_address) {
            collection.remove(&token_id);
        }

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "token_id": token_id,
            "spender": spender,
            "from": from,
            "new_owner": to,
            "message": "NFT transferFrom successful"
        }))
    }

    /// List all ERC20 tokens
    pub async fn list_erc20_tokens(&self) -> Result<serde_json::Value, String> {
        let tokens = self.erc20_tokens.read().await;

        let token_list: Vec<serde_json::Value> = tokens
            .iter()
            .map(|(address, token)| {
                json!({
                    "address": address,
                    "name": token.name(),
                    "symbol": token.symbol(),
                    "decimals": token.decimals(),
                    "total_supply": token.total_supply().to_string()
                })
            })
            .collect();

        Ok(json!({
            "tokens": token_list,
            "count": token_list.len()
        }))
    }

    /// List all ERC721 (NFT) collections
    pub async fn list_nft_collections(&self) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;

        let nft_list: Vec<serde_json::Value> = tokens
            .iter()
            .map(|(address, token)| {
                json!({
                    "address": address,
                    "name": token.name(),
                    "symbol": token.symbol(),
                })
            })
            .collect();

        Ok(json!({
            "collections": nft_list,
            "count": nft_list.len()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> TokenRegistry {
        TokenRegistry::new(Arc::new(WorldState::new_in_memory()))
    }

    async fn balance(reg: &TokenRegistry, token: &str, owner: &str) -> String {
        reg.get_erc20_balance(token, owner).await.unwrap()["balance"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn public_token_transfer_preserves_module_account_boundary() {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: None,
            name: "Fixture Token".into(),
            symbol: "BOUND".into(),
            total_supply: 1000,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        let asset = "0xTOKEN_BOUND";
        // Module-owned custody and ordinary transfers remain separate.
        reg.transfer_erc20(asset, ERC20_SUPPLY_HOLDER, "alice", 300)
            .await
            .unwrap();
        reg.transfer_user_erc20(asset, "alice", "bob", 50)
            .await
            .unwrap();
        assert_eq!(balance(&reg, asset, "alice").await, "250");
        assert_eq!(balance(&reg, asset, "bob").await, "50");
        let escrow = "system:fixture:escrow";
        assert!(reg
            .transfer_user_erc20(asset, "alice", escrow, 20)
            .await
            .is_err());
        assert_eq!(balance(&reg, asset, "alice").await, "250");
        assert_eq!(balance(&reg, asset, escrow).await, "0");
        reg.approve_erc20(asset, "alice", "bob", 40).await.unwrap();
        assert!(reg
            .transfer_from_erc20(asset, "bob", "alice", escrow, 20)
            .await
            .is_err());
        assert_eq!(allowance(&reg, asset, "alice", "bob").await, "40");
        assert_eq!(balance(&reg, asset, escrow).await, "0");
        // Dedicated module paths may still place and withdraw custody
        // after doing their own accounting.
        reg.transfer_asset(asset, "alice", escrow, 20)
            .await
            .unwrap();
        reg.transfer_asset(asset, escrow, "alice", 20)
            .await
            .unwrap();
        assert_eq!(balance(&reg, asset, "alice").await, "250");
        assert_eq!(balance(&reg, asset, escrow).await, "0");
    }

    #[tokio::test]
    async fn snapshot_restore_round_trip() {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: None,
            name: "Test Token".into(),
            symbol: "TST".into(),
            total_supply: 1_000_000,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        // Distribute supply from the core supply-holder, then a normal transfer.
        reg.transfer_erc20("0xTOKEN_TST", ERC20_SUPPLY_HOLDER, "alice", 400_000)
            .await
            .unwrap();
        reg.transfer_erc20("0xTOKEN_TST", "alice", "bob", 150_000)
            .await
            .unwrap();

        reg.create_token(CreateTokenRequest {
            creator: None,
            name: "Test NFT".into(),
            symbol: "TNFT".into(),
            total_supply: 0,
            token_type: "ERC721".into(),
            decimals: None,
        })
        .await
        .unwrap();
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_TNFT".into(),
            token_id: 7,
            owner: "alice".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_TNFT".into(),
            token_id: 8,
            owner: "bob".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        reg.transfer_nft("0xNFT_TNFT", "bob", 8, "carol".into())
            .await
            .unwrap();

        let snap = reg.snapshot().await;
        assert_eq!(snap["v"], json!(1));

        // Restore into a fresh registry that already holds unrelated
        // state: restore must fully replace it.
        let reg2 = registry();
        reg2.create_token(CreateTokenRequest {
            creator: None,
            name: "Junk".into(),
            symbol: "JNK".into(),
            total_supply: 5,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        reg2.restore(snap.clone()).await.unwrap();

        assert!(reg2
            .get_erc20_balance("0xTOKEN_JNK", "alice")
            .await
            .is_err());
        assert_eq!(balance(&reg2, "0xTOKEN_TST", "alice").await, "250000");
        assert_eq!(balance(&reg2, "0xTOKEN_TST", "bob").await, "150000");
        assert_eq!(
            balance(&reg2, "0xTOKEN_TST", ERC20_SUPPLY_HOLDER).await,
            "600000"
        );
        assert_eq!(
            reg2.get_nft_owner("0xNFT_TNFT", 7).await.unwrap()["owner"],
            json!("alice")
        );
        assert_eq!(
            reg2.get_nft_owner("0xNFT_TNFT", 8).await.unwrap()["owner"],
            json!("carol")
        );

        // Snapshot of the restored registry equals the original snapshot.
        assert_eq!(reg2.snapshot().await, snap);
    }

    #[tokio::test]
    async fn transfer_erc20_checks_sender_balance() {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: None,
            name: "Test Token".into(),
            symbol: "TST".into(),
            total_supply: 100,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        reg.transfer_erc20("0xTOKEN_TST", ERC20_SUPPLY_HOLDER, "alice", 10)
            .await
            .unwrap();
        // Alice only has 10; overdraft must fail and change nothing.
        assert!(reg
            .transfer_erc20("0xTOKEN_TST", "alice", "bob", 11)
            .await
            .is_err());
        assert_eq!(balance(&reg, "0xTOKEN_TST", "alice").await, "10");
        assert_eq!(balance(&reg, "0xTOKEN_TST", "bob").await, "0");
    }

    /// Batch 64: phantom token snapshots (address/symbol mismatch,
    /// case-variant reserved symbol, allowance on a reserved token
    /// or from a system escrow delegator, NFT approval already
    /// covered batch 15) are rejected with live state untouched;
    /// a valid snapshot still restores.
    #[tokio::test]
    async fn batch64_restore_rejects_phantom_tokens_and_allowances() {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: Some("alice".into()),
            name: "Test Token".into(),
            symbol: "TST".into(),
            total_supply: 100,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        let before = reg.snapshot().await;

        let erc20 = |addr: &str, sym: &str, allowances: serde_json::Value| {
            json!({"v": 1, "erc20": {addr: {
                "name": "X", "symbol": sym, "decimals": 12,
                "total_supply": "100",
                "balances": {"alice": "100"},
                "allowances": allowances,
            }}, "erc721": {}})
        };
        // Shadow token: symbol WZRAX at a non-canonical address.
        assert!(reg
            .restore(erc20("0xTOKEN_SHADOW", "WZRAX", json!({})))
            .await
            .is_err());
        // Case-variant reserved symbol at its derived address.
        assert!(reg
            .restore(erc20("0xTOKEN_wzrax", "wzrax", json!({})))
            .await
            .is_err());
        // Allowance on a reserved token (live path forbids it).
        assert!(reg
            .restore(erc20(
                "0xTOKEN_WZRAX",
                "WZRAX",
                json!({"alice": {"mallory": "100"}})
            ))
            .await
            .is_err());
        // Allowance delegating from a system escrow account.
        assert!(reg
            .restore(erc20(
                "0xTOKEN_TST",
                "TST",
                json!({"system:bridge:reserve:WZRAX": {"mallory": "100"}})
            ))
            .await
            .is_err());
        // NFT collection address/symbol mismatch.
        assert!(reg
            .restore(json!({"v": 1, "erc20": {}, "erc721": {
                "0xNFT_OTHER": {"name": "N", "symbol": "TNFT",
                                "owners": {"1": "alice"}}
            }}))
            .await
            .is_err());
        assert_eq!(reg.snapshot().await, before, "live state untouched");

        // Valid snapshot (with a normal allowance) still restores.
        reg.restore(erc20("0xTOKEN_TST", "TST", json!({"alice": {"bob": "40"}})))
            .await
            .unwrap();
        assert_eq!(
            reg.get_erc20_allowance("0xTOKEN_TST", "alice", "bob")
                .await
                .unwrap()["allowance"],
            json!("40")
        );
    }

    #[tokio::test]
    async fn restore_rejects_bad_version_and_bad_sums() {
        let reg = registry();
        assert!(reg
            .restore(json!({"v": 2, "erc20": {}, "erc721": {}}))
            .await
            .is_err());
        // Balances not summing to total_supply cannot be reconstructed.
        let bad = json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_X": {
                    "name": "X", "symbol": "X", "total_supply": "100",
                    "balances": {"alice": "50"}
                }
            },
            "erc721": {}
        });
        assert!(reg.restore(bad).await.is_err());
        // Failed restore leaves state untouched (still empty here).
        assert_eq!(
            reg.snapshot().await,
            json!({"v": 1, "erc20": {}, "erc721": {}})
        );
    }

    #[tokio::test]
    async fn duplicate_create_rejected() {
        let reg = registry();
        let req = CreateTokenRequest {
            creator: None,
            name: "Test Token".into(),
            symbol: "TST".into(),
            total_supply: 100,
            token_type: "ERC20".into(),
            decimals: None,
        };
        reg.create_token(req.clone()).await.unwrap();
        assert!(reg.create_token(req).await.is_err());
    }

    #[tokio::test]
    async fn dynamic_decimals_validation_transfers_and_snapshot_restore() {
        let reg = registry();

        // Out-of-range decimals (> 18) must be rejected.
        let err = reg
            .create_token(CreateTokenRequest {
                creator: Some("alice".into()),
                name: "Bad Token".into(),
                symbol: "BAD".into(),
                total_supply: 1_000,
                token_type: "ERC20".into(),
                decimals: Some(19),
            })
            .await
            .unwrap_err();
        assert!(err.contains("decimals"), "unexpected: {}", err);

        // Fallback default 12 when decimals omitted.
        let def_resp = reg
            .create_token(CreateTokenRequest {
                creator: Some("alice".into()),
                name: "Default Token".into(),
                symbol: "DEF".into(),
                total_supply: 5_000_000_000_000,
                token_type: "ERC20".into(),
                decimals: None,
            })
            .await
            .unwrap();
        assert_eq!(def_resp["decimals"], json!(12));
        assert_eq!(reg.token_decimals("DEF").await.unwrap(), 12);

        // 6-decimal USDC (1000 USDC = 1_000_000_000 base units).
        let usdc_supply = 1_000 * TokenRegistry::unit_scale_u128(6);
        let usdc_resp = reg
            .create_system_token(CreateTokenRequest {
                creator: Some("alice".into()),
                name: "USD Coin".into(),
                symbol: "USDC".into(),
                total_supply: usdc_supply,
                token_type: "ERC20".into(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        assert_eq!(usdc_resp["decimals"], json!(6));
        assert_eq!(reg.token_decimals("USDC").await.unwrap(), 6);
        assert_eq!(reg.token_decimals("0xTOKEN_USDC").await.unwrap(), 6);

        // 18-decimal WETH (10 WETH = 10 * 10^18 base units).
        let weth_supply = 10 * TokenRegistry::unit_scale_u128(18);
        let weth_resp = reg
            .create_system_token(CreateTokenRequest {
                creator: Some("alice".into()),
                name: "Wrapped Ether".into(),
                symbol: "WETH".into(),
                total_supply: weth_supply,
                token_type: "ERC20".into(),
                decimals: Some(18),
            })
            .await
            .unwrap();
        assert_eq!(weth_resp["decimals"], json!(18));
        assert_eq!(reg.token_decimals("WETH").await.unwrap(), 18);

        // High-precision transfers keep exact base units and report decimals.
        let xfer_usdc = 123_456_789u128; // 123.456789 USDC
        let tx_u = reg
            .transfer_erc20("0xTOKEN_USDC", "alice", "bob", xfer_usdc)
            .await
            .unwrap();
        assert_eq!(tx_u["decimals"], json!(6));
        assert_eq!(
            reg.get_erc20_balance("0xTOKEN_USDC", "bob").await.unwrap()["decimals"],
            json!(6)
        );
        assert_eq!(
            balance(&reg, "0xTOKEN_USDC", "bob").await,
            xfer_usdc.to_string()
        );

        let xfer_weth = 1_234_567_890_123_456_789u128; // 1.234567890123456789 WETH
        let tx_w = reg
            .transfer_erc20("0xTOKEN_WETH", "alice", "bob", xfer_weth)
            .await
            .unwrap();
        assert_eq!(tx_w["decimals"], json!(18));
        assert_eq!(
            balance(&reg, "0xTOKEN_WETH", "bob").await,
            xfer_weth.to_string()
        );

        // Decimal conversion helper checks.
        assert_eq!(
            TokenRegistry::convert_decimals(1_000_000, 6, 12).unwrap(),
            1_000_000_000_000
        );
        assert_eq!(
            TokenRegistry::convert_decimals(1_500_000_000_000_000_000, 18, 6).unwrap(),
            1_500_000
        );

        // Snapshot/restore round-trip preserves decimals and exact balances.
        let snap = reg.snapshot().await;
        let reg2 = registry();
        reg2.restore(snap.clone()).await.unwrap();
        assert_eq!(reg2.token_decimals("DEF").await.unwrap(), 12);
        assert_eq!(reg2.token_decimals("USDC").await.unwrap(), 6);
        assert_eq!(reg2.token_decimals("WETH").await.unwrap(), 18);
        assert_eq!(
            balance(&reg2, "0xTOKEN_USDC", "bob").await,
            xfer_usdc.to_string()
        );
        assert_eq!(
            balance(&reg2, "0xTOKEN_WETH", "bob").await,
            xfer_weth.to_string()
        );
        assert_eq!(reg2.snapshot().await, snap);

        // Legacy v1 snapshot without "decimals" restores safely with default 12.
        let legacy_snap = json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_OLD": {
                    "name": "Old Token",
                    "symbol": "OLD",
                    "total_supply": "500",
                    "balances": { "alice": "500" }
                }
            },
            "erc721": {}
        });
        reg2.restore(legacy_snap).await.unwrap();
        assert_eq!(reg2.token_decimals("OLD").await.unwrap(), 12);
        assert_eq!(balance(&reg2, "0xTOKEN_OLD", "alice").await, "500");

        // Snapshot with decimals > 18 is rejected.
        let bad_dec = json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_BAD": {
                    "name": "Bad", "symbol": "BAD", "decimals": 19,
                    "total_supply": "10", "balances": { "alice": "10" }
                }
            },
            "erc721": {}
        });
        assert!(reg2.restore(bad_dec).await.is_err());
    }

    #[tokio::test]
    async fn c3_5_reserved_nusd_and_nusa_rejected_for_users() {
        let reg = registry();
        for sym in [
            "ZRAXD", "zraxd", "ZRAX", "zrax", "WZRAX", "wzrax", "USDC", "usdc", "USDT", "WETH",
        ] {
            let err = reg
                .create_token(CreateTokenRequest {
                    creator: Some("attacker".into()),
                    name: "Fake".into(),
                    symbol: sym.into(),
                    total_supply: 1_000_000,
                    token_type: "ERC20".into(),
                    decimals: Some(12),
                })
                .await
                .unwrap_err();
            assert!(err.contains("reserved"), "unexpected for {}: {}", sym, err);
        }
        reg.create_system_token(CreateTokenRequest {
            creator: Some("system:stablecoin:nusd_reserve".into()),
            name: "Zarax USD".into(),
            symbol: "ZRAXD".into(),
            total_supply: 1_000_000,
            token_type: "ERC20".into(),
            decimals: Some(12),
        })
        .await
        .unwrap();
        assert!(reg.resolve_erc20("ZRAXD").await.is_ok());
    }

    // ---- Batch 14: ERC-20-like approve/allowance/transferFrom ----

    async fn allowance(reg: &TokenRegistry, token: &str, owner: &str, spender: &str) -> String {
        reg.get_erc20_allowance(token, owner, spender)
            .await
            .unwrap()["allowance"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn allowance_fixture() -> TokenRegistry {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: Some("alice".into()),
            name: "Allowance Token".into(),
            symbol: "ALW".into(),
            total_supply: 1_000,
            token_type: "ERC20".into(),
            decimals: None,
        })
        .await
        .unwrap();
        reg
    }

    #[tokio::test]
    async fn batch14_approve_replace_revoke_and_query() {
        let reg = allowance_fixture().await;
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "0");
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 300)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "300");
        // Approve replaces, never adds.
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 50)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "50");
        // Independent spender does not inherit bob's allowance.
        assert_eq!(
            allowance(&reg, "0xTOKEN_ALW", "alice", "mallory").await,
            "0"
        );
        // Approve above balance is allowed (ERC-20 semantics)...
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 5_000)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "5000");
        // ...and approving 0 revokes.
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 0)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "0");
        // Unknown token / empty spender rejected.
        assert!(reg
            .approve_erc20("0xTOKEN_NOPE", "alice", "bob", 1)
            .await
            .is_err());
        assert!(reg
            .approve_erc20("0xTOKEN_ALW", "alice", "", 1)
            .await
            .is_err());
        assert!(reg
            .get_erc20_allowance("0xTOKEN_NOPE", "alice", "bob")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn batch14_transfer_from_exact_decrement_no_partial() {
        let reg = allowance_fixture().await;
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 300)
            .await
            .unwrap();

        // Insufficient allowance: reject, nothing moves, allowance intact.
        let err = reg
            .transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 301)
            .await
            .unwrap_err();
        assert!(err.contains("allowance"), "unexpected: {}", err);
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "1000");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "carol").await, "0");
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "300");

        // Unauthorized spender (no allowance at all) cannot spend.
        assert!(reg
            .transfer_from_erc20("0xTOKEN_ALW", "mallory", "alice", "mallory", 1)
            .await
            .is_err());
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "mallory").await, "0");

        // Exact decrement across two spends; second drains to zero.
        let r = reg
            .transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 120)
            .await
            .unwrap();
        assert_eq!(r["remaining_allowance"], json!("180"));
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "180");
        reg.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 180)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "0");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "700");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "carol").await, "300");
        // Allowance exhausted: further spend rejected.
        assert!(reg
            .transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 1)
            .await
            .is_err());

        // Insufficient balance despite sufficient allowance: reject,
        // allowance NOT decremented (no partial consumption).
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 5_000)
            .await
            .unwrap();
        assert!(reg
            .transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 701)
            .await
            .is_err());
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "5000");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "700");
    }

    #[tokio::test]
    async fn batch14_self_and_zero_amount_semantics() {
        let reg = allowance_fixture().await;
        // Zero transferFrom succeeds with no allowance, changes nothing.
        reg.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 0)
            .await
            .unwrap();
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "1000");

        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 100)
            .await
            .unwrap();
        // Zero spend leaves allowance untouched.
        reg.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 0)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "100");
        // Self-transfer (from == to) moves nothing net but still
        // decrements the allowance exactly.
        reg.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "alice", 40)
            .await
            .unwrap();
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "1000");
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "60");
        // Spender == owner gets no exemption: allowance still required.
        assert!(reg
            .transfer_from_erc20("0xTOKEN_ALW", "alice", "alice", "carol", 1)
            .await
            .is_err());
        reg.approve_erc20("0xTOKEN_ALW", "alice", "alice", 10)
            .await
            .unwrap();
        reg.transfer_from_erc20("0xTOKEN_ALW", "alice", "alice", "carol", 10)
            .await
            .unwrap();
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "alice").await, "0");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "carol").await, "10");
    }

    #[tokio::test]
    async fn batch14_reserved_and_system_accounts_blocked() {
        let reg = registry();
        // System tokens exist (created via create_system_token, as at
        // boot) but the allowance path must refuse them all.
        for sym in ["ZRAXD", "WZRAX", "USDC", "USDT", "WETH"] {
            reg.create_system_token(CreateTokenRequest {
                creator: Some("alice".into()),
                name: sym.into(),
                symbol: sym.into(),
                total_supply: 1_000,
                token_type: "ERC20".into(),
                decimals: None,
            })
            .await
            .unwrap();
            let addr = format!("0xTOKEN_{}", sym);
            let err = reg
                .approve_erc20(&addr, "alice", "bob", 10)
                .await
                .unwrap_err();
            assert!(err.contains("reserved"), "{}: {}", sym, err);
            assert!(reg
                .transfer_from_erc20(&addr, "bob", "alice", "carol", 10)
                .await
                .is_err());
            // Plain transfer still works for system tokens (stablecoin/
            // bridge internal flows rely on it) — guard is allowance-only.
            reg.transfer_erc20(&addr, "alice", "carol", 1)
                .await
                .unwrap();
        }
        // System escrow / zero supply-holder can never delegate, even
        // on a normal user token.
        let reg = allowance_fixture().await;
        for owner in ["system:dex:pool1", ERC20_SUPPLY_HOLDER, ""] {
            assert!(
                reg.approve_erc20("0xTOKEN_ALW", owner, "bob", 10)
                    .await
                    .is_err(),
                "owner {:?} must be blocked",
                owner
            );
            assert!(reg
                .transfer_from_erc20("0xTOKEN_ALW", "bob", owner, "carol", 10)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn batch14_allowance_snapshot_restore_and_legacy_compat() {
        let reg = allowance_fixture().await;
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 250)
            .await
            .unwrap();
        reg.approve_erc20("0xTOKEN_ALW", "alice", "carol", 7)
            .await
            .unwrap();
        reg.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "dave", 50)
            .await
            .unwrap();

        let snap = reg.snapshot().await;
        let reg2 = registry();
        reg2.restore(snap.clone()).await.unwrap();
        assert_eq!(allowance(&reg2, "0xTOKEN_ALW", "alice", "bob").await, "200");
        assert_eq!(allowance(&reg2, "0xTOKEN_ALW", "alice", "carol").await, "7");
        assert_eq!(balance(&reg2, "0xTOKEN_ALW", "dave").await, "50");
        assert_eq!(reg2.snapshot().await, snap);
        // Restored allowance is spendable exactly once up to its value.
        reg2.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "dave", 200)
            .await
            .unwrap();
        assert!(reg2
            .transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "dave", 1)
            .await
            .is_err());

        // Legacy snapshot without "allowances" restores with none, and
        // re-snapshots byte-identically (no allowances key emitted).
        let legacy = json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_OLD": {
                    "name": "Old", "symbol": "OLD", "total_supply": "500",
                    "balances": {"alice": "500"}
                }
            },
            "erc721": {}
        });
        let reg3 = registry();
        reg3.restore(legacy.clone()).await.unwrap();
        assert_eq!(allowance(&reg3, "0xTOKEN_OLD", "alice", "bob").await, "0");
        // No allowances key is emitted while none exist (snapshot
        // bytes unchanged from pre-batch-14 for allowance-free state;
        // "decimals" addition on re-snapshot is pre-existing).
        let resnap = reg3.snapshot().await;
        assert!(resnap["erc20"]["0xTOKEN_OLD"].get("allowances").is_none());

        // Malformed allowance in snapshot rejects the whole restore.
        let bad = json!({
            "v": 1,
            "erc20": {
                "0xTOKEN_ALW": {
                    "name": "A", "symbol": "ALW", "total_supply": "10",
                    "balances": {"alice": "10"},
                    "allowances": {"alice": {"bob": "not-a-number"}}
                }
            },
            "erc721": {}
        });
        assert!(reg3.restore(bad).await.is_err());
        assert_eq!(balance(&reg3, "0xTOKEN_OLD", "alice").await, "500");
    }

    #[tokio::test]
    async fn batch14_concurrent_transfer_from_cannot_double_spend_allowance() {
        let reg = allowance_fixture().await;
        reg.approve_erc20("0xTOKEN_ALW", "alice", "bob", 100)
            .await
            .unwrap();
        let reg_a = reg.clone();
        let reg_b = reg.clone();
        let (r1, r2) = tokio::join!(
            reg_a.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "carol", 100),
            reg_b.transfer_from_erc20("0xTOKEN_ALW", "bob", "alice", "dave", 100),
        );
        // Exactly one of the two full-allowance spends may succeed.
        assert_ne!(r1.is_ok(), r2.is_ok(), "r1={:?} r2={:?}", r1, r2);
        assert_eq!(allowance(&reg, "0xTOKEN_ALW", "alice", "bob").await, "0");
        assert_eq!(balance(&reg, "0xTOKEN_ALW", "alice").await, "900");
    }

    #[tokio::test]
    async fn c2_4_and_c3_6_nft_creator_mint_and_owner_transfer_guards() {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: Some("alice".into()),
            name: "Creator NFTs".into(),
            symbol: "CNFT".into(),
            total_supply: 0,
            token_type: "ERC721".into(),
            decimals: None,
        })
        .await
        .unwrap();

        // Non-creator cannot mint into alice's collection.
        let err = reg
            .mint_nft(MintNFTRequest {
                token_address: "0xNFT_CNFT".into(),
                token_id: 1,
                owner: "attacker".into(),
                creator: Some("attacker".into()),
            })
            .await
            .unwrap_err();
        assert!(err.contains("creator"), "unexpected: {}", err);

        // Creator mints #1 for bob; alice cannot steal it via transfer_nft(from="alice").
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_CNFT".into(),
            token_id: 1,
            owner: "bob".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        let steal_err = reg
            .transfer_nft("0xNFT_CNFT", "alice", 1, "alice".into())
            .await
            .unwrap_err();
        assert!(
            steal_err.contains("not the owner"),
            "unexpected: {}",
            steal_err
        );

        // Current owner bob can transfer to carol, and snapshot/restore retains creator.
        reg.transfer_nft("0xNFT_CNFT", "bob", 1, "carol".into())
            .await
            .unwrap();
        assert_eq!(
            reg.get_nft_owner("0xNFT_CNFT", 1).await.unwrap()["owner"],
            json!("carol")
        );

        let snap = reg.snapshot().await;
        let reg2 = registry();
        reg2.restore(snap).await.unwrap();
        assert!(reg2
            .mint_nft(MintNFTRequest {
                token_address: "0xNFT_CNFT".into(),
                token_id: 2,
                owner: "attacker".into(),
                creator: Some("attacker".into()),
            })
            .await
            .is_err());
    }

    // ---- Batch 15: ERC-721-like approve/operator/transferFrom ----

    async fn nft_fixture() -> TokenRegistry {
        let reg = registry();
        reg.create_token(CreateTokenRequest {
            creator: Some("alice".into()),
            name: "Approval NFTs".into(),
            symbol: "ANFT".into(),
            total_supply: 0,
            token_type: "ERC721".into(),
            decimals: None,
        })
        .await
        .unwrap();
        for (token_id, owner) in [(1u128, "alice"), (2, "alice"), (3, "alice")] {
            reg.mint_nft(MintNFTRequest {
                token_address: "0xNFT_ANFT".into(),
                token_id,
                owner: owner.into(),
                creator: Some("alice".into()),
            })
            .await
            .unwrap();
        }
        reg
    }

    async fn nft_owner(reg: &TokenRegistry, token_id: u128) -> serde_json::Value {
        reg.get_nft_owner("0xNFT_ANFT", token_id).await.unwrap()["owner"].clone()
    }

    async fn nft_approved(reg: &TokenRegistry, token_id: u128) -> serde_json::Value {
        reg.get_nft_approved("0xNFT_ANFT", token_id).await.unwrap()["approved"].clone()
    }

    #[tokio::test]
    async fn batch15_approved_transfer_works_once_then_cleared() {
        let reg = nft_fixture().await;
        assert_eq!(nft_approved(&reg, 1).await, json!(null));
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("bob"))
            .await
            .unwrap();
        assert_eq!(nft_approved(&reg, 1).await, json!("bob"));

        // Approved spender moves it; approval is cleared on transfer.
        reg.transfer_from_nft("0xNFT_ANFT", "bob", "alice", "carol", 1)
            .await
            .unwrap();
        assert_eq!(nft_owner(&reg, 1).await, json!("carol"));
        assert_eq!(nft_approved(&reg, 1).await, json!(null));

        // Second spend of the same approval must fail, state unchanged.
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "bob", "carol", "bob", 1)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 1).await, json!("carol"));

        // Plain owner transfer also clears a live approval.
        reg.approve_nft("0xNFT_ANFT", "alice", 2, Some("bob"))
            .await
            .unwrap();
        reg.transfer_nft("0xNFT_ANFT", "alice", 2, "dave".into())
            .await
            .unwrap();
        assert_eq!(nft_approved(&reg, 2).await, json!(null));
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "bob", "dave", "bob", 2)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 2).await, json!("dave"));
    }

    #[tokio::test]
    async fn batch15_operator_all_approve_and_revoke() {
        let reg = nft_fixture().await;
        assert_eq!(
            reg.is_approved_for_all_nft("0xNFT_ANFT", "alice", "op")
                .await
                .unwrap()["approved"],
            json!(false)
        );
        reg.set_approval_for_all_nft("0xNFT_ANFT", "alice", "op", true)
            .await
            .unwrap();
        assert_eq!(
            reg.is_approved_for_all_nft("0xNFT_ANFT", "alice", "op")
                .await
                .unwrap()["approved"],
            json!(true)
        );

        // Operator transfers any of alice's tokens; operator grant
        // persists across transfers (per-owner, not per-token).
        reg.transfer_from_nft("0xNFT_ANFT", "op", "alice", "carol", 1)
            .await
            .unwrap();
        reg.transfer_from_nft("0xNFT_ANFT", "op", "alice", "carol", 2)
            .await
            .unwrap();
        assert_eq!(nft_owner(&reg, 2).await, json!("carol"));

        // Operator may also approve a spender on alice's behalf.
        reg.approve_nft("0xNFT_ANFT", "op", 3, Some("bob"))
            .await
            .unwrap();
        reg.transfer_from_nft("0xNFT_ANFT", "bob", "alice", "dave", 3)
            .await
            .unwrap();
        assert_eq!(nft_owner(&reg, 3).await, json!("dave"));

        // Revoked operator can no longer transfer or approve.
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_ANFT".into(),
            token_id: 4,
            owner: "alice".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        reg.set_approval_for_all_nft("0xNFT_ANFT", "alice", "op", false)
            .await
            .unwrap();
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "op", "alice", "op", 4)
            .await
            .is_err());
        assert!(reg
            .approve_nft("0xNFT_ANFT", "op", 4, Some("op"))
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 4).await, json!("alice"));
        assert_eq!(nft_approved(&reg, 4).await, json!(null));
    }

    #[tokio::test]
    async fn batch15_revoke_and_replace_per_token_approval() {
        let reg = nft_fixture().await;
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("bob"))
            .await
            .unwrap();
        // Replace: old spender loses rights immediately.
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("carol"))
            .await
            .unwrap();
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "bob", "alice", "bob", 1)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 1).await, json!("alice"));
        // Revoke with None.
        reg.approve_nft("0xNFT_ANFT", "alice", 1, None)
            .await
            .unwrap();
        assert_eq!(nft_approved(&reg, 1).await, json!(null));
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "carol", "alice", "carol", 1)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 1).await, json!("alice"));
    }

    #[tokio::test]
    async fn batch15_unauthorized_rejected_no_state_change() {
        let reg = nft_fixture().await;
        // Approve by non-owner/non-operator.
        assert!(reg
            .approve_nft("0xNFT_ANFT", "mallory", 1, Some("mallory"))
            .await
            .is_err());
        assert_eq!(nft_approved(&reg, 1).await, json!(null));
        // TransferFrom by stranger.
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "mallory", "alice", "mallory", 1)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 1).await, json!("alice"));
        // Approved spender but wrong `from`.
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("bob"))
            .await
            .unwrap();
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "bob", "carol", "bob", 1)
            .await
            .is_err());
        assert_eq!(nft_owner(&reg, 1).await, json!("alice"));
        assert_eq!(nft_approved(&reg, 1).await, json!("bob"));
        // Nonexistent token: approve / transferFrom / query all reject.
        assert!(reg
            .approve_nft("0xNFT_ANFT", "alice", 99, Some("bob"))
            .await
            .is_err());
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "alice", "alice", "bob", 99)
            .await
            .is_err());
        assert!(reg.get_nft_approved("0xNFT_ANFT", 99).await.is_err());
        // Unknown collection.
        assert!(reg
            .approve_nft("0xNFT_NOPE", "alice", 1, Some("bob"))
            .await
            .is_err());
        assert!(reg
            .set_approval_for_all_nft("0xNFT_NOPE", "alice", "op", true)
            .await
            .is_err());
        // Approve spender == current owner; setApprovalForAll self.
        assert!(reg
            .approve_nft("0xNFT_ANFT", "alice", 2, Some("alice"))
            .await
            .is_err());
        assert_eq!(nft_approved(&reg, 2).await, json!(null));
        assert!(reg
            .set_approval_for_all_nft("0xNFT_ANFT", "alice", "alice", true)
            .await
            .is_err());
        // Owner self-transferFrom still works (standard ERC-721).
        reg.transfer_from_nft("0xNFT_ANFT", "alice", "alice", "carol", 2)
            .await
            .unwrap();
        assert_eq!(nft_owner(&reg, 2).await, json!("carol"));
    }

    #[tokio::test]
    async fn batch15_reserved_and_system_accounts_blocked() {
        let reg = nft_fixture().await;
        // Zero/system/empty delegatees rejected, nothing recorded.
        for bad in ["", "system:escrow", ERC20_SUPPLY_HOLDER] {
            assert!(
                reg.approve_nft("0xNFT_ANFT", "alice", 1, Some(bad))
                    .await
                    .is_err(),
                "spender {:?}",
                bad
            );
            assert!(
                reg.set_approval_for_all_nft("0xNFT_ANFT", "alice", bad, true)
                    .await
                    .is_err(),
                "operator {:?}",
                bad
            );
            assert!(
                reg.transfer_from_nft("0xNFT_ANFT", "alice", "alice", bad, 1)
                    .await
                    .is_err(),
                "to {:?}",
                bad
            );
        }
        assert_eq!(nft_approved(&reg, 1).await, json!(null));
        assert_eq!(nft_owner(&reg, 1).await, json!("alice"));

        // System-escrow-owned NFT cannot delegate via approval path,
        // but the plain transfer path is unchanged (internal moves).
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_ANFT".into(),
            token_id: 9,
            owner: "system:escrow".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        assert!(reg
            .approve_nft("0xNFT_ANFT", "system:escrow", 9, Some("bob"))
            .await
            .is_err());
        assert!(reg
            .set_approval_for_all_nft("0xNFT_ANFT", "system:escrow", "bob", true)
            .await
            .is_err());
        assert!(reg
            .transfer_from_nft("0xNFT_ANFT", "system:escrow", "system:escrow", "bob", 9)
            .await
            .is_err());
        reg.transfer_nft("0xNFT_ANFT", "system:escrow", 9, "alice".into())
            .await
            .unwrap();
        assert_eq!(nft_owner(&reg, 9).await, json!("alice"));

        // Protocol-reserved collection (system-created) excluded from
        // the approval path entirely; plain transfer still works.
        reg.create_system_token(CreateTokenRequest {
            creator: Some("alice".into()),
            name: "Reserved NFTs".into(),
            symbol: "ZRAXD".into(),
            total_supply: 0,
            token_type: "ERC721".into(),
            decimals: None,
        })
        .await
        .unwrap();
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_ZRAXD".into(),
            token_id: 1,
            owner: "alice".into(),
            creator: Some("alice".into()),
        })
        .await
        .unwrap();
        assert!(reg
            .approve_nft("0xNFT_ZRAXD", "alice", 1, Some("bob"))
            .await
            .is_err());
        assert!(reg
            .set_approval_for_all_nft("0xNFT_ZRAXD", "alice", "bob", true)
            .await
            .is_err());
        assert!(reg
            .transfer_from_nft("0xNFT_ZRAXD", "alice", "alice", "bob", 1)
            .await
            .is_err());
        reg.transfer_nft("0xNFT_ZRAXD", "alice", 1, "bob".into())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn batch15_snapshot_restore_legacy_and_corrupt() {
        let reg = nft_fixture().await;
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("bob"))
            .await
            .unwrap();
        reg.set_approval_for_all_nft("0xNFT_ANFT", "alice", "op", true)
            .await
            .unwrap();
        let snap = reg.snapshot().await;

        let reg2 = registry();
        reg2.restore(snap.clone()).await.unwrap();
        assert_eq!(nft_approved(&reg2, 1).await, json!("bob"));
        assert_eq!(
            reg2.is_approved_for_all_nft("0xNFT_ANFT", "alice", "op")
                .await
                .unwrap()["approved"],
            json!(true)
        );
        // Restored approval is spendable exactly once.
        reg2.transfer_from_nft("0xNFT_ANFT", "bob", "alice", "carol", 1)
            .await
            .unwrap();
        assert!(reg2
            .transfer_from_nft("0xNFT_ANFT", "bob", "carol", "bob", 1)
            .await
            .is_err());

        // Legacy snapshot without approval fields restores fine.
        let legacy = json!({
            "v": 1,
            "erc20": {},
            "erc721": {
                "0xNFT_ANFT": {
                    "name": "Approval NFTs", "symbol": "ANFT", "creator": "alice",
                    "owners": {"1": "alice"}
                }
            }
        });
        let reg3 = registry();
        reg3.restore(legacy).await.unwrap();
        assert_eq!(nft_approved(&reg3, 1).await, json!(null));
        // No approvals -> snapshot emits no approval fields (old bytes).
        let legacy_snap = reg3.snapshot().await;
        assert!(legacy_snap["erc721"]["0xNFT_ANFT"]
            .get("approvals")
            .is_none());
        assert!(legacy_snap["erc721"]["0xNFT_ANFT"]
            .get("operators")
            .is_none());

        // Corrupt approval data rejects the whole restore and leaves
        // existing state untouched.
        for bad_entry in [
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "approvals": {"99": "bob"}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "approvals": {"1": ""}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "approvals": {"1": "alice"}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "system:escrow"},
                   "approvals": {"1": "bob"}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "operators": {"alice": ["alice"]}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "operators": {"alice": ["op", "op"]}}),
            json!({"name": "A", "symbol": "ANFT", "owners": {"1": "alice"},
                   "operators": {"system:escrow": ["op"]}}),
            json!({"name": "A", "symbol": "ZRAXD", "owners": {"1": "alice"},
                   "approvals": {"1": "bob"}}),
        ] {
            let bad = json!({"v": 1, "erc20": {}, "erc721": {"0xNFT_ANFT": bad_entry}});
            assert!(reg3.restore(bad).await.is_err());
            assert_eq!(nft_owner(&reg3, 1).await, json!("alice"));
        }
    }

    #[tokio::test]
    async fn batch15_concurrent_transfer_from_cannot_double_spend_approval() {
        let reg = nft_fixture().await;
        reg.approve_nft("0xNFT_ANFT", "alice", 1, Some("bob"))
            .await
            .unwrap();
        let reg_a = reg.clone();
        let reg_b = reg.clone();
        let (r1, r2) = tokio::join!(
            reg_a.transfer_from_nft("0xNFT_ANFT", "bob", "alice", "carol", 1),
            reg_b.transfer_from_nft("0xNFT_ANFT", "bob", "alice", "dave", 1),
        );
        assert_ne!(r1.is_ok(), r2.is_ok(), "r1={:?} r2={:?}", r1, r2);
        assert_eq!(nft_approved(&reg, 1).await, json!(null));
    }
}
