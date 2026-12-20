use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::core::state::WorldState;
use crate::core::token::{ERC20Token, ERC721Token};

/// Address the core `ERC20Token::new` credits the whole total supply to.
/// Kept in sync with `src/core/token.rs` (that file is not owned here).
const ERC20_SUPPLY_HOLDER: &str = "0x0000000000000000000000000000000000000000";

/// Phase 7: decimals of the native NUSA asset (1 NUSA = 10^12 base
/// units). This is the *definition* of the native unit, not an
/// assumption about any token: every ERC20 carries its own
/// `decimals` in the registry (see [`CreateTokenRequest::decimals`])
/// and valuation paths must read it from there.
pub const NATIVE_DECIMALS: u8 = 12;

/// Decimals assigned at creation when the creator does not specify
/// any (legacy phase <=6 tokens were all implicitly 12, and old
/// snapshots without a `decimals` field restore as 12). This default
/// applies only at creation/restore time; no valuation path assumes
/// it — they all read the stored per-token value.
pub const DEFAULT_TOKEN_DECIMALS: u8 = 12;

/// Upper bound accepted for token decimals (f64 scaling stays finite
/// and whole-unit caps stay representable for realistic supplies).
pub const MAX_TOKEN_DECIMALS: u8 = 36;

/// Base units per whole unit for `decimals` (10^decimals as f64).
pub fn base_units_per_whole(decimals: u8) -> f64 {
    10f64.powi(decimals as i32)
}

/// USD value of `amount` base units of a token with `decimals`
/// decimals at `price_usd` USD per whole unit:
/// `amount / 10^decimals * price_usd`.
pub fn usd_value(amount: u128, decimals: u8, price_usd: f64) -> f64 {
    amount as f64 / base_units_per_whole(decimals) * price_usd
}

/// Inverse of [`usd_value`]: base-unit amount (floored, saturating)
/// of a token with `decimals` decimals worth `usd` at `price_usd`
/// per whole unit. Non-positive usd/price yields 0.
pub fn base_amount_for_usd(usd: f64, decimals: u8, price_usd: f64) -> u128 {
    if !(usd > 0.0) || !(price_usd > 0.0) {
        return 0;
    }
    let raw = usd / price_usd * base_units_per_whole(decimals);
    if !raw.is_finite() || raw >= u128::MAX as f64 {
        u128::MAX
    } else {
        raw as u128
    }
}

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
    /// Phase 7: ERC20 decimals (base units per whole unit =
    /// 10^decimals), 0..=[`MAX_TOKEN_DECIMALS`]. `None` (absent in
    /// JSON, legacy callers) defaults to [`DEFAULT_TOKEN_DECIMALS`]
    /// at creation. Ignored for ERC721. Immutable after creation —
    /// there is deliberately no setter, so valuation can trust it.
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintNFTRequest {
    pub token_address: String,
    pub token_id: u128,
    pub owner: String,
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
/// -> `erc20_decimals`.
pub struct TokenRegistry {
    /// World state handle, stored for parity with the other phase-2
    /// modules and future native-balance effects. Token/NFT ledgers
    /// themselves persist via `snapshot()`/`restore()`; no native NUSA
    /// moves in this module.
    #[allow(dead_code)]
    state: Arc<WorldState>,
    erc20_tokens: Arc<RwLock<HashMap<String, Arc<ERC20Token>>>>,
    erc721_tokens: Arc<RwLock<HashMap<String, Arc<ERC721Token>>>>,
    /// token_address -> holder -> balance (mirror of core ERC20 balances)
    erc20_balances: Arc<RwLock<HashMap<String, HashMap<String, u128>>>>,
    /// token_address -> token_id -> owner (mirror of core ERC721 owners)
    erc721_owners: Arc<RwLock<HashMap<String, HashMap<u128, String>>>>,
    /// Phase 7: token_address -> ERC20 decimals (immutable per token).
    erc20_decimals: Arc<RwLock<HashMap<String, u8>>>,
}

impl Clone for TokenRegistry {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            erc20_tokens: self.erc20_tokens.clone(),
            erc721_tokens: self.erc721_tokens.clone(),
            erc20_balances: self.erc20_balances.clone(),
            erc721_owners: self.erc721_owners.clone(),
            erc20_decimals: self.erc20_decimals.clone(),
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
//       "decimals": 12,   (phase 7; absent in old snapshots = 12)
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

fn default_snapshot_decimals() -> u8 {
    DEFAULT_TOKEN_DECIMALS
}

#[derive(Debug, Serialize, Deserialize)]
struct Erc20SnapshotV1 {
    name: String,
    symbol: String,
    total_supply: String,
    /// Phase 7; absent in phase <=6 snapshots, which were all
    /// implicitly 12-decimal tokens.
    #[serde(default = "default_snapshot_decimals")]
    decimals: u8,
    #[serde(default)]
    balances: HashMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Erc721SnapshotV1 {
    name: String,
    symbol: String,
    #[serde(default)]
    owners: HashMap<String, String>,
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
            erc20_decimals: Arc::new(RwLock::new(HashMap::new())),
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
        let erc20_decimals = self.erc20_decimals.read().await;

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
                (
                    address.clone(),
                    Erc20SnapshotV1 {
                        name: token.name().to_string(),
                        symbol: token.symbol().to_string(),
                        total_supply: token.total_supply().to_string(),
                        decimals: erc20_decimals
                            .get(address)
                            .copied()
                            .unwrap_or(DEFAULT_TOKEN_DECIMALS),
                        balances,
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
                (
                    address.clone(),
                    Erc721SnapshotV1 {
                        name: token.name().to_string(),
                        symbol: token.symbol().to_string(),
                        owners,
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
        let mut new_erc20_decimals: HashMap<String, u8> = HashMap::new();
        for (address, entry) in snap.erc20 {
            if entry.decimals > MAX_TOKEN_DECIMALS {
                return Err(format!(
                    "ERC20 snapshot for {}: decimals {} exceeds max {}",
                    address, entry.decimals, MAX_TOKEN_DECIMALS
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
            let token = ERC20Token::new(entry.name, entry.symbol, total_supply);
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
            new_erc20_tokens.insert(address.clone(), Arc::new(token));
            new_erc20_decimals.insert(address.clone(), entry.decimals);
            new_erc20_balances.insert(address, balances);
        }

        let mut new_erc721_tokens: HashMap<String, Arc<ERC721Token>> = HashMap::new();
        let mut new_erc721_owners: HashMap<String, HashMap<u128, String>> = HashMap::new();
        for (address, entry) in snap.erc721 {
            let token = ERC721Token::new(entry.name, entry.symbol);
            let mut owners: HashMap<u128, String> = HashMap::new();
            for (token_id, owner) in &entry.owners {
                let token_id = parse_u128(token_id, "erc721 token_id")?;
                token.mint(token_id, owner.clone()).await.map_err(|e| {
                    format!("Rebuilding ERC721 {} token {}: {}", address, token_id, e)
                })?;
                owners.insert(token_id, owner.clone());
            }
            new_erc721_tokens.insert(address.clone(), Arc::new(token));
            new_erc721_owners.insert(address, owners);
        }

        // Swap atomically with respect to registry operations (they all
        // take at least one of these locks, in this order).
        let mut erc20_tokens = self.erc20_tokens.write().await;
        let mut erc721_tokens = self.erc721_tokens.write().await;
        let mut erc20_balances = self.erc20_balances.write().await;
        let mut erc721_owners = self.erc721_owners.write().await;
        let mut erc20_decimals = self.erc20_decimals.write().await;
        *erc20_tokens = new_erc20_tokens;
        *erc721_tokens = new_erc721_tokens;
        *erc20_balances = new_erc20_balances;
        *erc721_owners = new_erc721_owners;
        *erc20_decimals = new_erc20_decimals;
        Ok(())
    }

    /// Create new ERC20 or ERC721 token
    pub async fn create_token(&self, req: CreateTokenRequest) -> Result<serde_json::Value, String> {
        match req.token_type.as_str() {
            "ERC20" => {
                let decimals = req.decimals.unwrap_or(DEFAULT_TOKEN_DECIMALS);
                if decimals > MAX_TOKEN_DECIMALS {
                    return Err(format!(
                        "decimals {} exceeds max {}",
                        decimals, MAX_TOKEN_DECIMALS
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
                let token = Arc::new(ERC20Token::new(
                    req.name.clone(),
                    req.symbol.clone(),
                    req.total_supply,
                ));
                // Credit initial supply to creator (phase 3) so signed
                // transfers work; core token starts at supply holder, so
                // move it in core too to keep shadow == core. Phase 7
                // (transactional): do this fallible transfer BEFORE
                // inserting into any registry map, so a failure leaves
                // no half-created token behind.
                let supply_holder = req.creator.clone().unwrap_or_else(|| ERC20_SUPPLY_HOLDER.to_string());
                if supply_holder != ERC20_SUPPLY_HOLDER && req.total_supply > 0 {
                    token.transfer(ERC20_SUPPLY_HOLDER, &supply_holder, req.total_supply).await?;
                }
                // Infallible from here: insert token + shadow + decimals.
                tokens.insert(token_address.clone(), token);
                let mut balances = self.erc20_balances.write().await;
                let mut holders = HashMap::new();
                holders.insert(supply_holder, req.total_supply);
                balances.insert(token_address.clone(), holders);
                self.erc20_decimals
                    .write()
                    .await
                    .insert(token_address.clone(), decimals);

                Ok(json!({
                    "success": true,
                    "token_type": "ERC20",
                    "token_address": token_address,
                    "name": req.name,
                    "symbol": req.symbol,
                    "total_supply": req.total_supply.to_string(),
                    "decimals": decimals,
                    "message": "ERC20 token created successfully"
                }))
            }
            "ERC721" => {
                let token_address = format!("0xNFT_{}", req.symbol);

                let mut tokens = self.erc721_tokens.write().await;
                if tokens.contains_key(&token_address) {
                    return Err(format!("ERC721 token already exists: {}", token_address));
                }
                let token = Arc::new(ERC721Token::new(req.name.clone(), req.symbol.clone()));
                tokens.insert(token_address.clone(), token);

                let mut owners = self.erc721_owners.write().await;
                owners.insert(token_address.clone(), HashMap::new());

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
                "decimals": self.erc20_decimals.read().await
                    .get(token_address).copied().unwrap_or(DEFAULT_TOKEN_DECIMALS)
            }))
        } else {
            Err(format!("ERC20 token not found: {}", token_address))
        }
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
        // Phase 7: verify the shadow ledger can cover this before the
        // core transfer, so core/shadow divergence fails cleanly with
        // no mutation instead of being hidden by saturating shadow math.
        let shadow_from = balances
            .get(token_address)
            .and_then(|h| h.get(from).copied())
            .unwrap_or(0);
        if shadow_from < amount {
            return Err(format!(
                "insufficient token balance: {} has {} of {}, needs {}",
                from, shadow_from, token_address, amount
            ));
        }
        // Balance check also happens inside core transfer; on error
        // nothing (core or shadow) has changed.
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
            "message": "ERC20 transfer successful"
        }))
    }

    // ===== Phase 5: non-native leg support for DEX/lending =====
    //
    // Other modules name a non-native asset by its token *symbol*
    // (e.g. pool "NUSA-DEMO", lending asset "DEMO") or, equivalently,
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

    /// Phase 7: decimals of an ERC20 asset (symbol or address) from
    /// the registry. Errors for unknown tokens — valuation paths must
    /// fail rather than assume a decimals value.
    pub async fn erc20_decimals(&self, asset: &str) -> Result<u8, String> {
        let token_address = self.resolve_erc20(asset).await?;
        Ok(self
            .erc20_decimals
            .read()
            .await
            .get(&token_address)
            .copied()
            .unwrap_or(DEFAULT_TOKEN_DECIMALS))
    }

    /// Phase 7: decimals for any valued asset: native `NUSA` is
    /// [`NATIVE_DECIMALS`] by definition; anything else is looked up
    /// in the registry (unknown token = error, never an assumption).
    pub async fn asset_decimals(&self, asset: &str) -> Result<u8, String> {
        if asset.eq_ignore_ascii_case("NUSA") {
            Ok(NATIVE_DECIMALS)
        } else {
            self.erc20_decimals(asset).await
        }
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

    /// Mint ERC721 (NFT)
    pub async fn mint_nft(&self, req: MintNFTRequest) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(&req.token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", req.token_address))?
            .clone();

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

    /// Transfer NFT.
    ///
    /// NOTE (pre-existing API gap, unchanged): this takes no `from`, and
    /// the core token does not check the current owner, so any caller
    /// can move any NFT. Fixing that needs a signature/API change in
    /// server.rs + core/token.rs, which are outside this module.
    pub async fn transfer_nft(
        &self,
        token_address: &str,
        token_id: u128,
        to: String,
    ) -> Result<serde_json::Value, String> {
        let tokens = self.erc721_tokens.read().await;
        let token = tokens
            .get(token_address)
            .ok_or_else(|| format!("ERC721 token not found: {}", token_address))?
            .clone();

        let mut owners = self.erc721_owners.write().await;
        token.transfer(token_id, to.clone()).await?;
        owners
            .entry(token_address.to_string())
            .or_default()
            .insert(token_id, to.clone());

        Ok(json!({
            "success": true,
            "token_address": token_address,
            "token_id": token_id,
            "new_owner": to,
            "message": "NFT transferred successfully"
        }))
    }

    /// List all ERC20 tokens
    pub async fn list_erc20_tokens(&self) -> Result<serde_json::Value, String> {
        let tokens = self.erc20_tokens.read().await;
        let decimals = self.erc20_decimals.read().await;

        let token_list: Vec<serde_json::Value> = tokens
            .iter()
            .map(|(address, token)| {
                json!({
                    "address": address,
                    "name": token.name(),
                    "symbol": token.symbol(),
                    "total_supply": token.total_supply().to_string(),
                    "decimals": decimals.get(address).copied()
                        .unwrap_or(DEFAULT_TOKEN_DECIMALS)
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
        })
        .await
        .unwrap();
        reg.mint_nft(MintNFTRequest {
            token_address: "0xNFT_TNFT".into(),
            token_id: 8,
            owner: "bob".into(),
        })
        .await
        .unwrap();
        reg.transfer_nft("0xNFT_TNFT", 8, "carol".into())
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
    async fn decimals_stored_snapshot_and_valuation() {
        let reg = registry();
        // 6-decimal token (USDC-style) and 18-decimal token.
        for (symbol, decimals) in [("SIX", 6u8), ("EIGHTEEN", 18u8)] {
            let out = reg
                .create_token(CreateTokenRequest {
                    creator: Some("alice".into()),
                    name: symbol.into(),
                    symbol: symbol.into(),
                    total_supply: 1_000_000_000,
                    token_type: "ERC20".into(),
                    decimals: Some(decimals),
                })
                .await
                .unwrap();
            assert_eq!(out["decimals"], json!(decimals));
            assert_eq!(reg.erc20_decimals(symbol).await.unwrap(), decimals);
            assert_eq!(reg.asset_decimals(symbol).await.unwrap(), decimals);
        }
        assert_eq!(reg.asset_decimals("NUSA").await.unwrap(), 12);
        assert!(reg.asset_decimals("NOPE").await.is_err());
        // Valuation: 2.5 whole SIX at $4 = $10; same raw amount at
        // 18 decimals is worth 10^-12 of that.
        assert_eq!(usd_value(2_500_000, 6, 4.0), 10.0);
        assert_eq!(base_amount_for_usd(10.0, 6, 4.0), 2_500_000);
        assert_eq!(base_amount_for_usd(10.0, 18, 4.0), 2_500_000_000_000_000_000);
        assert!((usd_value(2_500_000_000_000_000_000, 18, 4.0) - 10.0).abs() < 1e-9);
        // Decimals survive snapshot/restore; oversized decimals rejected.
        let snap = reg.snapshot().await;
        assert_eq!(snap["erc20"]["0xTOKEN_SIX"]["decimals"], json!(6));
        let reg2 = registry();
        reg2.restore(snap).await.unwrap();
        assert_eq!(reg2.erc20_decimals("EIGHTEEN").await.unwrap(), 18);
        assert!(reg
            .create_token(CreateTokenRequest {
                creator: None,
                name: "Bad".into(),
                symbol: "BAD".into(),
                total_supply: 1,
                token_type: "ERC20".into(),
                decimals: Some(MAX_TOKEN_DECIMALS + 1),
            })
            .await
            .is_err());
        // Legacy snapshot without decimals restores as 12.
        let reg3 = registry();
        reg3.restore(json!({"v":1,"erc20":{"0xTOKEN_OLD":{
            "name":"Old","symbol":"OLD","total_supply":"100",
            "balances":{"alice":"100"}}},"erc721":{}}))
            .await
            .unwrap();
        assert_eq!(reg3.erc20_decimals("OLD").await.unwrap(), 12);
    }
}
