use crate::consensus::{BlockProducer, P2pNode};
use crate::core::auth;
use crate::core::contract::ContractEngine;
use crate::core::mempool::VerifiedAdmission;
use crate::core::module_log::{
    is_replicated_path, local_mutation_guard, try_committed_read_guard, AdmitOutcome,
    ModuleDispatch, ModuleMempool, ModuleOp,
};
use crate::core::nusa_tx::active_chain_id;
#[cfg(test)]
use crate::core::nusa_tx::MAINNET_CHAIN_ID;
use crate::core::nusa_tx::{VERSION_ED25519, VERSION_PQ, WALLET_GAS_PRICE_WEI};
use crate::core::{decode_eth_transfer, Mempool, NusaTxV1, WorldState};
use crate::rpc::bridge::{
    BridgeService, BurnUnlockRequest, Chain, ExternalCheckpoint, ExternalDepositRequest,
    ExternalWithdrawRequest, LockAssetsRequest, MintWrappedRequest,
};
use crate::rpc::dex::{
    AddLiquidityRequest, CreatePoolRequest, RemoveLiquidityRequest, SwapRequest,
    TransferSharesRequest, DEX,
};
use crate::rpc::eth::{
    format_block, format_log, format_pending_tx, format_receipt, format_tx, hex_quantity,
    merge_evm_receipt, native_to_wei, parse_account_address, parse_block_tag, parse_call_object,
    rpc_error, BlockTag,
};
use crate::rpc::gamefi::GameFiService;
use crate::rpc::governance::{CreateProposalRequest, GovernanceRpc, VoteRequest};
use crate::rpc::lending::{
    BorrowRequest, CreatePoolRequest as LendingCreatePoolRequest, DepositCollateralRequest,
    FlashLoanRequest, LendingProtocol, LiquidateRequest, RepayRequest, SupplyRequest,
    WithdrawCollateralRequest, WithdrawRequest,
};
use crate::rpc::marketplace::{
    BuyNFTRequest, CancelMarketplaceRequest, CreateAuctionRequest, ListNFTRequest,
    MintNFTRequest as MarketplaceMintRequest, NFTMarketplace, PlaceBidRequest,
};
use crate::rpc::oracle::{OracleService, SubmitPriceRequest};
use crate::rpc::privacy::{
    ShieldedPool, SHIELDED_CAPACITY, SHIELDED_ESCROW_ACCOUNT, SHIELDED_TREE_DEPTH,
};
use crate::rpc::private_contract::PrivateContractRegistry;
use crate::rpc::rollups::RollupService;
use crate::rpc::stablecoin::{
    BurnRequest as StablecoinBurnRequest, MintRequest as StablecoinMintRequest, RebalanceRequest,
    Stablecoin,
};
use crate::rpc::token::{
    ApproveNFTRequest, ApproveTokenRequest, CreateTokenRequest, MintNFTRequest,
    SetApprovalForAllNFTRequest, TokenRegistry, TransferFromNFTRequest, TransferFromTokenRequest,
    TransferTokenRequest,
};
use crate::rpc::wasm::{
    CallRequest as WasmCallRequest, DeployRequest as WasmDeployRequest,
    ExecuteRequest as WasmExecuteRequest, WasmRpc,
};
use crate::rpc::zkvm::{
    CompressZkVmRequest, ExecuteZkVmRequest, VerifyCompressedRequest, VerifyZkProofRequest,
    ZkVmService,
};
use crate::vm::WasmVM;
use hex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Component, Path};
use std::sync::Arc;
use tokio::sync::Mutex;
use warp::{Filter, Reply};

/// PQ signature schemes actually implemented (hybrid ML-DSA-44 in
/// signed-request auth). Everything else previously advertised here
/// was not implemented; it is reported under `not_implemented` by
/// `GET /v1/crypto/schemes` instead of being claimed as supported.
const PQ_SCHEMES: [&str; 1] = ["ML-DSA-44"];

const PQ_SCHEMES_NOT_IMPLEMENTED: [&str; 14] = [
    "Dilithium2",
    "ML-DSA-65",
    "ML-DSA-87",
    "Dilithium3",
    "Dilithium5",
    "Dilithium2-AES",
    "Dilithium3-AES",
    "Dilithium5-AES",
    "SPHINCS+-SHA2-128f-simple",
    "SPHINCS+-SHA2-128s-simple",
    "SPHINCS+-SHA2-192f-simple",
    "SPHINCS+-SHA2-192s-simple",
    "SPHINCS+-SHA2-256f-simple",
    "SPHINCS+-SHA2-256s-simple",
];

struct EthBlockTx {
    row: crate::core::state::TxInfo,
    receipt: Option<crate::core::evm_state::EvmReceiptRecord>,
    gas: Option<u128>,
    cumulative: Option<u128>,
    index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    pub params: serde_json::Value,
    pub id: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub result: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<serde_json::Value>,
    pub id: u128,
}

#[derive(Debug, serde::Deserialize)]
struct DexBootstrapRequest {
    #[serde(default)]
    operator: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct BridgeFeeEstimateRequest {
    amount: String,
    from_chain: String,
    to_chain: String,
}

/// Batch 85 scoped RPC API keys.
///
/// `RPC_API_KEY` remains the primary internal/operator key and
/// `RPC_API_KEYS` is a comma-separated list of additional internal
/// keys, one per privileged service (explorer, trading bot, Go
/// sidecar), so a leaked service key can be rotated without
/// rotating every service. `RPC_PUBLIC_API_KEY` is the distinct
/// key injected server-side by the public Caddy allowlist proxy:
/// it satisfies the general POST gate for public wallet/dApp
/// traffic but deliberately does NOT authorize the fail-closed
/// operator endpoints (`POST /v1/control/produce_block`,
/// `GET /state/snapshot/export`, `POST /state/snapshot/import`),
/// which require an internal key.
#[derive(Debug, Clone, Default)]
struct RpcApiKeys {
    internal: Vec<String>,
    public: Option<String>,
    /// The watchdog is a constrained service, never an operator identity.
    watchdog: Option<String>,
}

impl RpcApiKeys {
    fn from_parts(
        primary: Option<&str>,
        additional_csv: Option<&str>,
        public: Option<&str>,
    ) -> Self {
        let mut internal: Vec<String> = Vec::new();
        for raw in primary
            .into_iter()
            .chain(additional_csv.into_iter().flat_map(|v| v.split(',')))
        {
            let key = raw.trim().to_string();
            if !key.is_empty() && !internal.contains(&key) {
                internal.push(key);
            }
        }
        let public = public
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .filter(|v| {
                if internal.contains(v) {
                    eprintln!("⚠️ RPC_PUBLIC_API_KEY duplicates an internal RPC key; ignoring the public scope (use a distinct public key)");
                    false
                } else {
                    true
                }
            });
        Self {
            internal,
            public,
            watchdog: None,
        }
    }

    fn with_watchdog(mut self, watchdog: Option<&str>) -> Self {
        self.watchdog = watchdog
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        if let Some(watchdog) = self.watchdog.as_deref() {
            // A misconfigured duplicate must never grant the restricted
            // credential the broader role. Remove it even from the
            // internal list, fail closed, and require a distinct admin key.
            let before = self.internal.len();
            self.internal.retain(|key| !ct_eq(key, watchdog));
            let public_collision = self
                .public
                .as_deref()
                .is_some_and(|key| ct_eq(key, watchdog));
            if public_collision {
                self.public = None;
            }
            if before != self.internal.len() || public_collision {
                eprintln!("⚠️ RPC_WATCHDOG_API_KEY duplicates a broader RPC key; restricted scope takes precedence");
            }
        }
        self
    }

    fn from_env() -> Self {
        Self::from_parts(
            std::env::var("RPC_API_KEY").ok().as_deref(),
            std::env::var("RPC_API_KEYS").ok().as_deref(),
            std::env::var("RPC_PUBLIC_API_KEY").ok().as_deref(),
        )
        .with_watchdog(std::env::var("RPC_WATCHDOG_API_KEY").ok().as_deref())
    }

    fn is_configured(&self) -> bool {
        !self.internal.is_empty() || self.public.is_some() || self.watchdog.is_some()
    }

    fn is_watchdog(&self, provided: Option<&str>) -> bool {
        match (self.watchdog.as_deref(), provided) {
            (Some(expected), Some(value)) => ct_eq(value, expected),
            _ => false,
        }
    }

    fn watchdog_route_allowed(method: &str, path: &str) -> bool {
        if method == "POST" {
            // A scoped RPC credential is never sufficient by itself:
            // the existing signed request checks and L1 fraud re-execution
            // still independently govern the challenge.
            return path == "/rollups/proof/fraud";
        }
        if method != "GET" {
            return false;
        }
        if path == "/health" || path == "/rollups" || path == "/v1/chain/identity" {
            return true;
        }
        let segments: Vec<&str> = path.split('/').collect();
        match segments.as_slice() {
            ["", "rollups", id] => !id.is_empty(),
            ["", "rollups", id, "batch", bid] => !id.is_empty() && !bid.is_empty(),
            ["", "module", "op", id] => !id.is_empty(),
            _ => false,
        }
    }

    fn accepts_post(&self, path: &str, provided: Option<&str>) -> bool {
        self.accepts_general(provided)
            || (self.is_watchdog(provided) && Self::watchdog_route_allowed("POST", path))
    }

    fn accepts_internal(&self, provided: Option<&str>) -> bool {
        api_key_authorized(&self.internal, provided)
    }

    fn accepts_general(&self, provided: Option<&str>) -> bool {
        self.accepts_internal(provided)
            || match (&self.public, provided) {
                (Some(expected), Some(provided)) => ct_eq(provided, expected.as_str()),
                _ => false,
            }
    }

    fn primary(&self) -> Option<String> {
        self.internal
            .first()
            .cloned()
            .or_else(|| self.public.clone())
    }
}

#[derive(Clone)]
pub struct RpcServer {
    state: Arc<WorldState>,
    mempool: Arc<Mempool>,
    block_producer: Arc<BlockProducer>,
    trusted_rpc: bool,
    chain_id: u32,
    wasm_vm: Arc<Mutex<WasmVM>>,
    contract_engine: Arc<ContractEngine>,
    token_registry: TokenRegistry,
    nft_marketplace: NFTMarketplace,
    dex: DEX,
    lending: LendingProtocol,
    stablecoin: Stablecoin,
    bridge: BridgeService,
    oracle: OracleService,
    /// Phase 6 fixed-denomination shielded pool (replicated
    /// module "shielded"; snapshot persisted in module_state,
    /// escrow in account balances). Sync pool behind a tokio
    /// mutex; deposit/withdraw hold it across the escrow transfer
    /// so pool and escrow move together.
    shielded: Arc<Mutex<ShieldedPool>>,
    /// Batch 8 private contracts (replicated module
    /// "private-contracts"; OFF unless experimental ZK enabled).
    private_contracts: Arc<Mutex<PrivateContractRegistry>>,
    zkvm: ZkVmService,
    rollups: Arc<RollupService>,
    wasm_rpc: WasmRpc,
    gamefi: Arc<GameFiService>,
    /// Dev faucet: OFF unless FAUCET_ENABLED=true. Local/dev only —
    /// never enable on a public node, it mints balance out of thin air.
    faucet_enabled: bool,
    faucet_max_amount: u128,
    faucet_cooldown_secs: u64,
    faucet_last_claim: Arc<Mutex<std::collections::HashMap<String, std::time::Instant>>>,
    /// Scoped API keys (batch 85, see `RpcApiKeys`): internal
    /// per-service keys plus an optional distinct public-proxy key.
    api_keys: RpcApiKeys,
    p2p: Arc<Mutex<Option<Arc<P2pNode>>>>,
    auth_window_secs: i64,
    /// Phase 4: shared pending module ops + receipts. Replicated
    /// module POSTs are admitted here and executed only when their
    /// block finalizes (consensus) or is produced (single-node).
    module_mempool: Arc<ModuleMempool>,
    /// Per-process secret marking internal loopback dispatch of a
    /// finalized module op (skips admission auth; the op was already
    /// verified deterministically at execution). Never leaves the
    /// process except to our own RPC port.
    internal_secret: String,
    /// How long a module POST waits for finalization before
    /// returning 202 pending (env MODULE_OP_WAIT_SECS, default 20).
    module_wait_secs: u64,
    /// Batch 71: always false — PoW mining mode is disabled
    /// fail-closed (startup refuses MINING_MODE), so
    /// replicated endpoints never fall back to mining-mode
    /// local execution. Field retained so the admission
    /// logic keeps an explicit, auditable gate.
    mining_mode: bool,
    /// Concurrency limiter for CPU-heavy local endpoints (/zkvm/prove, /v1/wasm/execute).
    compute_semaphore: Arc<tokio::sync::Semaphore>,
    /// Bounded CPU-only transaction signature verification. No state reads
    /// are allowed until the committed-state guard is acquired.
    tx_verify_slots: Arc<tokio::sync::Semaphore>,
    /// Batch 36: concurrency limiter for the light-client
    /// state-proof endpoint. Proof building is O(state)
    /// (canonical entries + tree), so it gets its own small
    /// semaphore with fail-fast 429 instead of queueing
    /// behind — or starving — compute endpoints. No fee:
    /// rate/size limits only (anti-spam fee was rejected).
    proof_semaphore: Arc<tokio::sync::Semaphore>,
    /// Local recovery exports share this small budget. When consensus
    /// is active, RPC instead uses the P2P node's same outbound slots.
    local_snapshot_export_slots: Arc<tokio::sync::Semaphore>,
    /// Private read-only rollup audit pages have a separate response budget.
    rollup_audit_slots: Arc<tokio::sync::Semaphore>,
    /// Maximum HTTP request body size (bytes) enforced before auth/JSON parsing.
    max_body_bytes: usize,
    /// Maximum concurrent TCP connections accepted by the RPC listener.
    max_connections: usize,
    /// HTTP/1 header read timeout in seconds.
    header_read_timeout_secs: u64,
    /// HTTP request body read timeout in seconds.
    body_read_timeout_secs: u64,
    /// Set of module keys (`"token"`, `"dex"`, etc.) that have unpersisted mutations.
    dirty_modules: Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    /// Admin-signed upgrade proposals (`/upgrade/*`, batch 9).
    /// Defaults disabled (fail-closed 503); `main` installs the
    /// startup-guard outcome via `set_upgrade_startup` before run.
    upgrade: crate::rpc::upgrade::UpgradeService,
}

/// `module_state` key for `/v1/wasm` host storage (batch 16).
/// Bytecode for that route lives in the `wasm_contracts` table;
/// per-contract storage snapshots here, saved directly on each
/// storage-changing execute (like the tokenomics/UBI keys), not
/// via the dirty-module batch: the route is local, not a
/// replicated module op.
pub const WASM_STORAGE_KEY: &str = crate::core::state::WASM_STORAGE_STATE_KEY;

pub const ALL_PERSISTED_MODULES: &[&str] = &[
    "token",
    "marketplace",
    "dex",
    "lending",
    "stablecoin",
    "bridge",
    "oracle",
    "rollups",
    "gamefi",
    "shielded",
    "private-contracts",
];

impl RpcServer {
    pub fn new_with_state(
        state: Arc<WorldState>,
        mempool: Arc<Mempool>,
        block_producer: Arc<BlockProducer>,
    ) -> Self {
        let trusted_env = std::env::var("TRUSTED_RPC").unwrap_or_else(|_| "false".to_string());
        let trusted_rpc = trusted_env.to_lowercase() == "true";
        let wasm_vm = Arc::new(Mutex::new(WasmVM::new(1_000_000)));
        let contract_engine = Arc::new(ContractEngine::new());
        let token_registry = TokenRegistry::new(state.clone());
        let nft_marketplace = NFTMarketplace::new(state.clone());
        // Phase 5: DEX/lending share the node's TokenRegistry for
        // non-native legs; lending/stablecoin share the oracle.
        let oracle = OracleService::new();
        let dex = DEX::with_tokens(state.clone(), token_registry.clone());
        let lending =
            LendingProtocol::with_deps(state.clone(), token_registry.clone(), oracle.clone());
        // Phase 6: stablecoin shares the node's TokenRegistry so
        // ZRAXD is the real token, plus the shared oracle.
        let stablecoin =
            Stablecoin::with_deps(state.clone(), token_registry.clone(), oracle.clone());
        // Phase 6 bridge light client: resolve the external
        // checkpoint from env at startup and fail fast on partial
        // config / BRIDGE_REQUIRE_LIGHT_CLIENT=1 without a
        // checkpoint, instead of silently downgrading mint to the
        // legacy threshold-only path.
        let bridge = match ExternalCheckpoint::from_env() {
            Ok(checkpoint) => {
                if checkpoint.is_some() {
                    println!("🌉 Bridge light-client checkpoint configured (BRIDGE_EXTERNAL_*)");
                }
                BridgeService::with_deps(state.clone(), token_registry.clone(), checkpoint)
            }
            Err(e) => panic!("bridge light-client config invalid: {}", e),
        };
        let shielded = Arc::new(Mutex::new(ShieldedPool::from_env()));
        let private_contracts = Arc::new(Mutex::new(PrivateContractRegistry::new()));
        println!(
            "🛡️ Shielded pool: denomination {} base units (SHIELDED_DENOMINATION_BASE_UNITS), escrow {}",
            crate::rpc::privacy::denomination_from_env(),
            SHIELDED_ESCROW_ACCOUNT
        );
        let zkvm = ZkVmService::new();
        let l2_vm = Arc::new(nusa_vm::NusaVM::new());
        let rollups = Arc::new(RollupService::with_vm(state.clone(), l2_vm));
        let wasm_rpc = WasmRpc::with_state(1_000_000, state.clone());
        let gamefi = Arc::new(GameFiService::new(state.clone()));
        let mut faucet_enabled = std::env::var("FAUCET_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        // Batch 71: BFT block reward is the only production
        // emission path, so the dev faucet is forced OFF in
        // every production-like environment (mainnet,
        // testnet, NUSA_PRODUCTION) and in multi-validator
        // consensus mode — not just mainnet. Local dev only.
        let production_env = crate::core::state::production_env();
        let has_validators_env = std::env::var("VALIDATORS")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        if faucet_enabled && (production_env || has_validators_env) {
            eprintln!("🛑 Refusing FAUCET_ENABLED=true in production/mainnet/testnet or multi-validator consensus mode; forcing faucet OFF (BFT emission only, batch 71)");
            faucet_enabled = false;
        }
        // Default cap: 10 ZRAX (1 ZRAX = 1_000_000_000_000 units).
        // Batch 47: cap at 1_000 ZRAX even in dev; the supply
        // invariant already bounds total mint, this bounds a
        // single claim from a typo'd env.
        let faucet_max_amount = std::env::var("FAUCET_MAX_AMOUNT")
            .ok()
            .and_then(|v| v.parse::<u128>().ok())
            .map(|v| v.min(1_000_000_000_000_000))
            .unwrap_or(10_000_000_000_000);
        let faucet_cooldown_secs = resolve_capped_u64(
            std::env::var("FAUCET_COOLDOWN_SECS").ok().as_deref(),
            60,
            0,
            86_400,
        );
        if faucet_enabled {
            println!(
                "🚰 Dev faucet ENABLED (nusa_faucet, max {} units, cooldown {}s) — local/dev only!",
                faucet_max_amount, faucet_cooldown_secs
            );
        }
        let chain_id = active_chain_id();
        let server = Self {
            state,
            mempool,
            block_producer: block_producer.clone(),
            trusted_rpc,
            chain_id,
            wasm_vm,
            contract_engine,
            token_registry,
            nft_marketplace,
            dex,
            lending,
            stablecoin,
            bridge,
            oracle,
            shielded,
            private_contracts,
            zkvm,
            rollups,
            wasm_rpc,
            gamefi,
            faucet_enabled,
            faucet_max_amount,
            faucet_cooldown_secs,
            faucet_last_claim: Arc::new(Mutex::new(std::collections::HashMap::new())),
            api_keys: RpcApiKeys::from_env(),
            p2p: Arc::new(Mutex::new(None)),
            auth_window_secs: auth::resolve_auth_window_secs(
                std::env::var("AUTH_WINDOW_SECS").ok().as_deref(),
            ),
            module_mempool: Arc::new(ModuleMempool::new()),
            internal_secret: {
                use rand::RngCore;
                let mut buf = [0u8; 32];
                rand::rng().fill_bytes(&mut buf);
                hex::encode(buf)
            },
            module_wait_secs: resolve_capped_u64(
                std::env::var("MODULE_OP_WAIT_SECS").ok().as_deref(),
                20,
                1,
                120,
            ),
            // Batch 71: mining mode cannot be enabled by env.
            mining_mode: false,
            compute_semaphore: Arc::new(tokio::sync::Semaphore::new(resolve_capped_usize_env(
                std::env::var("RPC_MAX_CONCURRENT_COMPUTE").ok().as_deref(),
                4,
                1,
                64,
            ))),
            tx_verify_slots: Arc::new(tokio::sync::Semaphore::new(
                std::thread::available_parallelism()
                    .map(|n| n.get().saturating_sub(1).clamp(1, 8))
                    .unwrap_or(1),
            )),
            proof_semaphore: Arc::new(tokio::sync::Semaphore::new(
                std::env::var("RPC_MAX_CONCURRENT_PROOFS")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|&n| n > 0)
                    .map(|n| n.min(8))
                    .unwrap_or(2),
            )),
            local_snapshot_export_slots: Arc::new(tokio::sync::Semaphore::new(
                crate::consensus::p2p::MAX_OUTBOUND_SNAPSHOT_TRANSFERS,
            )),
            rollup_audit_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            max_body_bytes: resolve_capped_usize_env(
                std::env::var("RPC_MAX_BODY_BYTES").ok().as_deref(),
                2 * 1024 * 1024,
                1024,
                16 * 1024 * 1024,
            ),
            max_connections: resolve_capped_usize_env(
                std::env::var("RPC_MAX_CONNECTIONS").ok().as_deref(),
                256,
                1,
                4_096,
            ),
            header_read_timeout_secs: resolve_capped_u64(
                std::env::var("RPC_HEADER_READ_TIMEOUT_SECS")
                    .ok()
                    .as_deref(),
                10,
                1,
                120,
            ),
            body_read_timeout_secs: resolve_capped_u64(
                std::env::var("RPC_BODY_READ_TIMEOUT_SECS").ok().as_deref(),
                15,
                1,
                300,
            ),
            dirty_modules: Arc::new(std::sync::Mutex::new(
                ALL_PERSISTED_MODULES
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            )),
            upgrade: crate::rpc::upgrade::UpgradeService::disabled(),
        };
        // Phase 4: single-node producer executes module ops from the
        // same mempool via loopback dispatch.
        block_producer.set_module_runtime(server.module_mempool.clone(), server.module_dispatch());
        server
    }

    /// Loopback dispatch of a finalized module op to our own warp
    /// handlers. The internal secret header tells the hyper layer
    /// this is execution of an already-verified log entry, not a
    /// fresh submission.
    fn module_dispatch(&self) -> ModuleDispatch {
        let secret = self.internal_secret.clone();
        let api_key = self.api_keys.primary();
        let port: u16 = std::env::var("RPC_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8545);
        Arc::new(move |op: ModuleOp, _block_timestamp: i64| {
            let secret = secret.clone();
            let api_key = api_key.clone();
            Box::pin(async move {
                let url = if op.query.is_empty() {
                    format!("http://127.0.0.1:{}{}", port, op.path)
                } else {
                    format!("http://127.0.0.1:{}{}?{}", port, op.path, op.query)
                };
                let client = reqwest::Client::new();
                let mut req = client
                    .post(&url)
                    .header("x-nusa-internal", secret)
                    // Batch 19: forward the op's verified signer
                    // so handlers that fall back to it (wasm
                    // deploy fee payer, ubi claim, stablecoin
                    // liquidator) behave at replicated execution
                    // exactly as at local admission. Safe: this
                    // header is only trusted together with the
                    // per-process internal secret above; external
                    // requests still go through signature
                    // verification against this signer.
                    .header("x-nusa-signer", op.signer.clone())
                    .header("content-type", "application/json")
                    .body(op.body.clone());
                if let Some(key) = api_key {
                    req = req.header("x-api-key", key);
                }
                let resp = req
                    .send()
                    .await
                    .map_err(|e| format!("loopback dispatch {}: {}", op.path, e))?;
                let status = resp.status().as_u16();
                let text = resp.text().await.unwrap_or_default();
                let value: serde_json::Value = serde_json::from_str(&text)
                    .unwrap_or_else(|_| serde_json::json!({"error": text}));
                Ok((status, value))
            })
        })
    }

    /// Install the upgrade startup-guard outcome from `main`
    /// (admin-signed `/upgrade/*` endpoints; shared across clones).
    pub fn set_upgrade_startup(&self, startup: crate::core::upgrade::UpgradeStartup) {
        self.upgrade.install_startup(startup);
    }

    async fn chain_identity_reply(
        &self,
        provided: Option<&str>,
    ) -> warp::reply::WithStatus<warp::reply::Json> {
        if !self.api_keys.is_watchdog(provided) && !self.api_keys.accepts_internal(provided) {
            return unauthorized_reply();
        }
        let expected = crate::core::state::genesis_block_hash();
        match self.state.try_get_block(0).await {
            Ok(Some(row))
                if row.height == 0
                    && row.hash == expected
                    && row.prev_hash == crate::core::state::GENESIS_PREV_HASH
                    && row.ts == 0
                    && row.tx_count == 0 =>
            {
                warp::reply::with_status(
                    warp::reply::json(
                        &json!({"chain_id":self.chain_id,"genesis_hash":row.hash,"height":0}),
                    ),
                    warp::http::StatusCode::OK,
                )
            }
            _ => warp::reply::with_status(
                warp::reply::json(
                    &json!({"error":"stored chain identity unavailable or inconsistent"}),
                ),
                warp::http::StatusCode::SERVICE_UNAVAILABLE,
            ),
        }
    }

    pub async fn set_p2p(&self, node: Arc<P2pNode>) {
        node.set_module_runtime(self.module_mempool.clone(), self.module_dispatch());
        *self.p2p.lock().await = Some(node);
    }

    async fn gossip_tx(&self, tx: &NusaTxV1) {
        if let Some(node) = self.p2p.lock().await.clone() {
            let raw = format!("0x{}", hex::encode(tx.encode_signed()));
            tokio::spawn(async move {
                node.broadcast_tx(&raw).await;
            });
        }
    }

    fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
        let clean = value.trim_start_matches("0x");
        hex::decode(clean).map_err(|_| "Invalid hex payload".to_string())
    }

    fn parse_decimal_u128(value: &str) -> Result<u128, String> {
        value
            .parse::<u128>()
            .map_err(|_| format!("Invalid number: {}", value))
    }

    fn parse_decimal_u64(value: &str) -> Result<u64, String> {
        value
            .parse::<u64>()
            .map_err(|_| format!("Invalid number: {}", value))
    }

    fn parse_bridge_chain(value: &str) -> Chain {
        match value.to_lowercase().as_str() {
            "ethereum" | "eth" => Chain::Ethereum,
            "bitcoin" | "btc" => Chain::Bitcoin,
            "solana" | "sol" => Chain::Solana,
            "polygon" | "matic" => Chain::Polygon,
            "bsc" | "binance" | "binance smart chain" => Chain::BSC,
            "avalanche" | "avax" => Chain::Avalanche,
            "zarax" | "nusa" => Chain::ZRAX,
            _ => Chain::ZRAX,
        }
    }

    pub async fn load_wasm_from_db(&self) -> Result<usize, String> {
        let contracts = self.state.load_wasm_contracts().await?;
        {
            let mut vm = self.wasm_vm.lock().await;
            for contract in &contracts {
                vm.load_contract(
                    contract.contract_id.clone(),
                    contract.bytecode.clone(),
                    contract.commitment.clone(),
                );
            }
            // Host storage for the /v1/wasm route. Fail-closed:
            // a malformed snapshot errors instead of serving
            // empty storage and overwriting the real one on the
            // next execute.
            if let Some(value) = self.state.load_module_state(WASM_STORAGE_KEY).await? {
                vm.restore_storage(&value)
                    .map_err(|e| format!("restore {WASM_STORAGE_KEY} failed: {e}"))?;
            }
        }
        // /wasm route registry (bytecode + storage).
        self.wasm_rpc.load_persisted().await?;
        Ok(contracts.len())
    }

    async fn handle_nusa_send_tx(
        &self,
        tx_params: serde_json::Value,
        state: Arc<WorldState>,
    ) -> Result<String, String> {
        const MIN_FEE: u128 = 1;
        let from = tx_params
            .get("from")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing from".to_string())?;
        let to = tx_params
            .get("to")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing to".to_string())?;
        let amount_str = tx_params
            .get("amount")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing amount".to_string())?;
        let fee_str = tx_params
            .get("fee")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing fee".to_string())?;
        let seq_str = tx_params
            .get("sequence")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing sequence".to_string())?;
        let expected_chain_id = active_chain_id();
        let chain_id = match tx_params.get("chain_id") {
            None => expected_chain_id,
            Some(v) if v.is_u64() => {
                u32::try_from(v.as_u64().unwrap()).map_err(|_| "Invalid chain_id".to_string())?
            }
            Some(v) => v
                .as_str()
                .ok_or_else(|| "Invalid chain_id".to_string())?
                .parse::<u32>()
                .map_err(|_| "Invalid chain_id".to_string())?,
        };
        let version = match tx_params.get("version") {
            None => VERSION_ED25519,
            Some(v) if v.is_u64() => {
                let raw = v.as_u64().unwrap();
                u8::try_from(raw).map_err(|_| format!("Unsupported tx version: {}", raw))?
            }
            Some(v) => v
                .as_str()
                .ok_or_else(|| "Invalid tx version".to_string())?
                .parse::<u8>()
                .map_err(|_| "Invalid tx version".to_string())?,
        };
        let pubkey_hex = tx_params
            .get("pubkey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing pubkey".to_string())?;
        let sig_hex = tx_params
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing signature".to_string())?;
        let pq_pubkey_hex = tx_params.get("pq_pubkey").and_then(|v| v.as_str());
        let pq_sig_hex = tx_params.get("pq_signature").and_then(|v| v.as_str());
        let memo_hex = tx_params
            .get("memo")
            .map(|v| v.as_str().ok_or_else(|| "Invalid memo".to_string()))
            .transpose()?;

        let amount = Self::parse_decimal_u128(amount_str)?;
        let fee = Self::parse_decimal_u128(fee_str)?;
        let sequence = Self::parse_decimal_u64(seq_str)?;
        if chain_id != expected_chain_id {
            return Err(format!(
                "Invalid chain_id: expected {}, got {}",
                expected_chain_id, chain_id
            ));
        }

        if fee < MIN_FEE {
            return Err(format!("Fee too low: {}, minimum {}", fee, MIN_FEE));
        }

        if !matches!(version, VERSION_ED25519 | VERSION_PQ) {
            return Err(format!("Unsupported tx version: {}", version));
        }
        // Do not silently strip any PQ fields from an Ed-only payload.
        if version == VERSION_ED25519
            && (tx_params.get("pq_pubkey").is_some() || tx_params.get("pq_signature").is_some())
        {
            return Err("PQ fields require hybrid transaction version 4".to_string());
        }

        let pubkey_bytes = Self::parse_hex_bytes(pubkey_hex)?;
        if pubkey_bytes.len() != 32 {
            return Err("Invalid pubkey length".to_string());
        }
        let sig_bytes = Self::parse_hex_bytes(sig_hex)?;
        if sig_bytes.len() != 64 {
            return Err("Invalid signature length".to_string());
        }
        let (pq_pubkey, pq_signature) = if version == VERSION_PQ {
            let pk = Self::parse_hex_bytes(
                pq_pubkey_hex.ok_or_else(|| "Missing pq_pubkey".to_string())?,
            )?;
            let sig = Self::parse_hex_bytes(
                pq_sig_hex.ok_or_else(|| "Missing pq_signature".to_string())?,
            )?;
            // Enforce the exact native wire lengths before hashing, so
            // the structured path cannot sign/truncate the wire buffers.
            if pk.len() != zrax_pq_signatures::ml_dsa_44::public_key_bytes() {
                return Err("Invalid ML-DSA-44 public key length".to_string());
            }
            if sig.len() != zrax_pq_signatures::ml_dsa_44::signature_bytes() {
                return Err("Invalid ML-DSA-44 signature length".to_string());
            }
            (Some(pk), Some(sig))
        } else {
            (None, None)
        };

        let memo = memo_hex
            .map(Self::parse_hex_bytes)
            .transpose()?
            .unwrap_or_default();
        if memo.len() > u16::MAX as usize {
            return Err("Memo exceeds native wire length".to_string());
        }

        let to_bytes =
            NusaTxV1::address_to_bytes(to).map_err(|_| "Invalid to address".to_string())?;
        if NusaTxV1::address_from_account_bytes(&to_bytes) != to {
            return Err("Non-canonical to address".to_string());
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&pubkey_bytes);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig_bytes);

        let mut tx = NusaTxV1 {
            version,
            from: from.to_string(),
            to: to.to_string(),
            amount,
            fee,
            sequence,
            memo,
            chain_id,
            pubkey,
            signature,
            pq_pubkey,
            pq_signature,
            eth_tx_type: None,
            eth_gas_limit: None,
            eth_gas_price: None,
            eth_max_priority_fee_per_gas: None,
            eth_max_fee_per_gas: None,
            secp256k1_signature: None,
            eth_data: Vec::new(),
            eth_create: false,
            eth_access_list: Vec::new(),
            hash: String::new(),
        };
        tx.hash = tx.calculate_hash();
        let expected_from = tx.expected_from()?;
        if expected_from != from {
            return Err("From address does not match pubkey".to_string());
        }
        let verified = self.verify_admission(move || Ok(tx)).await?;
        self.admit_tx(verified, state, true).await
    }

    /// Parse/verify the owned transaction on a bounded blocking worker. The
    /// permit is held by the actual worker, not by the awaiting request, so
    /// cancellation cannot leak capacity or spawn unbounded background work.
    /// Neither this stage nor the closure may read/write speculative state.
    async fn verify_admission<F>(&self, decode: F) -> Result<VerifiedAdmission, String>
    where
        F: FnOnce() -> Result<NusaTxV1, String> + Send + 'static,
    {
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.tx_verify_slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| TX_VERIFICATION_BUSY.to_string())?
        .map_err(|_| TX_VERIFICATION_BUSY.to_string())?;
        let chain_id = self.chain_id;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let tx = decode()?;
            if tx.chain_id != chain_id {
                return Err(format!(
                    "Invalid chain_id: expected {}, got {}",
                    chain_id, tx.chain_id
                ));
            }
            VerifiedAdmission::verify(tx)
        })
        .await
        .map_err(|_| "Transaction verification worker failed".to_string())?
    }

    async fn admit_tx(
        &self,
        verified: VerifiedAdmission,
        state: Arc<WorldState>,
        strict_sender: bool,
    ) -> Result<String, String> {
        const MIN_FEE: u128 = 1;
        let tx = verified.transaction();
        if tx.fee < MIN_FEE {
            return Err(format!("Fee too low: {}, minimum {}", tx.fee, MIN_FEE));
        }

        // Only state-dependent admission needs the process-global committed
        // guard. Keep it through the mempool insertion (ensures admission
        // cannot race speculative rollback or block finalization). Signature
        // verification cannot hold this guard or serialize unrelated RPCs.
        let committed =
            tokio::time::timeout(std::time::Duration::from_secs(5), local_mutation_guard())
                .await
                .map_err(|_| TX_STATE_BUSY.to_string())?;
        // One committed, fallible balance+sequence lookup. A corrupt
        // account row is an error, never an absent/zero account.
        let (balance, expected_sequence) =
            match state.try_get_balance_and_sequence(&tx.from).await? {
                Some(pair) => pair,
                None if strict_sender => return Err("Sender not found".to_string()),
                // EVM wallets expect a fresh address to read
                // as nonce 0 / balance 0 rather than an error.
                None => (0, 0),
            };
        if expected_sequence != tx.sequence {
            return Err(format!(
                "Invalid sequence: expected {}, got {}",
                expected_sequence, tx.sequence
            ));
        }
        let total_cost = tx
            .amount
            .checked_add(tx.fee)
            .ok_or_else(|| "Overflow when computing total cost".to_string())?;
        if balance < total_cost {
            return Err(format!(
                "Insufficient balance: has {}, needs {} (amount {} + fee {})",
                balance, total_cost, tx.amount, tx.fee
            ));
        }
        let tx = tx.clone();
        self.mempool.add_verified_transaction(verified).await?;
        // Gossip is not a committed-state read or mutation.
        drop(committed);
        self.gossip_tx(&tx).await;
        Ok(tx.hash)
    }

    async fn handle_nusa_send_raw_tx(
        &self,
        raw_hex: String,
        state: Arc<WorldState>,
    ) -> Result<String, String> {
        let verified = self
            .verify_admission(move || {
                let raw_bytes = Self::parse_hex_bytes(&raw_hex)?;
                NusaTxV1::decode_raw(&raw_bytes)
            })
            .await?;
        self.admit_tx(verified, state, true).await
    }

    /// Resolve canonical order from the stored signed block payload when
    /// available, not the transaction table's per-sender sequence sort.
    /// Gas is actual EVM execution gas; native transactions consume no
    /// EVM gas. If a pruned receipt or legacy payload leaves a value
    /// unknown, report null rather than a synthetic transfer estimate.
    async fn eth_block_details(
        &self,
        state: &Arc<WorldState>,
        block: &crate::core::state::BlockInfo,
    ) -> Result<(Vec<EthBlockTx>, Option<u128>), String> {
        let height = u64::try_from(block.height)
            .map_err(|_| format!("block height {} out of range", block.height))?;
        let rows = state.txs_at_height(height).await?;
        let expected =
            usize::try_from(block.tx_count).map_err(|_| "negative block transaction count")?;
        if rows.len() != expected {
            return Err("block transaction rows unavailable or inconsistent".to_string());
        }
        if rows.is_empty() {
            return Ok((Vec::new(), Some(0)));
        }
        let mut ordered = Vec::with_capacity(rows.len());
        let mut canonical = false;
        if let Some(value) = state.load_block_payload(block.height).await? {
            let payload: crate::consensus::BlockPayload =
                serde_json::from_value(value).map_err(|e| format!("block payload: {e}"))?;
            if payload.height != height
                || payload.hash != block.hash
                || payload.txs.len() != expected
            {
                return Err("block payload and header mismatch".to_string());
            }
            let mut by_hash: std::collections::BTreeMap<_, _> = rows
                .into_iter()
                .map(|row| (row.hash.clone(), row))
                .collect();
            for raw in payload.txs {
                let tx = NusaTxV1::decode_raw(&Self::parse_hex_bytes(&raw)?)?;
                let row = by_hash
                    .remove(&tx.hash)
                    .ok_or("block payload transaction missing")?;
                ordered.push((row, Some(tx.version)));
            }
            canonical = true;
        } else {
            ordered.extend(rows.into_iter().map(|row| (row, None)));
        }
        let hashes: Vec<String> = ordered.iter().map(|(row, _)| row.hash.clone()).collect();
        let mut receipts = crate::core::evm_state::evm_receipts_for_hashes(state, &hashes).await?;
        let mut entries = Vec::with_capacity(ordered.len());
        let mut cumulative = Some(0u128);
        for (index, (row, version)) in ordered.into_iter().enumerate() {
            let receipt = receipts.remove(&row.hash);
            let gas = if let Some(evm) = &receipt {
                if evm.height != height {
                    return Err("EVM receipt height mismatch".to_string());
                }
                if version.is_some_and(|v| v != crate::core::nusa_tx::VERSION_SECP256K1) {
                    return Err("EVM receipt for non-EVM transaction".to_string());
                }
                Some(evm.gas_used as u128)
            } else if version.is_some_and(|v| v != crate::core::nusa_tx::VERSION_SECP256K1) {
                Some(0)
            } else {
                None
            };
            cumulative = cumulative.zip(gas).and_then(|(a, b)| a.checked_add(b));
            entries.push(EthBlockTx {
                row,
                receipt,
                gas,
                cumulative: if canonical || expected == 1 {
                    cumulative
                } else {
                    None
                },
                index: if canonical || expected == 1 {
                    Some(index)
                } else {
                    None
                },
            });
        }
        Ok((entries, cumulative))
    }

    async fn eth_block_object(
        &self,
        state: &Arc<WorldState>,
        block: &crate::core::state::BlockInfo,
        full_txs: bool,
    ) -> Result<serde_json::Value, String> {
        let (txs, gas_used) = self.eth_block_details(state, block).await?;
        let hashes: Vec<String> = txs.iter().map(|t| t.row.hash.clone()).collect();
        let full = if full_txs {
            Some(
                txs.iter()
                    .map(|t| {
                        let mut tx = format_tx(&t.row, Some(&block.hash), self.chain_id);
                        tx["transactionIndex"] = json!(t.index.map(|i| hex_quantity(i as u128)));
                        tx
                    })
                    .collect(),
            )
        } else {
            None
        };
        Ok(format_block(block, &hashes, full, gas_used))
    }

    /// Ethereum JSON-RPC adapter (MetaMask / Trust / Rabby).
    /// Translation only — see rpc::eth module docs.
    async fn handle_eth_request(
        &self,
        req: &JsonRpcRequest,
        state: Arc<WorldState>,
    ) -> (serde_json::Value, Option<serde_json::Value>) {
        let params = &req.params;
        let err = |code: i64, msg: String| (serde_json::Value::Null, Some(rpc_error(code, msg)));
        match req.method.as_str() {
            "eth_chainId" => (json!(hex_quantity(self.chain_id as u128)), None),
            "net_version" => (json!(self.chain_id.to_string()), None),
            "web3_clientVersion" => (json!("ZaraX/1.0.0"), None),
            "net_listening" => (json!(true), None),
            "eth_syncing" => (json!(false), None),
            "eth_accounts" => (json!([]), None),
            "eth_blockNumber" => match state.try_latest_block().await {
                // Empty chain reads 0; corrupt tip is an
                // internal error, not a fake genesis height.
                Ok(tip) => (
                    json!(hex_quantity(tip.map(|b| b.height).unwrap_or(0))),
                    None,
                ),
                Err(e) => err(-32603, e),
            },
            "eth_gasPrice" | "eth_maxPriorityFeePerGas" => {
                (json!(hex_quantity(WALLET_GAS_PRICE_WEI)), None)
            }
            "eth_getBalance" => {
                let address = match params.get(0).map(parse_account_address) {
                    Some(Ok(a)) => a,
                    Some(Err(e)) => return err(-32602, e),
                    None => return err(-32602, "Missing address".to_string()),
                };
                if let BlockTag::Number(n) = parse_block_tag(params, 1) {
                    let latest = match state.try_latest_block().await {
                        Ok(tip) => tip.map(|b| b.height).unwrap_or(0),
                        Err(e) => return err(-32603, e),
                    };
                    if n < latest {
                        return err(
                            -32000,
                            "Historical balances are not available; use latest".to_string(),
                        );
                    }
                }
                // Absent = fresh address = 0 (eth semantics);
                // corrupt row = internal error, not 0.
                let balance = match state.try_get_balance(&address).await {
                    Ok(bal) => bal.unwrap_or(0),
                    Err(e) => return err(-32603, e),
                };
                match native_to_wei(balance) {
                    Ok(wei) => (json!(hex_quantity(wei)), None),
                    Err(e) => err(-32000, e),
                }
            }
            "eth_getTransactionCount" => {
                let address = match params.get(0).map(parse_account_address) {
                    Some(Ok(a)) => a,
                    Some(Err(e)) => return err(-32602, e),
                    None => return err(-32602, "Missing address".to_string()),
                };
                let mut sequence = match state.try_get_sequence(&address).await {
                    Ok(seq) => seq.unwrap_or(0),
                    Err(e) => return err(-32603, e),
                };
                if parse_block_tag(params, 1) == BlockTag::Pending {
                    let pending = self.mempool.pending_sender_count(&address, sequence).await;
                    sequence = match sequence.checked_add(pending) {
                        Some(value) => value,
                        None => return err(-32603, "pending nonce overflow".to_string()),
                    };
                }
                (json!(hex_quantity(sequence as u128)), None)
            }
            "eth_estimateGas" => {
                let call = match params.get(0) {
                    Some(value) => match parse_call_object(value) {
                        Ok(call) => call,
                        Err(e) => return err(-32602, e),
                    },
                    None => return err(-32602, "Missing call object".to_string()),
                };
                // Plain transfer to an address without code:
                // intrinsic gas only.
                if call.data.is_empty() {
                    if let Some(to) = call.to {
                        match crate::core::evm_state::evm_get_code(&state, to).await {
                            Ok(code) if code.is_empty() => {
                                return (
                                    json!(hex_quantity(
                                        crate::vm::evm::intrinsic_gas_with_access_list(
                                            &[],
                                            false,
                                            &call.access_list,
                                        ) as u128
                                    )),
                                    None,
                                );
                            }
                            Ok(_) => {}
                            Err(e) => return err(-32603, e),
                        }
                    }
                }
                let gas_cap = call.gas.unwrap_or(30_000_000).min(30_000_000);
                let outcome = match call.to {
                    Some(to) => {
                        crate::core::evm_state::simulate_eth_call_with_access_list(
                            &state,
                            call.from,
                            to,
                            crate::vm::evm::U256::from_u128(call.value_wei),
                            call.data.clone(),
                            gas_cap,
                            self.chain_id,
                            &call.access_list,
                        )
                        .await
                    }
                    None => {
                        crate::core::evm_state::simulate_eth_deploy_with_access_list(
                            &state,
                            call.from,
                            crate::vm::evm::U256::from_u128(call.value_wei),
                            call.data.clone(),
                            gas_cap,
                            self.chain_id,
                            &call.access_list,
                        )
                        .await
                    }
                };
                match outcome {
                    Ok(outcome) if outcome.status == crate::vm::evm::EvmStatus::Success => {
                        (
                            // Batch 75: gas_used already
                            // includes intrinsic gas.
                            json!(hex_quantity(outcome.gas_used as u128)),
                            None,
                        )
                    }
                    Ok(outcome) => err(
                        -32000,
                        format!(
                            "execution reverted: {:?} 0x{}",
                            outcome.status,
                            hex::encode(&outcome.return_data)
                        ),
                    ),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_sendRawTransaction" => {
                let raw_hex = match params.get(0).and_then(|v| v.as_str()) {
                    Some(h) => h.to_string(),
                    None => return err(-32602, "Missing raw transaction".to_string()),
                };
                let raw = match Self::parse_hex_bytes(&raw_hex) {
                    Ok(b) => b,
                    Err(e) => return err(-32602, e),
                };
                let chain_id = self.chain_id;
                let verified = match self
                    .verify_admission(move || decode_eth_transfer(&raw, chain_id))
                    .await
                {
                    Ok(verified) => verified,
                    Err(e) => return err(tx_admission_error_code(&e), e),
                };
                match self.admit_tx(verified, state, false).await {
                    Ok(hash) => (json!(hash), None),
                    Err(e) => err(tx_admission_error_code(&e), e),
                }
            }
            "eth_getTransactionByHash" => {
                let hash = params
                    .get(0)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_lowercase();
                let stored = match state.try_get_tx(&hash).await {
                    Ok(row) => row,
                    Err(e) => return err(-32603, e),
                };
                if let Some(row) = stored {
                    let block_hash = match state.try_get_block(row.height).await {
                        Ok(b) => b.map(|b| b.hash),
                        Err(e) => return err(-32603, e),
                    };
                    (format_tx(&row, block_hash.as_deref(), self.chain_id), None)
                } else if let Some(tx) = self.mempool.find_transaction(&hash).await {
                    (format_pending_tx(&tx), None)
                } else {
                    (serde_json::Value::Null, None)
                }
            }
            "eth_getTransactionReceipt" => {
                let hash = params
                    .get(0)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_lowercase();
                match state.try_get_tx(&hash).await {
                    Ok(Some(row)) => {
                        let block = match state.try_get_block(row.height).await {
                            Ok(Some(b)) => b,
                            Ok(None) => return err(-32603, "receipt block missing".to_string()),
                            Err(e) => return err(-32603, e),
                        };
                        let (entries, _) = match self.eth_block_details(&state, &block).await {
                            Ok(details) => details,
                            Err(e) => return err(-32603, e),
                        };
                        let Some(entry) = entries.into_iter().find(|entry| entry.row.hash == hash)
                        else {
                            return err(
                                -32603,
                                "receipt transaction missing from block".to_string(),
                            );
                        };
                        let mut receipt = format_receipt(&row, Some(&block.hash));
                        if let Some(evm) = &entry.receipt {
                            receipt = merge_evm_receipt(receipt, evm, Some(&block.hash), &hash);
                        }
                        receipt["gasUsed"] = json!(entry.gas.map(hex_quantity));
                        receipt["cumulativeGasUsed"] = json!(entry.cumulative.map(hex_quantity));
                        receipt["transactionIndex"] =
                            json!(entry.index.map(|i| hex_quantity(i as u128)));
                        if let Some(logs) = receipt["logs"].as_array_mut() {
                            for log in logs {
                                log["transactionIndex"] =
                                    json!(entry.index.map(|i| hex_quantity(i as u128)));
                            }
                        }
                        (receipt, None)
                    }
                    // Pending or unknown: Ethereum semantics.
                    Ok(None) => (serde_json::Value::Null, None),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_getBlockByNumber" => {
                let full_txs = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
                let block = match parse_block_tag(params, 0) {
                    BlockTag::Earliest => state.try_get_block(0).await,
                    BlockTag::Number(n) => state.try_get_block(n).await,
                    BlockTag::Latest | BlockTag::Pending => state.try_latest_block().await,
                };
                match block {
                    Ok(Some(block)) => {
                        match self.eth_block_object(&state, &block, full_txs).await {
                            Ok(obj) => (obj, None),
                            Err(e) => err(-32603, e),
                        }
                    }
                    // Unknown block: null (eth semantics).
                    Ok(None) => (serde_json::Value::Null, None),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_getBlockByHash" => {
                let hash = params
                    .get(0)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_lowercase();
                let full_txs = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
                match state.try_get_block_by_hash(&hash).await {
                    Ok(Some(block)) => {
                        match self.eth_block_object(&state, &block, full_txs).await {
                            Ok(obj) => (obj, None),
                            Err(e) => err(-32603, e),
                        }
                    }
                    Ok(None) => (serde_json::Value::Null, None),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_getCode" => {
                let address = match params.get(0).map(parse_account_address) {
                    Some(Ok(a)) => a,
                    Some(Err(e)) => return err(-32602, e),
                    None => return err(-32602, "Missing address".to_string()),
                };
                let bytes = match NusaTxV1::address_to_bytes(&address) {
                    Ok(b) => b,
                    Err(e) => return err(-32602, e),
                };
                match crate::core::evm_state::evm_get_code(&state, bytes).await {
                    Ok(code) => (json!(format!("0x{}", hex::encode(code))), None),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_getStorageAt" => {
                let address = match params.get(0).map(parse_account_address) {
                    Some(Ok(a)) => a,
                    Some(Err(e)) => return err(-32602, e),
                    None => return err(-32602, "Missing address".to_string()),
                };
                let slot_hex = params
                    .get(1)
                    .and_then(|v| v.as_str())
                    .unwrap_or("0x0")
                    .trim_start_matches("0x");
                let slot_bytes = match hex::decode(if slot_hex.len() % 2 == 1 {
                    format!("0{slot_hex}")
                } else {
                    slot_hex.to_string()
                }) {
                    Ok(b) if b.len() <= 32 => b,
                    _ => return err(-32602, "Invalid storage slot".to_string()),
                };
                let bytes = match NusaTxV1::address_to_bytes(&address) {
                    Ok(b) => b,
                    Err(e) => return err(-32602, e),
                };
                let slot = crate::vm::evm::U256::from_be_bytes(&slot_bytes);
                match crate::core::evm_state::evm_get_storage(&state, bytes, slot).await {
                    Ok(value) => (
                        json!(format!("0x{}", hex::encode(value.to_be_bytes()))),
                        None,
                    ),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_call" => {
                let call = match params.get(0) {
                    Some(value) => match parse_call_object(value) {
                        Ok(call) => call,
                        Err(e) => return err(-32602, e),
                    },
                    None => return err(-32602, "Missing call object".to_string()),
                };
                let Some(to) = call.to else {
                    return err(
                        -32602,
                        "eth_call requires a `to` address (deployment simulation is eth_estimateGas without `to`)"
                            .to_string(),
                    );
                };
                if let BlockTag::Number(n) = parse_block_tag(params, 1) {
                    let latest = match state.try_latest_block().await {
                        Ok(tip) => tip.map(|b| b.height).unwrap_or(0),
                        Err(e) => return err(-32603, e),
                    };
                    if n < latest {
                        return err(
                            -32000,
                            "Historical eth_call is not available (no archive state); use latest"
                                .to_string(),
                        );
                    }
                }
                let gas_cap = call.gas.unwrap_or(30_000_000).min(30_000_000);
                match crate::core::evm_state::simulate_eth_call_with_access_list(
                    &state,
                    call.from,
                    to,
                    crate::vm::evm::U256::from_u128(call.value_wei),
                    call.data.clone(),
                    gas_cap,
                    self.chain_id,
                    &call.access_list,
                )
                .await
                {
                    Ok(outcome) if outcome.status == crate::vm::evm::EvmStatus::Success => (
                        json!(format!("0x{}", hex::encode(&outcome.return_data))),
                        None,
                    ),
                    Ok(outcome) => (
                        serde_json::Value::Null,
                        Some(json!({
                            "code": 3,
                            "message": format!("execution reverted: {:?}", outcome.status),
                            "data": format!("0x{}", hex::encode(&outcome.return_data)),
                        })),
                    ),
                    Err(e) => err(-32603, e),
                }
            }
            "eth_getLogs" => {
                let filter = params.get(0).cloned().unwrap_or(json!({}));
                let latest = match state.try_latest_block().await {
                    Ok(tip) => tip.map(|b| b.height as u64).unwrap_or(0),
                    Err(e) => return err(-32603, e),
                };
                let parse_tag = |value: Option<&serde_json::Value>, default: u64| -> u64 {
                    match value {
                        Some(serde_json::Value::String(s)) if s == "earliest" => 0,
                        Some(serde_json::Value::String(s)) if s == "latest" || s == "pending" => {
                            latest
                        }
                        Some(v) => crate::rpc::eth::parse_hex_quantity(v)
                            .map(|n| n as u64)
                            .unwrap_or(default),
                        None => default,
                    }
                };
                let from_height = parse_tag(filter.get("fromBlock"), latest);
                let to_height = parse_tag(filter.get("toBlock"), latest);
                let address = filter
                    .get("address")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let topic0 = filter
                    .get("topics")
                    .and_then(|v| v.as_array())
                    .and_then(|topics| topics.first())
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                match crate::core::evm_state::evm_get_logs(
                    &state,
                    from_height,
                    to_height,
                    address.as_deref(),
                    topic0.as_deref(),
                )
                .await
                {
                    Ok(logs) => {
                        let mut out = Vec::new();
                        for (height, hash, index, log) in logs {
                            let block_hash = state
                                .try_get_block(height as u128)
                                .await
                                .ok()
                                .flatten()
                                .map(|b| b.hash);
                            out.push(format_log(
                                &log,
                                block_hash.as_deref(),
                                height,
                                &hash,
                                index,
                            ));
                        }
                        (serde_json::Value::Array(out), None)
                    }
                    Err(e) => err(-32603, e),
                }
            }
            "eth_createAccessList" => {
                // Batch 77: real tracing. Pass 1 simulates with
                // the caller-supplied list (if any) and records
                // actual account/slot accesses; pass 2 re-runs
                // with the merged list so gasUsed is the cost
                // WITH the list applied (geth semantics).
                let call = match params.get(0) {
                    Some(value) => match parse_call_object(value) {
                        Ok(call) => call,
                        Err(e) => return err(-32602, e),
                    },
                    None => return err(-32602, "Missing call object".to_string()),
                };
                if let BlockTag::Number(n) = parse_block_tag(params, 1) {
                    let latest = match state.try_latest_block().await {
                        Ok(tip) => tip.map(|b| b.height).unwrap_or(0),
                        Err(e) => return err(-32603, e),
                    };
                    if n < latest {
                        return err(
                            -32000,
                            "Historical eth_createAccessList is not available (no archive state); use latest"
                                .to_string(),
                        );
                    }
                }
                let gas_cap = call.gas.unwrap_or(30_000_000).min(30_000_000);
                let simulate = |list: crate::core::nusa_tx::EthAccessList| {
                    let state = state.clone();
                    let call = call.clone();
                    let chain_id = self.chain_id;
                    async move {
                        match call.to {
                            Some(to) => {
                                crate::core::evm_state::simulate_eth_call_with_access_list(
                                    &state,
                                    call.from,
                                    to,
                                    crate::vm::evm::U256::from_u128(call.value_wei),
                                    call.data.clone(),
                                    gas_cap,
                                    chain_id,
                                    &list,
                                )
                                .await
                            }
                            None => {
                                crate::core::evm_state::simulate_eth_deploy_with_access_list(
                                    &state,
                                    call.from,
                                    crate::vm::evm::U256::from_u128(call.value_wei),
                                    call.data.clone(),
                                    gas_cap,
                                    chain_id,
                                    &list,
                                )
                                .await
                            }
                        }
                    }
                };
                let merge = |a: &crate::core::nusa_tx::EthAccessList,
                             b: &crate::core::nusa_tx::EthAccessList|
                 -> crate::core::nusa_tx::EthAccessList {
                    let mut map: std::collections::BTreeMap<
                        [u8; 20],
                        std::collections::BTreeSet<[u8; 32]>,
                    > = std::collections::BTreeMap::new();
                    for (addr, keys) in a.iter().chain(b.iter()) {
                        map.entry(*addr).or_default().extend(keys.iter().copied());
                    }
                    map.into_iter()
                        .map(|(addr, keys)| (addr, keys.into_iter().collect()))
                        .collect()
                };
                let first = match simulate(call.access_list.clone()).await {
                    Ok(outcome) => outcome,
                    Err(e) => return err(-32603, e),
                };
                let merged = merge(&call.access_list, &first.access_list);
                if merged.len() > crate::core::nusa_tx::MAX_ACCESS_LIST_ADDRESSES
                    || merged.iter().map(|(_, k)| k.len()).sum::<usize>()
                        > crate::core::nusa_tx::MAX_ACCESS_LIST_STORAGE_KEYS
                {
                    return err(-32000, "traced access list exceeds size caps".to_string());
                }
                let second = match simulate(merged.clone()).await {
                    Ok(outcome) => outcome,
                    Err(e) => return err(-32603, e),
                };
                let final_list = merge(&merged, &second.access_list);
                let mut result = json!({
                    "accessList": final_list.iter().map(|(addr, keys)| json!({
                        "address": format!("0x{}", hex::encode(addr)),
                        "storageKeys": keys.iter()
                            .map(|k| format!("0x{}", hex::encode(k)))
                            .collect::<Vec<_>>(),
                    })).collect::<Vec<_>>(),
                    "gasUsed": hex_quantity(second.gas_used as u128),
                });
                if second.status != crate::vm::evm::EvmStatus::Success {
                    result["error"] = json!(format!(
                        "execution reverted: {:?} 0x{}",
                        second.status,
                        hex::encode(&second.return_data)
                    ));
                }
                (result, None)
            }
            _ => err(-32601, format!("Method not found: {}", req.method)),
        }
    }

    async fn handle_request(&self, req: JsonRpcRequest, state: Arc<WorldState>) -> JsonRpcResponse {
        // Transaction admission owns a narrower guard after stateless
        // verification. All other committed RPC queries keep this outer guard.
        let _committed = if json_rpc_needs_committed_guard(&req.method)
            && !json_rpc_is_tx_admission(&req.method)
        {
            match tokio::time::timeout(std::time::Duration::from_secs(5), local_mutation_guard())
                .await
            {
                Ok(guard) => Some(guard),
                Err(_) => {
                    return JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: req.id,
                        result: serde_json::Value::Null,
                        error: Some(rpc_error(
                            -32005,
                            "state busy; retry against finalized state".to_string(),
                        )),
                    }
                }
            }
        } else {
            None
        };
        // Bound read execution as well as lock acquisition. Admission
        // takes its own guard and is not cancelled mid-write.
        if _committed.is_some() {
            let id = req.id;
            return match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.handle_request_inner(req, state),
            )
            .await
            {
                Ok(response) => response,
                Err(_) => JsonRpcResponse {
                    jsonrpc: "2.0".to_string(),
                    id,
                    result: serde_json::Value::Null,
                    error: Some(rpc_error(
                        -32005,
                        "committed state query timed out; retry".to_string(),
                    )),
                },
            };
        }
        self.handle_request_inner(req, state).await
    }

    async fn handle_request_inner(
        &self,
        req: JsonRpcRequest,
        state: Arc<WorldState>,
    ) -> JsonRpcResponse {
        let (result, error) = match req.method.as_str() {
            "nusa_getBalance" => {
                let address = match &req.params {
                    serde_json::Value::Array(arr) if !arr.is_empty() => {
                        arr[0].as_str().unwrap_or("")
                    }
                    _ => "",
                };
                if NusaTxV1::address_to_bytes(address).is_err() {
                    (
                        serde_json::Value::Null,
                        Some(json!({"code": -32000, "message": "Invalid address"})),
                    )
                } else {
                    match state.try_get_balance(address).await {
                        Ok(bal) => (json!(bal.unwrap_or(0).to_string()), None),
                        Err(e) => (
                            serde_json::Value::Null,
                            Some(json!({"code": -32603, "message": e})),
                        ),
                    }
                }
            }
            "nusa_getSequence" => {
                let address = match &req.params {
                    serde_json::Value::Array(arr) if !arr.is_empty() => {
                        arr[0].as_str().unwrap_or("")
                    }
                    _ => "",
                };
                if NusaTxV1::address_to_bytes(address).is_err() {
                    (
                        serde_json::Value::Null,
                        Some(json!({"code": -32000, "message": "Invalid address"})),
                    )
                } else {
                    match state.try_get_sequence(address).await {
                        Ok(seq) => (json!(seq.unwrap_or(0).to_string()), None),
                        Err(e) => (
                            serde_json::Value::Null,
                            Some(json!({"code": -32603, "message": e})),
                        ),
                    }
                }
            }
            "nusa_getMempoolSize" => {
                let size = self.mempool.size().await;
                (json!(size.to_string()), None)
            }
            "nusa_sendRawTx" => {
                if let Some(raw_hex) = req.params.get(0).and_then(|v| v.as_str()) {
                    match self
                        .handle_nusa_send_raw_tx(raw_hex.to_string(), state.clone())
                        .await
                    {
                        Ok(hash) => (json!(hash), None),
                        Err(err) => (
                            serde_json::Value::Null,
                            Some(rpc_error(tx_admission_error_code(&err), err)),
                        ),
                    }
                } else {
                    (
                        serde_json::Value::Null,
                        Some(json!({"code": -32602, "message": "Missing raw tx"})),
                    )
                }
            }
            "nusa_sendTx" => {
                if !self.trusted_rpc {
                    (
                        serde_json::Value::Null,
                        Some(
                            json!({"code": -32000, "message": "nusa_sendTx disabled; use nusa_sendRawTx"}),
                        ),
                    )
                } else if let Some(tx_params) = req.params.get(0) {
                    match self
                        .handle_nusa_send_tx(tx_params.clone(), state.clone())
                        .await
                    {
                        Ok(hash) => (json!(hash), None),
                        Err(err) => (
                            serde_json::Value::Null,
                            Some(rpc_error(tx_admission_error_code(&err), err)),
                        ),
                    }
                } else {
                    (
                        serde_json::Value::Null,
                        Some(json!({"code": -32602, "message": "Missing tx"})),
                    )
                }
            }
            "nusa_getTx" => {
                let hash = match &req.params {
                    serde_json::Value::Array(arr) if !arr.is_empty() => {
                        arr[0].as_str().unwrap_or("")
                    }
                    _ => "",
                };
                match state.try_get_tx(hash).await {
                    Ok(Some(row)) => (
                        json!({
                            "hash": row.hash,
                            "height": row.height,
                            "from": row.from_addr,
                            "to": row.to_addr,
                            "amount": row.amount,
                            "fee": row.fee,
                            "sequence": row.sequence,
                            "status": row.status,
                            "ts": row.ts,
                        }),
                        None,
                    ),
                    Ok(None) => (serde_json::Value::Null, None),
                    Err(e) => (
                        serde_json::Value::Null,
                        Some(json!({"code": -32603, "message": e})),
                    ),
                }
            }
            "nusa_getBlock" => {
                let height_val = match &req.params {
                    serde_json::Value::Array(arr) if !arr.is_empty() => {
                        if let Some(s) = arr[0].as_str() {
                            Self::parse_decimal_u64(s).unwrap_or(0)
                        } else {
                            arr[0].as_u64().unwrap_or(0)
                        }
                    }
                    _ => 0,
                };
                match state.try_get_block(height_val as u128).await {
                    Ok(Some(row)) => (
                        json!({
                            "height": row.height,
                            "hash": row.hash,
                            "prev_hash": row.prev_hash,
                            "ts": row.ts,
                            "tx_count": row.tx_count,
                        }),
                        None,
                    ),
                    Ok(None) => (serde_json::Value::Null, None),
                    Err(e) => (
                        serde_json::Value::Null,
                        Some(json!({"code": -32603, "message": e})),
                    ),
                }
            }
            "nusa_getLatestBlock" => match state.try_latest_block().await {
                Ok(Some(row)) => (
                    json!({
                        "height": row.height,
                        "hash": row.hash,
                        "prev_hash": row.prev_hash,
                        "ts": row.ts,
                        "tx_count": row.tx_count,
                    }),
                    None,
                ),
                Ok(None) => (serde_json::Value::Null, None),
                Err(e) => (
                    serde_json::Value::Null,
                    Some(json!({"code": -32603, "message": e})),
                ),
            },
            "nusa_faucet" => {
                // Dev-only faucet. Params: ["nusa1...", "amount"] or
                // [{"address": "nusa1...", "amount": "123"}]. Amount is
                // optional and capped by FAUCET_MAX_AMOUNT.
                if !self.faucet_enabled {
                    (
                        serde_json::Value::Null,
                        Some(
                            json!({"code": -32000, "message": "Faucet disabled; set FAUCET_ENABLED=true for local/dev use"}),
                        ),
                    )
                } else {
                    let (address, amount_str) = match &req.params {
                        serde_json::Value::Array(arr) => {
                            let addr = arr
                                .first()
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let amt = arr.get(1).and_then(|v| v.as_str()).map(|s| s.to_string());
                            (addr, amt)
                        }
                        serde_json::Value::Object(obj) => {
                            let addr = obj
                                .get("address")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let amt = obj
                                .get("amount")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            (addr, amt)
                        }
                        _ => (String::new(), None),
                    };
                    if NusaTxV1::address_to_bytes(&address).is_err() {
                        (
                            serde_json::Value::Null,
                            Some(
                                json!({"code": -32000, "message": "Invalid address: expected bech32 nusa1..."}),
                            ),
                        )
                    } else {
                        let amount = match amount_str {
                            Some(s) => Self::parse_decimal_u128(&s).unwrap_or(0),
                            None => self.faucet_max_amount,
                        };
                        if amount == 0 || amount > self.faucet_max_amount {
                            (
                                serde_json::Value::Null,
                                Some(
                                    json!({"code": -32000, "message": format!("Amount must be 1..={} units", self.faucet_max_amount)}),
                                ),
                            )
                        } else {
                            // Phase 6: faucet credit is a local-only
                            // mutation; hold the local-mutation guard
                            // so it cannot join an ambient block
                            // transaction (rollback would undo a
                            // claim the client was told succeeded).
                            let _local_guard = local_mutation_guard().await;
                            let cooldown_ok = {
                                let mut last = self.faucet_last_claim.lock().await;
                                let now = std::time::Instant::now();
                                match last.get(&address) {
                                    Some(t)
                                        if now.duration_since(*t).as_secs()
                                            < self.faucet_cooldown_secs =>
                                    {
                                        false
                                    }
                                    _ => {
                                        last.insert(address.clone(), now);
                                        true
                                    }
                                }
                            };
                            if !cooldown_ok {
                                (
                                    serde_json::Value::Null,
                                    Some(
                                        json!({"code": -32000, "message": format!("Faucet cooldown: wait {}s between claims for this address", self.faucet_cooldown_secs)}),
                                    ),
                                )
                            } else {
                                // Gate 4: faucet units are NEW supply — counted in
                                // total_minted and rejected at MAX_SUPPLY, never
                                // credited unaccounted (even though the faucet is
                                // dev-only / forced off on mainnet+validators).
                                match state.mint_with_cap(&address, amount, "faucet").await {
                                    Ok(_) => {
                                        // Mint succeeded; a failed
                                        // balance re-read reports
                                        // the error instead of a
                                        // fake 0 balance.
                                        let balance = match state.try_get_balance(&address).await {
                                            Ok(bal) => bal.unwrap_or(0),
                                            Err(e) => {
                                                self.faucet_last_claim
                                                    .lock()
                                                    .await
                                                    .remove(&address);
                                                return JsonRpcResponse {
                                                    jsonrpc: "2.0".to_string(),
                                                    result: serde_json::Value::Null,
                                                    error: Some(
                                                        json!({"code": -32603, "message": format!("faucet minted {} but balance re-read failed: {}", amount, e)}),
                                                    ),
                                                    id: req.id,
                                                };
                                            }
                                        };
                                        (
                                            json!({
                                                "address": address,
                                                "amount": amount.to_string(),
                                                "balance": balance.to_string(),
                                            }),
                                            None,
                                        )
                                    }
                                    Err(err) => {
                                        // Failed mint (e.g. supply cap) must not
                                        // consume the cooldown.
                                        self.faucet_last_claim.lock().await.remove(&address);
                                        (
                                            serde_json::Value::Null,
                                            Some(json!({"code": -32000, "message": err})),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                if req.method.starts_with("eth_")
                    || req.method.starts_with("net_")
                    || req.method.starts_with("web3_")
                {
                    self.handle_eth_request(&req, state.clone()).await
                } else {
                    (
                        serde_json::Value::Null,
                        Some(json!({"code": -32601, "message": "Method not found"})),
                    )
                }
            }
        };

        JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            result,
            error,
            id: req.id,
        }
    }

    // ===== Phase 5 explorer RPC =====
    //
    // GET /explorer/block/{height} ->
    //   {"height":N,"hash":"0x..","prev_hash":"0x..","timestamp":T,
    //    "txs":[{"hash","from","to","amount","fee","sequence","status"}],
    //    "module_ops":[{"op_id","path","signer","success":bool|null}]}
    //   Amounts/fees are decimal strings (base units). module_ops
    //   come from the stored block payload; `success` is read from
    //   the module_receipts table when present, else null (older
    //   DBs / receipt not persisted) — never fabricated.
    // GET /explorer/address/{addr}/history ->
    //   {"address":A,"balance":"<base units>",
    //    "history":[{"height":N,"kind":"tx"|"module_op",
    //                 "hash":..,"counterparty":..,"amount":"..",
    //                 "path":.. (module_op only),"direction":"in"|"out"|"self"}]}
    //   Newest first, capped at 200 entries. Module ops are those
    //   whose signer is the address (from block payloads).
    // Errors are JSON {"error": "..."} with 400 (invalid input) /
    // 404 (unknown block) / 500 (corrupt row or DB error,
    // batch 41) — never plain-text, never a fake empty result.

    async fn explorer_block(&self, height_raw: &str) -> (u16, serde_json::Value) {
        // Batch 41: 404 = block absent, 500 = corrupt row /
        // DB error. The old code folded both into 404 (via
        // the Option wrapper) and folded tx/payload query
        // failures into an empty list — an explorer showing
        // a healthy empty block over a broken DB.
        let err500 = |e: String| (500, json!({"error": e}));
        let height: u128 = match height_raw.trim().parse() {
            Ok(h) => h,
            Err(_) => {
                return (
                    400,
                    json!({"error": format!("invalid block height: {:?}", height_raw)}),
                )
            }
        };
        let block = match self.state.try_get_block(height).await {
            Ok(Some(b)) => b,
            Ok(None) => return (404, json!({"error": format!("block {} not found", height)})),
            Err(e) => return err500(e),
        };
        // Checked binds: `height as i64` wrapped a huge
        // height into a negative one and queried the wrong
        // rows (batch 40 fixed this in state.rs; the raw
        // SQL here still cast).
        let height_i64 = match i64::try_from(height) {
            Ok(h) => h,
            Err(_) => return err500(format!("block height {} out of range", height)),
        };
        let height_u64 = match u64::try_from(height) {
            Ok(h) => h,
            Err(_) => return err500(format!("block height {} out of range", height)),
        };

        // Native txs in this block (transactions table).
        let mut txs: Vec<serde_json::Value> = Vec::new();
        if let Some(pool) = self.state.pool() {
            use sqlx::Row;
            let rows = match sqlx::query(
                "SELECT hash, from_addr, to_addr, amount::text AS amount, \
                        fee::text AS fee, sequence, status \
                 FROM transactions WHERE height = $1 ORDER BY sequence, hash",
            )
            .bind(height_i64)
            .fetch_all(&pool)
            .await
            {
                Ok(rows) => rows,
                Err(e) => return err500(format!("explorer tx query: {}", e)),
            };
            for row in rows {
                let decoded = (
                    row.try_get::<String, _>("hash"),
                    row.try_get::<String, _>("from_addr"),
                    row.try_get::<String, _>("to_addr"),
                    row.try_get::<String, _>("amount"),
                    row.try_get::<String, _>("fee"),
                    row.try_get::<i64, _>("sequence"),
                    row.try_get::<String, _>("status"),
                );
                match decoded {
                    (Ok(hash), Ok(from), Ok(to), Ok(amount), Ok(fee), Ok(sequence), Ok(status)) => {
                        if sequence < 0 {
                            return err500(format!(
                                "corrupt tx row at height {}: negative sequence",
                                height
                            ));
                        }
                        txs.push(json!({
                            "hash": hash,
                            "from": from,
                            "to": to,
                            "amount": amount,
                            "fee": fee,
                            "sequence": sequence,
                            "status": status,
                        }));
                    }
                    _ => {
                        return err500(format!(
                            "corrupt tx row at height {}: undecodable column",
                            height
                        ))
                    }
                }
            }
        } else {
            // Batch 27: embedded-KV / in-memory backend — same
            // data via the WorldState accessor instead of raw SQL.
            match self.state.txs_at_height(height_u64).await {
                Ok(rows) => {
                    for row in rows {
                        txs.push(json!({
                            "hash": row.hash,
                            "from": row.from_addr,
                            "to": row.to_addr,
                            "amount": row.amount,
                            "fee": row.fee,
                            "sequence": row.sequence,
                            "status": row.status,
                        }));
                    }
                }
                Err(e) => return err500(e),
            }
        }

        // Module ops from the stored block payload + receipt
        // success. A payload load ERROR is 500; an absent
        // payload (older block) stays an empty op list, and
        // a missing receipt row stays `success: null` —
        // absent vs corrupt, never fabricated either way.
        let mut module_ops: Vec<serde_json::Value> = Vec::new();
        let payload = match self.state.load_block_payload(height).await {
            Ok(payload) => payload,
            Err(e) => return err500(e),
        };
        if let Some(payload) = payload {
            let mut success_by_op: std::collections::HashMap<String, bool> =
                std::collections::HashMap::new();
            if let Some(pool) = self.state.pool() {
                use sqlx::Row;
                // module_receipts is created by schema init,
                // so a query error here is a real DB error.
                let rows = match sqlx::query(
                    "SELECT op_id, success FROM module_receipts WHERE height = $1",
                )
                .bind(height_i64)
                .fetch_all(&pool)
                .await
                {
                    Ok(rows) => rows,
                    Err(e) => return err500(format!("explorer receipt query: {}", e)),
                };
                for row in rows {
                    match (
                        row.try_get::<String, _>("op_id"),
                        row.try_get::<bool, _>("success"),
                    ) {
                        (Ok(op_id), Ok(success)) => {
                            success_by_op.insert(op_id, success);
                        }
                        _ => return err500(format!("corrupt receipt row at height {}", height)),
                    }
                }
            } else {
                // Batch 27: embedded-KV / in-memory receipt success.
                match self.state.ops_at_height(height_u64).await {
                    Ok(ops) => {
                        for op in ops {
                            if let (Some(id), Some(success)) = (
                                op.get("op_id").and_then(|v| v.as_str()),
                                op.get("success").and_then(|v| v.as_bool()),
                            ) {
                                success_by_op.insert(id.to_string(), success);
                            }
                        }
                    }
                    Err(e) => return err500(e),
                }
            }
            if let Some(ops) = payload.get("module_ops").and_then(|v| v.as_array()) {
                for op in ops {
                    let parsed: Option<ModuleOp> = serde_json::from_value(op.clone()).ok();
                    let op_id = parsed.as_ref().map(|o| o.id());
                    let success = op_id.as_ref().and_then(|id| success_by_op.get(id).copied());
                    module_ops.push(json!({
                        "op_id": op_id,
                        "path": op.get("path").and_then(|v| v.as_str()).unwrap_or_default(),
                        "signer": op.get("signer").and_then(|v| v.as_str()).unwrap_or_default(),
                        "success": success,
                    }));
                }
            }
        }

        (
            200,
            json!({
                "height": height_u64,
                "hash": block.hash,
                "prev_hash": block.prev_hash,
                "timestamp": block.ts,
                "txs": txs,
                "module_ops": module_ops,
            }),
        )
    }

    /// Batch 58: `limit` (1..=200, default 200) and
    /// `offset` (0..=10000, default 0) paginate the merged
    /// newest-first history. Response adds limit/offset/
    /// truncated (additive). `truncated` is true when more
    /// entries exist beyond the page or the KV payload scan
    /// hit its bound — never a silently partial history.
    async fn explorer_address_history(
        &self,
        addr: &str,
        limit_raw: Option<&str>,
        offset_raw: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let parse_page = |raw: Option<&str>, default: usize, max: usize, name: &str| match raw {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= max && (name != "limit" || *n >= 1))
                .ok_or_else(|| format!("invalid {}: {:?}", name, v)),
        };
        let (limit, offset) = match (
            parse_page(limit_raw, 200, 200, "limit"),
            parse_page(offset_raw, 0, 10_000, "offset"),
        ) {
            (Ok(l), Ok(o)) => (l, o),
            (Err(e), _) | (_, Err(e)) => {
                return (400, json!({"error": e}));
            }
        };
        let fetch = offset + limit + 1; // +1 detects truncation
                                        // Batch 41: same absent-vs-corrupt split — absent
                                        // account reads balance 0 with empty history (an
                                        // address need not exist to be queried), corrupt
                                        // row / DB error is 500, never a fake empty history.
        let err500 = |e: String| (500, json!({"error": e}));
        let addr = addr.trim();
        if addr.is_empty() || addr.len() > 128 || addr.chars().any(|c| c.is_whitespace()) {
            return (
                400,
                json!({"error": format!("invalid address: {:?}", addr)}),
            );
        }
        let balance = match self.state.try_get_balance(addr).await {
            Ok(bal) => bal.unwrap_or(0),
            Err(e) => return err500(e),
        };
        let mut history: Vec<serde_json::Value> = Vec::new();
        let mut scan_truncated = false;

        if let Some(pool) = self.state.pool() {
            use sqlx::Row;
            // Native txs involving the address.
            let rows = match sqlx::query(
                "SELECT hash, height, from_addr, to_addr, amount::text AS amount, status \
                 FROM transactions WHERE from_addr = $1 OR to_addr = $1 \
                 ORDER BY height DESC LIMIT $2",
            )
            .bind(addr)
            .bind(fetch as i64)
            .fetch_all(&pool)
            .await
            {
                Ok(rows) => rows,
                Err(e) => return err500(format!("explorer history query: {}", e)),
            };
            for row in rows {
                let decoded = (
                    row.try_get::<String, _>("hash"),
                    row.try_get::<i64, _>("height"),
                    row.try_get::<String, _>("from_addr"),
                    row.try_get::<String, _>("to_addr"),
                    row.try_get::<String, _>("amount"),
                    row.try_get::<String, _>("status"),
                );
                match decoded {
                    (Ok(hash), Ok(height), Ok(from), Ok(to), Ok(amount), Ok(status)) => {
                        if height < 0 {
                            return err500(
                                "corrupt tx row in history: negative height".to_string(),
                            );
                        }
                        let direction = if from == addr && to == addr {
                            "self"
                        } else if from == addr {
                            "out"
                        } else {
                            "in"
                        };
                        history.push(json!({
                            "height": height,
                            "kind": "tx",
                            "hash": hash,
                            "counterparty": if direction == "out" { to } else { from },
                            "amount": amount,
                            "direction": direction,
                            "status": status,
                        }));
                    }
                    _ => {
                        return err500("corrupt tx row in history: undecodable column".to_string())
                    }
                }
            }
            // Module ops signed by the address, from block payloads.
            let payload_rows = match sqlx::query(
                "SELECT height, payload FROM block_data \
                 WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(\
                     COALESCE(payload->'module_ops', '[]'::jsonb)) op \
                     WHERE op->>'signer' = $1) \
                 ORDER BY height DESC LIMIT $2",
            )
            .bind(addr)
            .bind(fetch as i64)
            .fetch_all(&pool)
            .await
            {
                Ok(rows) => rows,
                Err(e) => return err500(format!("explorer payload query: {}", e)),
            };
            for row in payload_rows {
                let (height, payload) = match (
                    row.try_get::<i64, _>("height"),
                    row.try_get::<serde_json::Value, _>("payload"),
                ) {
                    (Ok(h), Ok(p)) if h >= 0 => (h, p),
                    _ => return err500("corrupt block_data row in history".to_string()),
                };
                if let Some(ops) = payload.get("module_ops").and_then(|v| v.as_array()) {
                    for op in ops {
                        if op.get("signer").and_then(|v| v.as_str()) == Some(addr) {
                            let parsed: Option<ModuleOp> = serde_json::from_value(op.clone()).ok();
                            history.push(json!({
                                "height": height as u64,
                                "kind": "module_op",
                                "hash": parsed.as_ref().map(|o| o.id()),
                                "counterparty": null,
                                "amount": null,
                                "direction": "self",
                                "path": op.get("path").and_then(|v| v.as_str()).unwrap_or_default(),
                            }));
                        }
                    }
                }
            }
        } else {
            // Batch 27: embedded-KV / in-memory native txs via
            // the WorldState accessor (was Postgres-only).
            let hist = match self.state.address_history(addr, fetch as u32).await {
                Ok(hist) => hist,
                Err(e) => return err500(e),
            };
            if let Some(txs) = hist.get("txs").and_then(|v| v.as_array()) {
                for tx in txs {
                    let from = tx.get("from").and_then(|v| v.as_str()).unwrap_or_default();
                    let to = tx.get("to").and_then(|v| v.as_str()).unwrap_or_default();
                    let direction = if from == addr && to == addr {
                        "self"
                    } else if from == addr {
                        "out"
                    } else {
                        "in"
                    };
                    history.push(json!({
                        "height": tx.get("height").and_then(|v| v.as_str())
                            .and_then(|h| h.parse::<u64>().ok()).unwrap_or_default(),
                        "kind": "tx",
                        "hash": tx.get("hash").cloned().unwrap_or_default(),
                        "counterparty": if direction == "out" { to } else { from },
                        "amount": tx.get("amount").cloned().unwrap_or_default(),
                        "direction": direction,
                        "status": tx.get("status").cloned().unwrap_or_default(),
                    }));
                }
            }
            // Batch 58: scan stored payloads newest-first in
            // 1000-height windows from the tip. The old scan
            // read heights 0..1000 only, so module ops above
            // height 1000 silently vanished from history.
            // Bounded at 100 windows (100k blocks); hitting
            // the bound sets `scan_truncated`.
            let mut ops_found = 0usize;
            let tip = match self.state.try_latest_block().await {
                Ok(b) => b.map(|b| b.height).unwrap_or(0),
                Err(e) => return err500(e),
            };
            let mut window_top = tip;
            let mut windows = 0u32;
            'scan: loop {
                let from = window_top.saturating_sub(999);
                let payloads = match self.state.load_block_payloads(from, 1000).await {
                    Ok(payloads) => payloads,
                    Err(e) => return err500(e),
                };
                for (height, payload) in payloads.into_iter().rev() {
                    if height > window_top {
                        continue;
                    }
                    if let Some(ops) = payload.get("module_ops").and_then(|v| v.as_array()) {
                        for op in ops {
                            if op.get("signer").and_then(|v| v.as_str()) == Some(addr) {
                                let parsed: Option<ModuleOp> =
                                    serde_json::from_value(op.clone()).ok();
                                history.push(json!({
                                "height": height as u64,
                                "kind": "module_op",
                                "hash": parsed.as_ref().map(|o| o.id()),
                                "counterparty": null,
                                "amount": null,
                                "direction": "self",
                                "path": op.get("path").and_then(|v| v.as_str()).unwrap_or_default(),
                            }));
                                ops_found += 1;
                            }
                        }
                    }
                    if ops_found >= fetch {
                        break 'scan;
                    }
                }
                windows += 1;
                if from == 0 {
                    break 'scan;
                }
                if windows >= 100 {
                    scan_truncated = true;
                    break 'scan;
                }
                window_top = from - 1;
            }
        }

        history.sort_by(|a, b| {
            b.get("height")
                .and_then(|v| v.as_u64())
                .cmp(&a.get("height").and_then(|v| v.as_u64()))
        });
        let truncated = scan_truncated || history.len() > offset + limit;
        let page: Vec<serde_json::Value> = history.into_iter().skip(offset).take(limit).collect();
        (
            200,
            json!({
                "address": addr,
                "balance": balance.to_string(),
                "history": page,
                "limit": limit,
                "offset": offset,
                "truncated": truncated,
            }),
        )
    }

    // ===== Phase 6 shielded pool =====
    //
    // Replicated module ops (signed, ordered log; internal
    // dispatch executes these handlers inside the block
    // transaction, persist-after-request snapshots the pool into
    // module_state "shielded" in the same transaction):
    // - POST /shielded/deposit {"from":"nusa1..","commitment":"<dec>",
    //   "hash_commitment":hex64,"auth_pubkey":hex64} (batch 24 v2
    //   binding record; algebraic leaf alone is not binding)
    //   signer must be `from`; debits the fixed denomination
    //   from -> system:shielded-pool, then appends the record.
    //   Validated before debiting; if the pool rejects after debit
    //   (duplicate/full), the debit is refunded.
    //   -> {"success":true,"from":..,"leaf_index":N,
    //   "commitment":"<dec>","hash_commitment":hex,"root":"<dec>",
    //   "denomination":"<dec>","escrow":"system:shielded-pool"}
    // - POST /shielded/withdraw {"root":"<dec>","nullifier":"<dec>",
    //   "recipient":"nusa1..","leaf_index":N,
    //   "auth_signature":hex128,"proof_hex":"0x.."} any signer may
    //   relay; proof binds recipient/root/nullifier/leaf_index and
    //   the Ed25519 auth signature binds the deposit record.
    //   Escrow
    //   balance is pre-checked before the nullifier is consumed,
    //   then denomination credits escrow -> recipient.
    //   -> {"success":true,"recipient":..,"nullifier":"<dec>",
    //   "root":"<dec>","denomination":"<dec>","verify_time_ms":N}
    // - GET /shielded/root -> {"root":"<dec>","leaf_count":N,
    //   "denomination":"<dec>","state_hash":hex}
    // - GET /shielded/path/{index} -> {"leaf_index":N,
    //   "siblings":["<dec>",x10],"dirs":[0/1,x10],"root":"<dec>"}
    // - GET /shielded/stats -> denomination/leaf_count/capacity/
    //   used_nullifiers/root/state_hash/escrow_account/
    //   escrow_balance/tree_depth.
    // Handler errors are {"success":false,"error":..} (HTTP 200),
    // matching other module handlers / receipt semantics.

    fn parse_field_element(body: &serde_json::Value, field: &str) -> Result<u64, String> {
        let value = body
            .get(field)
            .ok_or_else(|| format!("missing {}", field))?;
        let parsed = match value {
            serde_json::Value::Number(n) => n
                .as_u64()
                .ok_or_else(|| format!("{} must be a u64 field element", field))?,
            serde_json::Value::String(s) => s
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{} string is not a u64", field))?,
            _ => return Err(format!("{} must be a number or decimal string", field)),
        };
        if parsed >= crate::rpc::zkvm_real::MODULUS {
            return Err(format!("{} is not a field element", field));
        }
        Ok(parsed)
    }

    async fn shielded_deposit(&self, body: serde_json::Value) -> serde_json::Value {
        let err = |msg: String| json!({"success": false, "error": msg});
        let from = match body.get("from").and_then(|v| v.as_str()) {
            Some(f) if !f.trim().is_empty() => f.trim().to_string(),
            _ => return err("missing from field".to_string()),
        };
        let commitment = match Self::parse_field_element(&body, "commitment") {
            Ok(c) if c != 0 => c,
            Ok(_) => return err("commitment must be a nonzero field element".to_string()),
            Err(e) => return err(e),
        };
        let parse_hex32 = |field: &str| -> Result<[u8; 32], String> {
            let text = body.get(field).and_then(|v| v.as_str()).ok_or_else(|| {
                format!("missing {} (batch 24 v2 binding record required)", field)
            })?;
            let bytes = hex::decode(text.trim().trim_start_matches("0x"))
                .map_err(|_| format!("{} is not valid hex", field))?;
            <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| format!("{} must be 32 bytes (64 hex chars)", field))
        };
        let hash_commitment = match parse_hex32("hash_commitment") {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let auth_pubkey = match parse_hex32("auth_pubkey") {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        // Hold the pool lock across debit+deposit so concurrent
        // deposit/withdraw handlers cannot interleave pool and
        // escrow moves. (Replicated execution is sequential
        // anyway; this also covers mining-mode local execution.)
        let mut pool = self.shielded.lock().await;
        if !pool.is_experimental_zk_enabled() {
            return err(
                "Shielded pool is disabled by default (experimental, not unlinkable in v2; set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing only)"
                    .to_string(),
            );
        }
        let denomination = pool.denomination();
        if pool.leaf_count() >= SHIELDED_CAPACITY {
            return err(format!(
                "shielded pool full ({} deposits); epoch rotation not implemented",
                SHIELDED_CAPACITY
            ));
        }
        let balance = match self.state.try_get_balance(&from).await {
            Ok(bal) => bal.unwrap_or(0),
            Err(e) => return err(format!("shielded deposit balance read failed: {}", e)),
        };
        if balance < denomination {
            return err(format!(
                "insufficient balance for shielded deposit: has {}, needs {}",
                balance, denomination
            ));
        }
        if let Err(e) = self
            .state
            .transfer_balance(&from, SHIELDED_ESCROW_ACCOUNT, denomination)
            .await
        {
            return err(format!("shielded deposit debit failed: {}", e));
        }
        match pool.deposit(commitment, hash_commitment, auth_pubkey) {
            Ok(receipt) => json!({
                "success": true,
                "from": from,
                "leaf_index": receipt.leaf_index,
                "commitment": receipt.commitment.to_string(),
                "hash_commitment": hex::encode(receipt.hash_commitment),
                "root": receipt.root.to_string(),
                "denomination": receipt.denomination.to_string(),
                "escrow": SHIELDED_ESCROW_ACCOUNT,
            }),
            Err(e) => {
                // Debit already happened: refund so a rejected
                // commitment (duplicate) never strands funds.
                match self
                    .state
                    .transfer_balance(SHIELDED_ESCROW_ACCOUNT, &from, denomination)
                    .await
                {
                    Ok(_) => err(e),
                    Err(refund_err) => err(format!(
                        "{} (additionally escrow refund failed: {}; \
                         funds remain in {} and need manual recovery)",
                        e, refund_err, SHIELDED_ESCROW_ACCOUNT
                    )),
                }
            }
        }
    }

    async fn shielded_withdraw(&self, body: serde_json::Value) -> serde_json::Value {
        let err = |msg: String| json!({"success": false, "error": msg});
        if let Some(version) = body.get("version").and_then(|v| v.as_u64()) {
            if version != 2 {
                return err(format!(
                    "unsupported shielded withdraw version {}; use 2",
                    version
                ));
            }
        }
        if let Some(program_id) = body.get("program_id").and_then(|v| v.as_str()) {
            let expected =
                crate::rpc::zkvm_real::program_id_v2(&crate::rpc::privacy::withdraw_program());
            if program_id.trim().trim_start_matches("0x").to_lowercase() != expected {
                return err(
                    "program_id mismatch: proof is not for the shielded withdraw program"
                        .to_string(),
                );
            }
        }
        let root = match Self::parse_field_element(&body, "root") {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let nullifier = match Self::parse_field_element(&body, "nullifier") {
            Ok(v) => v,
            Err(e) => return err(e),
        };
        let recipient = match body.get("recipient").and_then(|v| v.as_str()) {
            Some(r)
                if !r.trim().is_empty()
                    && r.trim().len() <= 128
                    && !r.trim().chars().any(|c| c.is_whitespace()) =>
            {
                r.trim().to_string()
            }
            _ => return err("missing/invalid recipient field".to_string()),
        };
        let proof_hex = match body.get("proof_hex").and_then(|v| v.as_str()) {
            Some(h) if !h.trim().is_empty() => h.trim().to_string(),
            _ => return err("missing proof_hex field".to_string()),
        };
        let proof_bytes = match hex::decode(proof_hex.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(_) => return err("proof_hex is not valid hex".to_string()),
        };
        let leaf_index = match body.get("leaf_index").and_then(|v| v.as_u64()) {
            Some(v) => v as usize,
            None => return err("missing leaf_index (batch 24 v2 binding required)".to_string()),
        };
        let auth_signature: [u8; 64] =
            match body
                .get("auth_signature")
                .and_then(|v| v.as_str())
                .and_then(|h| hex::decode(h.trim().trim_start_matches("0x")).ok())
                .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
            {
                Some(v) => v,
                None => return err(
                    "missing/invalid auth_signature (64-byte hex, batch 24 v2 binding required)"
                        .to_string(),
                ),
            };
        let mut pool = self.shielded.lock().await;
        if !pool.is_experimental_zk_enabled() {
            return err(
                "Shielded withdraw is disabled by default (experimental, not unlinkable in v2; set NUSA_ENABLE_EXPERIMENTAL_ZK=true for local testing only)"
                    .to_string(),
            );
        }
        let denomination = pool.denomination();
        // Pre-check escrow BEFORE consuming the nullifier: after
        // apply_withdraw succeeds the credit must not fail.
        let escrow_balance = match self.state.try_get_balance(SHIELDED_ESCROW_ACCOUNT).await {
            Ok(bal) => bal.unwrap_or(0),
            Err(e) => return err(format!("shielded escrow balance read failed: {}", e)),
        };
        if escrow_balance < denomination {
            return err(format!(
                "shielded escrow underfunded: has {}, needs {}",
                escrow_balance, denomination
            ));
        }
        let receipt = match pool.apply_withdraw(
            &proof_bytes,
            root,
            nullifier,
            &recipient,
            leaf_index,
            &auth_signature,
        ) {
            Ok(r) => r,
            Err(e) => return err(e),
        };
        if let Err(e) = self
            .state
            .transfer_balance(SHIELDED_ESCROW_ACCOUNT, &recipient, denomination)
            .await
        {
            // Should be unreachable given the pre-check + pool lock;
            // if it happens the nullifier is consumed and funds
            // stay in escrow for manual recovery — say so loudly.
            eprintln!(
                "⛔ Shielded withdraw credit failed after nullifier consumed: {}",
                e
            );
            return err(format!(
                "shielded withdraw proof accepted and nullifier consumed, \
                 but escrow credit to {} failed: {}; funds remain in {} \
                 and need manual recovery",
                recipient, e, SHIELDED_ESCROW_ACCOUNT
            ));
        }
        json!({
            "success": true,
            "recipient": receipt.recipient,
            "nullifier": receipt.nullifier.to_string(),
            "root": receipt.root.to_string(),
            "denomination": receipt.denomination.to_string(),
            "verify_time_ms": receipt.verify_time_ms,
        })
    }

    async fn shielded_root(&self) -> serde_json::Value {
        let pool = self.shielded.lock().await;
        json!({
            "root": pool.root().to_string(),
            "leaf_count": pool.leaf_count(),
            "denomination": pool.denomination().to_string(),
            "state_hash": pool.state_hash(),
        })
    }

    async fn shielded_path(&self, index_raw: &str) -> (u16, serde_json::Value) {
        let index: usize = match index_raw.trim().parse() {
            Ok(i) => i,
            Err(_) => {
                return (
                    400,
                    json!({"error": format!("invalid leaf index: {:?}", index_raw)}),
                )
            }
        };
        let pool = self.shielded.lock().await;
        match pool.merkle_path(index) {
            Ok(path) => (
                200,
                json!({
                    "leaf_index": path.leaf_index,
                    "siblings": path.siblings.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                    "dirs": path.dirs.to_vec(),
                    "root": path.root.to_string(),
                }),
            ),
            Err(e) => (404, json!({"error": e})),
        }
    }

    async fn shielded_stats(&self) -> serde_json::Value {
        let pool = self.shielded.lock().await;
        // Display read: corrupt escrow row surfaces as an
        // explicit error field, never a fake 0 balance.
        let escrow_balance = match self.state.try_get_balance(SHIELDED_ESCROW_ACCOUNT).await {
            Ok(bal) => bal.unwrap_or(0),
            Err(e) => {
                return json!({"success": false, "error": format!("shielded escrow balance read failed: {}", e)})
            }
        };
        json!({
            "denomination": pool.denomination().to_string(),
            "leaf_count": pool.leaf_count(),
            "capacity": SHIELDED_CAPACITY,
            "used_nullifiers": pool.used_nullifier_count(),
            "root": pool.root().to_string(),
            "state_hash": pool.state_hash(),
            "escrow_account": SHIELDED_ESCROW_ACCOUNT,
            "escrow_balance": escrow_balance.to_string(),
            "tree_depth": SHIELDED_TREE_DEPTH,
        })
    }

    // ===== Batch 8 private contracts =====
    // Replicated module ops (signed, ordered log). Payloads are
    // ciphertext/commitments/proofs only; plaintext code/state and
    // viewing keys never reach the node. OFF unless
    // NUSA_ENABLE_EXPERIMENTAL_ZK=true (same gate as shielded).
    // - POST /private-contracts/deploy {contract_id, encrypted_blob,
    //   wrapped_owner_key, wrapped_auditor_key?, initial_commitment,
    //   hash_commitment, auth_pubkey, program_hash} (batch 24 v2)
    // - POST /private-contracts/call {contract_id,
    //   new_encrypted_blob, new_commitment, nullifier,
    //   new_hash_commitment, auth_signature, proof_hex}
    // - GET /private-contracts/stats -> public view only
    //   (ids/commitments/blob sizes/nullifier count/state root).

    async fn private_contract_deploy(&self, body: serde_json::Value) -> serde_json::Value {
        let err = |msg: String| json!({"success": false, "error": msg});
        let get_str = |field: &str| {
            body.get(field)
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_string())
        };
        let (contract_id, blob, wrapped_owner, program_hash, hash_commitment, auth_pubkey) = match (
            get_str("contract_id"), get_str("encrypted_blob"),
            get_str("wrapped_owner_key"), get_str("program_hash"),
            get_str("hash_commitment"), get_str("auth_pubkey"),
        ) {
            (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f))
                if !a.is_empty() && !b.is_empty() && !c.is_empty() && !d.is_empty() && !e.is_empty() && !f.is_empty() =>
            {
                (a, b, c, d, e, f)
            }
            _ => return err("missing contract_id/encrypted_blob/wrapped_owner_key/program_hash/hash_commitment/auth_pubkey (batch 24 v2 binding required)".to_string()),
        };
        let wrapped_auditor = get_str("wrapped_auditor_key").filter(|v| !v.is_empty());
        let commitment = match Self::parse_field_element(&body, "initial_commitment") {
            Ok(c) if c != 0 => c,
            Ok(_) => return err("initial_commitment must be nonzero".to_string()),
            Err(e) => return err(e),
        };
        let mut registry = self.private_contracts.lock().await;
        match registry.deploy(
            &contract_id,
            &blob,
            &wrapped_owner,
            wrapped_auditor.as_deref(),
            commitment,
            &hash_commitment,
            &auth_pubkey,
            &program_hash,
        ) {
            Ok(r) => json!({"success": true, "contract_id": r.contract_id,
                "commitment": r.commitment.to_string(), "version": r.version,
                "state_root": r.state_root}),
            Err(e) => err(e),
        }
    }

    async fn private_contract_call(&self, body: serde_json::Value) -> serde_json::Value {
        let err = |msg: String| json!({"success": false, "error": msg});
        let get_str = |field: &str| {
            body.get(field)
                .and_then(|v| v.as_str())
                .map(|v| v.trim().to_string())
        };
        let contract_id = match body.get("contract_id").and_then(|v| v.as_str()) {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => return err("missing contract_id".to_string()),
        };
        let blob = match body.get("new_encrypted_blob").and_then(|v| v.as_str()) {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => return err("missing new_encrypted_blob".to_string()),
        };
        let new_commitment = match Self::parse_field_element(&body, "new_commitment") {
            Ok(c) => c,
            Err(e) => return err(e),
        };
        let nullifier = match Self::parse_field_element(&body, "nullifier") {
            Ok(c) => c,
            Err(e) => return err(e),
        };
        let proof_hex = match body.get("proof_hex").and_then(|v| v.as_str()) {
            Some(v) if !v.trim().is_empty() => v.trim().to_string(),
            _ => return err("missing proof_hex".to_string()),
        };
        let proof = match hex::decode(proof_hex.trim_start_matches("0x")) {
            Ok(b) => b,
            Err(_) => return err("proof_hex is not valid hex".to_string()),
        };
        let new_hash_commitment = match get_str("new_hash_commitment") {
            Some(v) if !v.is_empty() => v,
            _ => {
                return err("missing new_hash_commitment (batch 24 v2 binding required)".to_string())
            }
        };
        let auth_signature: [u8; 64] =
            match get_str("auth_signature")
                .and_then(|h| hex::decode(h.trim_start_matches("0x")).ok())
                .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
            {
                Some(v) => v,
                None => return err(
                    "missing/invalid auth_signature (64-byte hex, batch 24 v2 binding required)"
                        .to_string(),
                ),
            };
        let mut registry = self.private_contracts.lock().await;
        match registry.apply_call(
            &contract_id,
            &blob,
            new_commitment,
            nullifier,
            &new_hash_commitment,
            &auth_signature,
            &proof,
        ) {
            Ok(r) => json!({"success": true, "contract_id": r.contract_id,
                "old_commitment": r.old_commitment.to_string(),
                "new_commitment": r.new_commitment.to_string(),
                "nullifier": r.nullifier.to_string(), "version": r.version,
                "state_root": r.state_root, "verify_time_ms": r.verify_time_ms}),
            Err(e) => err(e),
        }
    }

    async fn private_contract_stats(&self) -> serde_json::Value {
        let registry = self.private_contracts.lock().await;
        let mut view = registry.public_view();
        view["enabled"] = json!(registry.is_experimental_zk_enabled());
        view["contract_count"] = json!(registry.contract_count());
        view
    }

    /// Phase 2: restore persistent module state from Postgres snapshots
    /// (module_state table) so token/DEX/lending/stablecoin/marketplace/
    /// bridge/rollups/gamefi state survives restarts. Fails closed on
    /// any DB load or restore error and NEVER writes back to Postgres.
    pub async fn load_module_states(&self) -> Result<(), String> {
        macro_rules! load {
            ($name:expr, $svc:expr) => {
                // Batch 81: per-entity rows, legacy blob loads.
                if let Some(v) =
                    crate::core::module_rows::load_module_snapshot(&self.state, $name).await?
                {
                    $svc.restore(v)
                        .await
                        .map_err(|e| format!("restore {} failed: {}", $name, e))?;
                    println!("💾 Restored module state: {}", $name);
                }
            };
        }
        load!("token", self.token_registry);
        load!("marketplace", self.nft_marketplace);
        load!("dex", self.dex);
        load!("lending", self.lending);
        load!("stablecoin", self.stablecoin);
        load!("bridge", self.bridge);
        load!("oracle", self.oracle);
        // Shielded pool: sync restore; snapshot denomination wins
        // over env (warn on mismatch — validators must agree).
        if let Some(v) =
            crate::core::module_rows::load_module_snapshot(&self.state, "shielded").await?
        {
            let env_denomination = crate::rpc::privacy::denomination_from_env();
            let escrow_bal = self
                .state
                .try_get_balance(crate::rpc::privacy::SHIELDED_ESCROW_ACCOUNT)
                .await?
                .unwrap_or(0);
            let mut pool = self.shielded.lock().await;
            pool.restore_with_escrow_balance(v, escrow_bal)
                .map_err(|e| format!("restore shielded failed: {}", e))?;
            println!("💾 Restored module state: shielded");
            if pool.denomination() != env_denomination {
                eprintln!(
                    "⚠️ Shielded denomination {} from snapshot != env {}; snapshot wins, fix SHIELDED_DENOMINATION_BASE_UNITS",
                    pool.denomination(),
                    env_denomination
                );
            }
        }
        if let Some(v) =
            crate::core::module_rows::load_module_snapshot(&self.state, "private-contracts").await?
        {
            let mut registry = self.private_contracts.lock().await;
            registry
                .restore(v)
                .map_err(|e| format!("restore private-contracts failed: {}", e))?;
            println!("💾 Restored module state: private-contracts");
        }
        // Rollups/GameFi use sync Mutex state.
        if let Some(v) =
            crate::core::module_rows::load_module_snapshot(&self.state, "rollups").await?
        {
            self.rollups
                .restore_checked(v)
                .await
                .map_err(|e| format!("restore rollups failed: {}", e))?;
            println!("💾 Restored module state: rollups");
        }
        if let Some(v) =
            crate::core::module_rows::load_module_snapshot(&self.state, "gamefi").await?
        {
            self.gamefi
                .restore(v)
                .await
                .map_err(|e| format!("restore gamefi failed: {}", e))?;
            println!("💾 Restored module state: gamefi");
        }
        Ok(())
    }

    /// Boot-time initialization: load persisted snapshots from Postgres,
    /// then persist initial rows for any modules not yet in `module_state`
    /// so every validator starts with identical snapshot rows.
    pub async fn init_module_states_at_boot(&self) -> Result<(), String> {
        self.load_module_states().await?;
        self.stablecoin.ensure_nusd_initialized().await?;
        self.mark_all_modules_dirty();
        self.persist_module_states_inner().await
    }

    #[allow(dead_code)]
    pub fn mark_module_dirty(&self, module: &str) {
        if ALL_PERSISTED_MODULES.contains(&module) {
            self.dirty_modules
                .lock()
                .unwrap()
                .insert(module.to_string());
        }
    }

    pub fn mark_path_dirty(&self, path: &str) {
        let affected = crate::core::module_log::affected_modules_for_path(path);
        if !affected.is_empty() {
            let mut guard = self.dirty_modules.lock().unwrap();
            for m in affected {
                guard.insert((*m).to_string());
            }
        }
    }

    pub fn mark_all_modules_dirty(&self) {
        let mut guard = self.dirty_modules.lock().unwrap();
        for m in ALL_PERSISTED_MODULES {
            guard.insert((*m).to_string());
        }
    }

    pub fn clear_dirty_modules(&self) {
        self.dirty_modules.lock().unwrap().clear();
    }

    #[allow(dead_code)]
    pub fn dirty_modules_snapshot(&self) -> Vec<String> {
        self.dirty_modules.lock().unwrap().iter().cloned().collect()
    }

    /// Rollback restore hook: restore in-memory module services strictly from
    /// the pre-transaction `snapshots` captured before `begin_ambient_tx()`.
    /// Modules absent from `snapshots` are reset to their clean empty state.
    /// NEVER writes to Postgres (preventing dirty speculative autocommit).
    pub async fn restore_module_states_from_snapshots(
        &self,
        snapshots: Vec<(String, serde_json::Value)>,
    ) -> Result<(), String> {
        // Batch 81: `snapshots` is the raw module_state listing
        // (per-entity rows, or a legacy blob per module);
        // reassemble each module's snapshot JSON from it. Rows
        // win over a stale blob; absent module = empty state.
        let mut by_name: std::collections::HashMap<String, serde_json::Value> =
            std::collections::HashMap::new();
        for name in ALL_PERSISTED_MODULES
            .iter()
            .copied()
            .chain([crate::rpc::wasm::WASM_RPC_REGISTRY_KEY])
        {
            if let Some(v) = crate::core::module_rows::reassemble_from_all(name, &snapshots)? {
                by_name.insert(name.to_string(), v);
            }
        }

        macro_rules! restore_async {
            ($name:expr, $svc:expr, $empty:expr) => {{
                let v = match by_name.remove($name) {
                    Some(v) => v,
                    None => $empty,
                };
                $svc.restore(v)
                    .await
                    .map_err(|e| format!("rollback restore {} failed: {}", $name, e))?;
            }};
        }

        restore_async!(
            "token",
            self.token_registry,
            TokenRegistry::new(self.state.clone()).snapshot().await
        );
        restore_async!(
            "marketplace",
            self.nft_marketplace,
            NFTMarketplace::new(self.state.clone()).snapshot().await
        );
        restore_async!(
            "dex",
            self.dex,
            DEX::new(self.state.clone()).snapshot().await
        );
        restore_async!(
            "lending",
            self.lending,
            LendingProtocol::new(self.state.clone()).snapshot().await
        );
        restore_async!(
            "stablecoin",
            self.stablecoin,
            Stablecoin::new(self.state.clone()).snapshot().await
        );
        restore_async!(
            "bridge",
            self.bridge,
            BridgeService::new(self.state.clone()).snapshot().await
        );
        restore_async!("oracle", self.oracle, OracleService::new().snapshot().await);

        let rollups_v = match by_name.remove("rollups") {
            Some(v) => v,
            None => RollupService::new(self.state.clone()).snapshot(),
        };
        self.rollups
            .restore_checked(rollups_v)
            .await
            .map_err(|e| format!("rollback restore rollups failed: {}", e))?;

        let gamefi_v = match by_name.remove("gamefi") {
            Some(v) => v,
            None => GameFiService::new(self.state.clone()).snapshot(),
        };
        self.gamefi
            .restore(gamefi_v)
            .await
            .map_err(|e| format!("rollback restore gamefi failed: {}", e))?;

        let shielded_v = match by_name.remove("shielded") {
            Some(v) => v,
            None => ShieldedPool::new(crate::rpc::privacy::denomination_from_env()).snapshot(),
        };
        {
            let escrow_bal = self
                .state
                .try_get_balance(crate::rpc::privacy::SHIELDED_ESCROW_ACCOUNT)
                .await?
                .unwrap_or(0);
            self.shielded
                .lock()
                .await
                .restore_with_escrow_balance(shielded_v, escrow_bal)
                .map_err(|e| format!("rollback restore shielded failed: {}", e))?;
        }

        let private_v = match by_name.remove("private-contracts") {
            Some(v) => v,
            None => PrivateContractRegistry::new().snapshot(),
        };
        self.private_contracts
            .lock()
            .await
            .restore(private_v)
            .map_err(|e| format!("rollback restore private-contracts failed: {}", e))?;

        // Batch 19: the /wasm registry is replicated state; a
        // speculative deploy/execute must roll back in memory
        // too, not just in the DB transaction. Absent row =
        // empty registry (nothing was ever deployed/persisted).
        let wasm_v = match by_name.remove(crate::rpc::wasm::WASM_RPC_REGISTRY_KEY) {
            Some(v) => v,
            None => serde_json::json!({"v": 1, "contracts": []}),
        };
        self.wasm_rpc
            .restore_from_snapshot(&wasm_v)
            .await
            .map_err(|e| format!("rollback restore wasm-rpc-registry failed: {}", e))?;

        self.clear_dirty_modules();
        Ok(())
    }

    /// Snapshot every persistent module to Postgres, holding the
    /// local-mutation guard (phase 6).
    #[allow(dead_code)]
    pub async fn persist_module_states(&self) -> Result<(), String> {
        let _guard = local_mutation_guard().await;
        self.persist_module_states_inner().await
    }

    async fn snapshot_module(&self, name: &str) -> Option<serde_json::Value> {
        match name {
            "token" => Some(self.token_registry.snapshot().await),
            "marketplace" => Some(self.nft_marketplace.snapshot().await),
            "dex" => Some(self.dex.snapshot().await),
            "lending" => Some(self.lending.snapshot().await),
            "stablecoin" => Some(self.stablecoin.snapshot().await),
            "bridge" => Some(self.bridge.snapshot().await),
            "oracle" => Some(self.oracle.snapshot().await),
            "rollups" => Some(self.rollups.snapshot()),
            "gamefi" => Some(self.gamefi.snapshot()),
            "shielded" => Some(self.shielded.lock().await.snapshot()),
            "private-contracts" => Some(self.private_contracts.lock().await.snapshot()),
            _ => None,
        }
    }

    /// Unguarded dirty-only snapshot persist; only serializes and writes
    /// `UPDATE/INSERT module_state` rows for modules marked dirty, propagating
    /// any Postgres error so failed writes stay dirty and trigger rollback.
    async fn persist_module_states_inner(&self) -> Result<(), String> {
        let pending: Vec<String> = {
            let mut guard = self.dirty_modules.lock().unwrap();
            if guard.is_empty() {
                return Ok(());
            }
            let items: Vec<String> = guard.iter().cloned().collect();
            guard.clear();
            items
        };

        // Batch 81: persist each dirty module as per-entity
        // rows (diff-write changed entities, delete pruned
        // rows, migrate a legacy blob on first save). Inside
        // the ambient block transaction this is atomic with
        // the block; a failure re-marks every pending module
        // dirty so the save is retried/rolled back, never
        // silently dropped.
        for name in &pending {
            if let Some(v) = self.snapshot_module(name).await {
                if let Err(e) =
                    crate::core::module_rows::save_module_snapshot(&self.state, name, &v).await
                {
                    let mut guard = self.dirty_modules.lock().unwrap();
                    for rem in &pending {
                        guard.insert(rem.clone());
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    pub async fn run(self) {
        let state = self.state.clone();
        let rpc_self = self.clone();
        let producer = self.block_producer.clone();
        // POST / for JSON-RPC
        let rpc = warp::post()
            .and(warp::path::end())
            .and(warp::header::optional::<String>("x-api-key"))
            .and(warp::body::json())
            .and_then(move |key: Option<String>, req: JsonRpcRequest| {
                let state = state.clone();
                let this = rpc_self.clone();
                async move {
                    let response = if this.api_keys.is_configured()
                        && !this.api_keys.accepts_internal(key.as_deref())
                        && !public_json_rpc_method_allowed(&req.method)
                    {
                        JsonRpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: req.id,
                            result: serde_json::Value::Null,
                            error: Some(rpc_error(
                                -32601,
                                "Method not available on public RPC".to_string(),
                            )),
                        }
                    } else {
                        this.handle_request(req, state).await
                    };
                    // Konversi JsonRpcResponse ke warp::reply::json()
                    Ok::<_, warp::Rejection>(warp::reply::json(&response))
                }
            });

        // GET / for Web3 wallet checks (Metamask/Rabby compatibility)
        let root = warp::get().and(warp::path::end()).and_then(handle_get_root);

        let health = warp::path("health").map(|| warp::reply::json(&json!({"status": "healthy"})));

        // A dedicated, non-public read for scoped watchdog identity checks.
        // Unlike /health, this checks the actual stored immutable anchor.
        let chain_identity_self = self.clone();
        let chain_identity = warp::path!("v1" / "chain" / "identity")
            .and(warp::get())
            .and(warp::header::optional::<String>("x-api-key"))
            .and_then(move |provided: Option<String>| {
                let server = chain_identity_self.clone();
                async move {
                    let reply = server.chain_identity_reply(provided.as_deref()).await;
                    Ok::<_, warp::Rejection>(warp::reply::with_header(
                        reply,
                        "cache-control",
                        "no-store",
                    ))
                }
            });

        // Batch 46: long-poll tip watcher for the explorer;
        // batch 61 added the websocket stream at /events/ws
        // (hyper layer below) and this stays as its fallback.
        let events_state = self.state.clone();
        let events_poll = warp::path!("events" / "poll")
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(move |q: std::collections::HashMap<String, String>| {
                let state = events_state.clone();
                async move {
                    let since: Option<u128> =
                        q.get("since").and_then(|v| v.trim().parse::<u128>().ok());
                    let timeout_ms =
                        resolve_poll_timeout_ms(q.get("timeout_ms").map(|s| s.as_str()));
                    let _guard = match EventPollGuard::acquire() {
                        Some(g) => g,
                        None => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({
                                    "error": "too many event pollers; retry with periodic refresh"
                                })),
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            ));
                        }
                    };
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
                    loop {
                        let Some(read) = try_committed_read_guard() else {
                            if tokio::time::Instant::now() >= deadline {
                                return Ok(warp::reply::with_status(
                                    warp::reply::json(&json!({"error":"state busy; retry"})),
                                    warp::http::StatusCode::SERVICE_UNAVAILABLE,
                                ));
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                            continue;
                        };
                        let tip = match state.try_latest_block().await {
                            Ok(t) => t,
                            Err(e) => {
                                // Fail-closed: a corrupt tip read
                                // is a 500, never a fake height.
                                return Ok(warp::reply::with_status(
                                    warp::reply::json(&json!({
                                        "error": format!("tip read failed: {}", e)
                                    })),
                                    warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                                ));
                            }
                        };
                        drop(read);
                        let tip_height = tip.as_ref().map(|b| b.height);
                        if tip_changed(since, tip_height) || tokio::time::Instant::now() >= deadline
                        {
                            return Ok(warp::reply::with_status(
                                warp::reply::json(&json!({
                                    "height": tip_height.map(|h| h.to_string()),
                                    "hash": tip.as_ref().map(|b| b.hash.clone()),
                                    "changed": tip_changed(since, tip_height),
                                })),
                                warp::http::StatusCode::OK,
                            ));
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                }
            });

        let metrics_state = self.state.clone();
        let go_event_url =
            std::env::var("GO_EVENT_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
        let http_client = go_metrics_client();
        #[derive(Debug)]
        struct MetricsUnavailable;
        impl warp::reject::Reject for MetricsUnavailable {}
        let metrics = warp::path("metrics")
            .and_then(move || {
                let state = metrics_state.clone();
                let go_event_url = go_event_url.clone();
                let http_client = http_client.clone();
                async move {
                    // Batch 40: metrics read failure is a
                    // 500, not a fake (0,0) chain gauge.
                    let _read = match try_committed_read_guard() {
                        Some(read) => read,
                        None => return Err(warp::reject::custom(MetricsUnavailable)),
                    };
                    let (height, tx_count) = match state.try_get_chain_metrics().await {
                        Ok(m) => m,
                        Err(e) => {
                            eprintln!("⛔ /metrics chain read failed: {}", e);
                            return Err(warp::reject::custom(MetricsUnavailable));
                        }
                    };
                    drop(_read);
                    let metrics_data = format!(
                        "# HELP nusa_block_height Current block height\n# TYPE nusa_block_height gauge\nnusa_block_height {}\n\n# HELP nusa_tx_total Total transactions\n# TYPE nusa_tx_total counter\nnusa_tx_total {}\n",
                        height, tx_count
                    );
                    let combined = append_go_metrics(metrics_data, http_client.as_ref(), &go_event_url).await;
                    Ok::<_, warp::Rejection>(warp::reply::with_header(combined, "Content-Type", "text/plain"))
                }
            });

        // Internal control: fail-closed API-key auth (see
        // api_key_authorized). Callers (e.g. the Go consensus loop)
        // must send `x-api-key: $RPC_API_KEY`; with no key configured
        // this endpoint rejects everyone rather than producing blocks
        // for unauthenticated callers.
        let control_produce = warp::path!("v1" / "control" / "produce_block")
            .and(warp::post())
            .and(require_api_key(self.api_keys.internal.clone()))
            .and_then(move |authorized: bool| {
                let producer = producer.clone();
                async move {
                    if !authorized {
                        return Ok::<_, warp::Rejection>(unauthorized_reply());
                    }
                    let produced = producer.produce_once().await;
                    Ok(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "ok": true,
                            "produced": produced
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let pq_schemes = warp::path!("v1" / "crypto" / "schemes")
            .and(warp::get())
            .map(|| warp::reply::json(&pq_schemes_body()));

        let wasm_vm_commit = self.wasm_vm.clone();
        let wasm_commit = warp::path!("v1" / "wasm" / "commit" / String)
            .and(warp::get())
            .and_then(move |contract_id: String| {
                let wasm_vm = wasm_vm_commit.clone();
                async move {
                    let vm = wasm_vm.lock().await;
                    let commitment = match vm.get_contract_commitment(&contract_id) {
                        Some(bytes) => bytes.to_vec(),
                        None => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "contract not found"})),
                                warp::http::StatusCode::NOT_FOUND,
                            ))
                        }
                    };
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "contract_id": contract_id,
                            "commitment": format!("0x{}", hex::encode(commitment)),
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let wasm_vm_deploy = self.wasm_vm.clone();
        let wasm_deploy_p2p = self.p2p.clone();
        let wasm_state = self.state.clone();
        let wasm_deploy = warp::path!("v1" / "wasm" / "deploy")
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::body::json())
            .and_then(move |signer_hdr: Option<String>, body: serde_json::Value| {
                let wasm_vm = wasm_vm_deploy.clone();
                let wasm_state = wasm_state.clone();
                let p2p = wasm_deploy_p2p.clone();
                async move {
                    let active_p2p = p2p.lock().await.is_some();
                    if let Some(reply) = local_contract_route_gate(active_p2p) {
                        return Ok::<_, warp::Rejection>(reply);
                    }
                    let bytecode_hex = body.get("bytecode").and_then(|v| v.as_str()).unwrap_or("");
                    if bytecode_hex.is_empty() {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": "missing bytecode"})),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                    let bytecode = match RpcServer::parse_hex_bytes(bytecode_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "invalid hex payload"})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    if bytecode.len() > crate::vm::wasm::MAX_WASM_BYTECODE_BYTES {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": "bytecode exceeds maximum size"})),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                    let deploy_fee: u128 = match body.get("fee").or_else(|| body.get("deploy_fee"))
                    {
                        Some(serde_json::Value::String(s)) => match s.trim().parse::<u128>() {
                            Ok(v) => v,
                            Err(_) => {
                                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                    warp::reply::json(&json!({"error": "invalid deploy fee"})),
                                    warp::http::StatusCode::BAD_REQUEST,
                                ));
                            }
                        },
                        Some(serde_json::Value::Number(n)) => match n.as_u64() {
                            Some(v) => v as u128,
                            None => {
                                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                    warp::reply::json(&json!({"error": "invalid deploy fee"})),
                                    warp::http::StatusCode::BAD_REQUEST,
                                ));
                            }
                        },
                        _ => 0,
                    };
                    // Batch 23: the fee payer is the verified
                    // signer, never a body-named third party.
                    // Admission already enforces actor binding
                    // (auth::actor_for_path v1/wasm/deploy); this
                    // re-check is defense in depth so the handler
                    // alone can never charge a victim.
                    let payer = match resolve_deploy_payer(
                        signer_hdr.as_deref(),
                        body.get("deployer").and_then(|v| v.as_str()),
                        deploy_fee,
                    ) {
                        Ok(payer) => payer,
                        Err(e) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": e})),
                                warp::http::StatusCode::FORBIDDEN,
                            ));
                        }
                    };
                    // Validate BEFORE charging: compile + import
                    // allowlist + collision + duplicate check.
                    // Invalid bytecode and idempotent re-deploys
                    // are never charged. The VM lock is held
                    // across validate -> fee -> store -> persist
                    // so the preview cannot race another deploy;
                    // this route already holds the local-mutation
                    // guard.
                    let mut vm = wasm_vm.lock().await;
                    let (contract_id, already_deployed) = match vm.preview_deploy(&bytecode) {
                        Ok(pair) => pair,
                        Err(e) => {
                            let status = if e.contains("already exists") {
                                warp::http::StatusCode::CONFLICT
                            } else {
                                warp::http::StatusCode::BAD_REQUEST
                            };
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": e})),
                                status,
                            ));
                        }
                    };
                    if already_deployed {
                        let commitment = format!(
                            "0x{}",
                            hex::encode(
                                vm.get_contract_commitment(&contract_id)
                                    .map(|bytes| bytes.to_vec())
                                    .unwrap_or_default()
                            )
                        );
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({
                                "contract_id": contract_id,
                                "commitment": commitment,
                                "already_deployed": true,
                                "fee_charged": "0",
                                "replicated": false,
                            })),
                            warp::http::StatusCode::OK,
                        ));
                    }
                    // Fee only after validation passed.
                    let mut fee_cuts = (0u128, 0u128);
                    if deploy_fee > 0 {
                        let payer = payer.as_deref().unwrap_or_default();
                        match wasm_state
                            .apply_contract_deploy_fee(payer, deploy_fee)
                            .await
                        {
                            Ok(cuts) => fee_cuts = cuts,
                            Err(err) => {
                                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                    warp::reply::json(&json!({"error": err})),
                                    warp::http::StatusCode::BAD_REQUEST,
                                ));
                            }
                        }
                    }
                    let refund_fee = |state: Arc<WorldState>,
                                      payer: Option<String>,
                                      cuts: (u128, u128)| async move {
                        match payer {
                            Some(payer) if cuts.0 + cuts.1 > 0 => state
                                .refund_contract_deploy_fee(&payer, cuts.0, cuts.1)
                                .await
                                .map_err(|e| format!(" (additionally fee refund failed: {e})"))
                                .err()
                                .unwrap_or_default(),
                            _ => String::new(),
                        }
                    };
                    if let Err(e) = vm.deploy_contract_checked(bytecode.clone()) {
                        let note = refund_fee(wasm_state.clone(), payer.clone(), fee_cuts).await;
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": format!("{e}{note}")})),
                            warp::http::StatusCode::CONFLICT,
                        ));
                    }
                    let commitment_bytes = vm
                        .get_contract_commitment(&contract_id)
                        .map(|bytes| bytes.to_vec())
                        .unwrap_or_default();
                    if let Err(err) = wasm_state
                        .save_wasm_contract(&contract_id, &bytecode, &commitment_bytes)
                        .await
                    {
                        // Persist failed after the fee: remove the
                        // in-memory contract and refund in full.
                        vm.remove_contract(&contract_id);
                        let note = refund_fee(wasm_state.clone(), payer.clone(), fee_cuts).await;
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": format!("{err}{note}")})),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        ));
                    }
                    drop(vm);

                    let commitment = format!("0x{}", hex::encode(&commitment_bytes));
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "contract_id": contract_id,
                            "commitment": commitment,
                            "already_deployed": false,
                            "fee_charged": deploy_fee.to_string(),
                            // Batch 23: this route remains
                            // local-only (not a replicated module
                            // op); use POST /wasm/deploy for a
                            // replicated deploy. Stated in-band
                            // instead of silently diverging.
                            "replicated": false,
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let wasm_vm_exec = self.wasm_vm.clone();
        let wasm_execute_p2p = self.p2p.clone();
        let wasm_exec_state = self.state.clone();
        let wasm_exec_sem = self.compute_semaphore.clone();
        let wasm_execute = warp::path!("v1" / "wasm" / "execute")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let wasm_vm = wasm_vm_exec.clone();
                let wasm_state = wasm_exec_state.clone();
                let sem = wasm_exec_sem.clone();
                let p2p = wasm_execute_p2p.clone();
                async move {
                    let active_p2p = p2p.lock().await.is_some();
                    if let Some(reply) = local_contract_route_gate(active_p2p) {
                        return Ok::<_, warp::Rejection>(reply);
                    }
                    let contract_id = body
                        .get("contract_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if contract_id.is_empty() {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": "missing contract_id"})),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                    let method = body
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("run")
                        .to_string();
                    let params_hex = body
                        .get("params")
                        .and_then(|v| v.as_str())
                        .unwrap_or("0x");
                    let params = match RpcServer::parse_hex_bytes(params_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "invalid params hex"})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    let _permit = match sem.acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "compute limiter closed"})),
                                warp::http::StatusCode::SERVICE_UNAVAILABLE,
                            ))
                        }
                    };
                    // Hold the VM lock across execution + storage
                    // commit + persist so writes are atomic and a
                    // persistence failure rolls them back.
                    let mut vm = wasm_vm.lock().await;
                    let (engine, code) = match vm.get_contract_code_and_engine(&contract_id) {
                        Ok(pair) => pair,
                        Err(err) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    let previous = vm.get_contract_storage(&contract_id).unwrap_or_default();
                    let working = previous.clone();
                    let cid_for_exec = contract_id.clone();
                    let method_for_exec = method.clone();
                    let exec_res = tokio::task::spawn_blocking(move || {
                        WasmVM::execute_code_with_storage(
                            &engine,
                            &cid_for_exec,
                            &code,
                            &method_for_exec,
                            params,
                            crate::vm::wasm::DEFAULT_WASM_FUEL,
                            working,
                        )
                    })
                    .await;
                    let (result, updated) = match exec_res {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(err)) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                        Err(e) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": format!("wasm task failed: {}", e)})),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            ))
                        }
                    };
                    if updated != previous {
                        if let Err(err) = vm.commit_storage(&contract_id, updated) {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err})),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            ));
                        }
                        if let Err(err) = wasm_state
                            .save_module_state(WASM_STORAGE_KEY, &vm.storage_snapshot())
                            .await
                        {
                            let _ = vm.commit_storage(&contract_id, previous);
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({ "error": format!("failed to persist WASM contract storage: {}", err) })),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            ));
                        }
                    }
                    drop(vm);
                    let utf8 = String::from_utf8(result.clone()).ok();
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "contract_id": contract_id,
                            "method": method,
                            "result": format!("0x{}", hex::encode(result)),
                            "result_utf8": utf8,
                            "replicated": false,
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let wasm_state_list = self.state.clone();
        let wasm_list = warp::path!("v1" / "wasm" / "list")
            .and(warp::get())
            .and_then(move || {
                let wasm_state = wasm_state_list.clone();
                async move {
                    let contracts = match wasm_state.load_wasm_contracts().await {
                        Ok(rows) => rows,
                        Err(err) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err})),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            ))
                        }
                    };
                    let items: Vec<_> = contracts
                        .into_iter()
                        .map(|row| {
                            json!({
                                "contract_id": row.contract_id,
                                "commitment": format!("0x{}", hex::encode(row.commitment)),
                                "bytecode_size": row.bytecode.len(),
                            })
                        })
                        .collect();
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({ "contracts": items })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let contract_engine_deploy = self.contract_engine.clone();
        let contract_deploy_p2p = self.p2p.clone();
        let contract_deploy = warp::path!("v1" / "contract" / "deploy")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let engine = contract_engine_deploy.clone();
                let p2p = contract_deploy_p2p.clone();
                async move {
                    let active_p2p = p2p.lock().await.is_some();
                    if let Some(reply) = local_contract_route_gate(active_p2p) {
                        return Ok::<_, warp::Rejection>(reply);
                    }
                    let code_hex = body
                        .get("bytecode")
                        .or_else(|| body.get("code"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if code_hex.is_empty() {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": "missing bytecode"})),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                    let code = match RpcServer::parse_hex_bytes(code_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "invalid hex payload"})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    // Batch 9: optional typed ABI registration at deploy.
                    let deploy_result = match body.get("abi") {
                        Some(abi_value) => {
                            match serde_json::from_value::<crate::core::abi::ContractAbi>(
                                abi_value.clone(),
                            ) {
                                Ok(abi) => engine.deploy_with_abi(code, abi).await,
                                Err(e) => {
                                    return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                        warp::reply::json(
                                            &json!({"error": format!("invalid abi: {e}")}),
                                        ),
                                        warp::http::StatusCode::BAD_REQUEST,
                                    ))
                                }
                            }
                        }
                        None => engine.deploy(code).await,
                    };
                    let address = match deploy_result {
                        Ok(address) => address,
                        Err(err) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err.to_string()})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({ "address": address })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let contract_engine_call = self.contract_engine.clone();
        let contract_call_p2p = self.p2p.clone();
        let contract_call = warp::path!("v1" / "contract" / "call")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let engine = contract_engine_call.clone();
                let p2p = contract_call_p2p.clone();
                async move {
                    let active_p2p = p2p.lock().await.is_some();
                    if let Some(reply) = local_contract_route_gate(active_p2p) {
                        return Ok::<_, warp::Rejection>(reply);
                    }
                    let address = body.get("address").and_then(|v| v.as_str()).unwrap_or("");
                    if address.is_empty() {
                        return Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&json!({"error": "missing address"})),
                            warp::http::StatusCode::BAD_REQUEST,
                        ));
                    }
                    let method = body
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("call");
                    // Batch 9: typed ABI call when `args` JSON array present.
                    if let Some(args) = body.get("args").and_then(|v| v.as_array()) {
                        return Ok::<_, warp::Rejection>(
                            match engine.call_typed_json(address, method, args).await {
                                Ok(value) => warp::reply::with_status(
                                    warp::reply::json(&json!({
                                        "address": address,
                                        "method": method,
                                        "result": value,
                                        "replicated": false,
                                    })),
                                    warp::http::StatusCode::OK,
                                ),
                                Err(err) => warp::reply::with_status(
                                    warp::reply::json(&json!({"error": err.to_string()})),
                                    warp::http::StatusCode::BAD_REQUEST,
                                ),
                            },
                        );
                    }
                    let params_hex = body.get("params").and_then(|v| v.as_str()).unwrap_or("0x");
                    let params = match RpcServer::parse_hex_bytes(params_hex) {
                        Ok(bytes) => bytes,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "invalid params hex"})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    let result = match engine.call(address, method, params).await {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err.to_string()})),
                                warp::http::StatusCode::BAD_REQUEST,
                            ))
                        }
                    };
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "address": address,
                            "method": method,
                            "result": format!("0x{}", hex::encode(result)),
                            "replicated": false,
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        let contract_engine_code = self.contract_engine.clone();
        let contract_code = warp::path!("v1" / "contract" / "code" / String)
            .and(warp::get())
            .and_then(move |address: String| {
                let engine = contract_engine_code.clone();
                async move {
                    let code = match engine.get_code(&address).await {
                        Some(bytes) => bytes,
                        None => {
                            return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({"error": "contract not found"})),
                                warp::http::StatusCode::NOT_FOUND,
                            ))
                        }
                    };
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "address": address,
                            "bytecode": format!("0x{}", hex::encode(code)),
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });

        // Batch 9: read registered typed ABI.
        let contract_engine_abi = self.contract_engine.clone();
        let contract_abi = warp::path!("v1" / "contract" / "abi" / String)
            .and(warp::get())
            .and_then(move |address: String| {
                let engine = contract_engine_abi.clone();
                async move {
                    Ok::<_, warp::Rejection>(match engine.get_abi(&address).await {
                        Some(abi) => warp::reply::with_status(
                            warp::reply::json(&json!({ "address": address, "abi": abi })),
                            warp::http::StatusCode::OK,
                        ),
                        None => warp::reply::with_status(
                            warp::reply::json(&json!({"error": "no abi registered"})),
                            warp::http::StatusCode::NOT_FOUND,
                        ),
                    })
                }
            });

        let assets_dir = std::env::var("NUSA_ASSETS_DIR").unwrap_or_else(|_| "assets".to_string());
        let assets =
            warp::path("assets")
                .and(warp::path::tail())
                .and_then(move |tail: warp::path::Tail| {
                    let assets_dir = assets_dir.clone();
                    async move {
                        let rel = tail.as_str();
                        if rel.is_empty() {
                            let reply = warp::reply::with_status(
                                warp::reply::json(&json!({"error": "missing asset path"})),
                                warp::http::StatusCode::NOT_FOUND,
                            )
                            .into_response();
                            return Ok::<warp::reply::Response, warp::Rejection>(reply);
                        }

                        let rel_path = Path::new(rel);
                        if rel_path.is_absolute()
                            || rel_path
                                .components()
                                .any(|comp| matches!(comp, Component::ParentDir))
                        {
                            let reply = warp::reply::with_status(
                                warp::reply::json(&json!({"error": "invalid asset path"})),
                                warp::http::StatusCode::BAD_REQUEST,
                            )
                            .into_response();
                            return Ok::<warp::reply::Response, warp::Rejection>(reply);
                        }

                        let ext = rel_path
                            .extension()
                            .and_then(|ext| ext.to_str())
                            .map(|ext| ext.to_ascii_lowercase());
                        let allowed = matches!(
                            ext.as_deref(),
                            Some("png")
                                | Some("jpg")
                                | Some("jpeg")
                                | Some("svg")
                                | Some("webp")
                                | Some("gif")
                        );
                        if !allowed {
                            let reply: warp::reply::Response = warp::reply::with_status(
                                warp::reply::json(&json!({"error": "file type not allowed"})),
                                warp::http::StatusCode::NOT_FOUND,
                            )
                            .into_response();
                            return Ok::<warp::reply::Response, warp::Rejection>(reply);
                        }

                        let full_path = Path::new(&assets_dir).join(rel);
                        let bytes = match tokio::fs::read(&full_path).await {
                            Ok(data) => data,
                            Err(_) => {
                                let reply: warp::reply::Response = warp::reply::with_status(
                                    warp::reply::json(&json!({"error": "asset not found"})),
                                    warp::http::StatusCode::NOT_FOUND,
                                )
                                .into_response();
                                return Ok::<warp::reply::Response, warp::Rejection>(reply);
                            }
                        };

                        let mime = mime_guess::from_path(&full_path)
                            .first_or_octet_stream()
                            .to_string();
                        let reply = warp::reply::with_header(bytes, "Content-Type", mime);
                        let reply = warp::reply::with_header(
                            reply,
                            "Cache-Control",
                            "public, max-age=86400",
                        );
                        let reply: warp::reply::Response =
                            warp::reply::with_status(reply, warp::http::StatusCode::OK)
                                .into_response();
                        Ok::<warp::reply::Response, warp::Rejection>(reply)
                    }
                });

        // Governance endpoints
        let gov_rpc = GovernanceRpc::new(self.state.clone());
        let gov_rpc_create = gov_rpc.clone();
        let gov_create_proposal = warp::path!("governance" / "create_proposal")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CreateProposalRequest| {
                let gov = gov_rpc_create.clone();
                async move {
                    match gov.create_proposal(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let gov_rpc_vote = gov_rpc.clone();
        let gov_vote = warp::path!("governance" / "vote")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: VoteRequest| {
                let gov = gov_rpc_vote.clone();
                async move {
                    match gov.vote(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let gov_rpc_get = gov_rpc.clone();
        let gov_get_proposal = warp::path!("governance" / "proposal" / i64)
            .and(warp::get())
            .and_then(move |id: i64| {
                let gov = gov_rpc_get.clone();
                async move {
                    match gov.get_proposal(id).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let gov_rpc_list = gov_rpc.clone();
        let gov_get_proposals = warp::path("governance")
            .and(warp::path("proposals"))
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(move |params: std::collections::HashMap<String, String>| {
                let gov = gov_rpc_list.clone();
                async move {
                    let status = params.get("status").cloned();
                    match gov.get_proposals(status).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // Cancel an active proposal (proposer only) and refund its
        // escrow. Signed-request auth + actor binding apply via the
        // governance/ prefix (see core::auth::actor_for_path): the
        // body's `proposer` must be the verified signer, and the
        // handler re-checks that the caller is the proposal's proposer
        // and that it is still active.
        let gov_rpc_cancel = gov_rpc.clone();
        let gov_cancel = warp::path!("governance" / "cancel" / i64)
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |id: i64, body: serde_json::Value| {
                let gov = gov_rpc_cancel.clone();
                async move {
                    let proposer = match body.get("proposer").and_then(|v| v.as_str()) {
                        Some(p) if !p.trim().is_empty() => p.to_string(),
                        _ => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(
                                &json!({"error": "proposer field required (signer must be the proposer)"}),
                            ))
                        }
                    };
                    match gov.cancel_proposal(id, proposer).await {
                        Ok(result) => Ok(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let gov_rpc_exec = gov_rpc.clone();
        let gov_execute = warp::path!("governance" / "execute" / i64)
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |id: i64, body: serde_json::Value| {
                let gov = gov_rpc_exec.clone();
                async move {
                    let executor = body
                        .get("executor")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    match gov.execute_proposal(id, executor).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // ========== TOKEN ENDPOINTS ==========
        let token_reg_create = self.token_registry.clone();
        let token_create = warp::path!("token" / "create")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CreateTokenRequest| {
                let reg = token_reg_create.clone();
                async move {
                    match reg.create_token(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let token_reg_balance = self.token_registry.clone();
        let token_balance = warp::path!("token" / "balance" / String / String)
            .and(warp::get())
            .and_then(move |token_address: String, owner: String| {
                let reg = token_reg_balance.clone();
                async move {
                    match reg.get_erc20_balance(&token_address, &owner).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let token_reg_transfer = self.token_registry.clone();
        let token_transfer = warp::path!("token" / "transfer")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: TransferTokenRequest| {
                let reg = token_reg_transfer.clone();
                async move {
                    if let Some(amount) = body.amount {
                        match reg
                            .transfer_user_erc20(&body.token_address, &body.from, &body.to, amount)
                            .await
                        {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        }
                    } else {
                        Ok(warp::reply::json(
                            &json!({"error": "amount required for ERC20 transfer"}),
                        ))
                    }
                }
            });

        // Batch 14: ERC-20-like approve/allowance/transferFrom.
        // POST routes are signed-request protected via the "token/"
        // prefix (core::auth::is_protected_path) with actor binding
        // owner (approve) / spender (transfer-from); replicated via
        // the module log and persisted via the token snapshot, same
        // as /token/transfer.
        let token_reg_approve = self.token_registry.clone();
        let token_approve = warp::path!("token" / "approve")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: ApproveTokenRequest| {
                let reg = token_reg_approve.clone();
                async move {
                    match reg
                        .approve_erc20(&body.token_address, &body.owner, &body.spender, body.amount)
                        .await
                    {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let token_reg_allowance = self.token_registry.clone();
        let token_allowance = warp::path!("token" / "allowance" / String / String / String)
            .and(warp::get())
            .and_then(
                move |token_address: String, owner: String, spender: String| {
                    let reg = token_reg_allowance.clone();
                    async move {
                        match reg
                            .get_erc20_allowance(&token_address, &owner, &spender)
                            .await
                        {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        }
                    }
                },
            );

        let token_reg_transfer_from = self.token_registry.clone();
        let token_transfer_from = warp::path!("token" / "transfer-from")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: TransferFromTokenRequest| {
                let reg = token_reg_transfer_from.clone();
                async move {
                    match reg
                        .transfer_from_erc20(
                            &body.token_address,
                            &body.spender,
                            &body.from,
                            &body.to,
                            body.amount,
                        )
                        .await
                    {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let token_reg_list = self.token_registry.clone();
        let token_list = warp::path!("token" / "list")
            .and(warp::get())
            .and_then(move || {
                let reg = token_reg_list.clone();
                async move {
                    match reg.list_erc20_tokens().await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // ========== NFT ENDPOINTS ==========
        let nft_reg_mint = self.token_registry.clone();
        let nft_mint = warp::path!("nft" / "mint")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: MintNFTRequest| {
                let reg = nft_reg_mint.clone();
                async move {
                    match reg.mint_nft(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let nft_reg_owner = self.token_registry.clone();
        let nft_owner = warp::path!("nft" / "owner" / String / String)
            .and(warp::get())
            .and_then(move |token_address: String, token_id: String| {
                let reg = nft_reg_owner.clone();
                async move {
                    match token_id.parse::<u128>() {
                        Ok(id) => match reg.get_nft_owner(&token_address, id).await {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        },
                        Err(_) => Ok(warp::reply::json(&json!({"error": "invalid token_id"}))),
                    }
                }
            });

        let nft_reg_transfer = self.token_registry.clone();
        let nft_transfer = warp::path!("nft" / "transfer")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: TransferTokenRequest| {
                let reg = nft_reg_transfer.clone();
                async move {
                    if let Some(token_id) = body.token_id {
                        match reg
                            .transfer_nft(
                                &body.token_address,
                                &body.from,
                                token_id,
                                body.to.clone(),
                            )
                            .await
                        {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        }
                    } else {
                        Ok(warp::reply::json(
                            &json!({"error": "token_id required for NFT transfer"}),
                        ))
                    }
                }
            });

        // Batch 15: ERC-721-like approve/setApprovalForAll/transferFrom.
        // POST routes are signed-request protected via the "nft/"
        // prefix (core::auth::is_protected_path) with actor binding
        // caller (approve) / owner (set-approval-for-all) / spender
        // (transfer-from); replicated via the module log and
        // persisted via the token snapshot, same as /nft/transfer.
        let nft_reg_approve = self.token_registry.clone();
        let nft_approve = warp::path!("nft" / "approve")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: ApproveNFTRequest| {
                let reg = nft_reg_approve.clone();
                async move {
                    match reg
                        .approve_nft(
                            &body.token_address,
                            &body.caller,
                            body.token_id,
                            body.spender.as_deref(),
                        )
                        .await
                    {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let nft_reg_approved = self.token_registry.clone();
        let nft_approved = warp::path!("nft" / "approved" / String / String)
            .and(warp::get())
            .and_then(move |token_address: String, token_id: String| {
                let reg = nft_reg_approved.clone();
                async move {
                    match token_id.parse::<u128>() {
                        Ok(id) => match reg.get_nft_approved(&token_address, id).await {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        },
                        Err(_) => Ok(warp::reply::json(&json!({"error": "invalid token_id"}))),
                    }
                }
            });

        let nft_reg_set_approval = self.token_registry.clone();
        let nft_set_approval = warp::path!("nft" / "set-approval-for-all")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: SetApprovalForAllNFTRequest| {
                let reg = nft_reg_set_approval.clone();
                async move {
                    match reg
                        .set_approval_for_all_nft(
                            &body.token_address,
                            &body.owner,
                            &body.operator,
                            body.approved,
                        )
                        .await
                    {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let nft_reg_is_approved = self.token_registry.clone();
        let nft_is_approved = warp::path!("nft" / "is-approved-for-all" / String / String / String)
            .and(warp::get())
            .and_then(
                move |token_address: String, owner: String, operator: String| {
                    let reg = nft_reg_is_approved.clone();
                    async move {
                        match reg
                            .is_approved_for_all_nft(&token_address, &owner, &operator)
                            .await
                        {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        }
                    }
                },
            );

        let nft_reg_transfer_from = self.token_registry.clone();
        let nft_transfer_from = warp::path!("nft" / "transfer-from")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: TransferFromNFTRequest| {
                let reg = nft_reg_transfer_from.clone();
                async move {
                    match reg
                        .transfer_from_nft(
                            &body.token_address,
                            &body.spender,
                            &body.from,
                            &body.to,
                            body.token_id,
                        )
                        .await
                    {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let nft_reg_list = self.token_registry.clone();
        let nft_list = warp::path!("nft" / "collections")
            .and(warp::get())
            .and_then(move || {
                let reg = nft_reg_list.clone();
                async move {
                    match reg.list_nft_collections().await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // ========== MARKETPLACE ENDPOINTS ==========
        let market_mint = self.nft_marketplace.clone();
        let marketplace_mint = warp::path!("marketplace" / "mint")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: MarketplaceMintRequest| {
                let market = market_mint.clone();
                async move {
                    match market.mint_marketplace_nft(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_list = self.nft_marketplace.clone();
        let marketplace_list_nft = warp::path!("marketplace" / "list")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: ListNFTRequest| {
                let market = market_list.clone();
                async move {
                    match market.list_nft(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_buy = self.nft_marketplace.clone();
        let marketplace_buy = warp::path!("marketplace" / "buy")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: BuyNFTRequest| {
                let market = market_buy.clone();
                async move {
                    match market.buy_nft(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_auction_create = self.nft_marketplace.clone();
        let marketplace_create_auction = warp::path!("marketplace" / "auction" / "create")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CreateAuctionRequest| {
                let market = market_auction_create.clone();
                async move {
                    match market.create_auction(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_bid = self.nft_marketplace.clone();
        let marketplace_place_bid = warp::path!("marketplace" / "auction" / "bid")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: PlaceBidRequest| {
                let market = market_bid.clone();
                async move {
                    match market.place_bid(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_auction_end = self.nft_marketplace.clone();
        let marketplace_end_auction = warp::path!("marketplace" / "auction" / "end" / String)
            .and(warp::post())
            .and(warp::body::bytes())
            .and_then(move |nft_id: String, body: bytes::Bytes| {
                let market = market_auction_end.clone();
                async move {
                    let parsed: Option<serde_json::Value> = if body.is_empty() {
                        None
                    } else {
                        serde_json::from_slice(&body).ok()
                    };
                    let caller = parsed.as_ref().and_then(|v| {
                        v.get("caller")
                            .or_else(|| v.get("seller"))
                            .and_then(|s| s.as_str())
                            .map(|s| s.to_string())
                    });
                    match market.end_auction(nft_id, caller.as_deref()).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_cancel_listing = self.nft_marketplace.clone();
        let marketplace_cancel_listing = warp::path!("marketplace" / "cancel-listing")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CancelMarketplaceRequest| {
                let market = market_cancel_listing.clone();
                async move {
                    match market.cancel_listing(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_cancel_auction = self.nft_marketplace.clone();
        let marketplace_cancel_auction = warp::path!("marketplace" / "auction" / "cancel")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CancelMarketplaceRequest| {
                let market = market_cancel_auction.clone();
                async move {
                    match market.cancel_auction(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_get_listings = self.nft_marketplace.clone();
        let marketplace_listings = warp::path!("marketplace" / "listings")
            .and(warp::get())
            .and_then(move || {
                let market = market_get_listings.clone();
                async move {
                    match market.get_listings().await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_get_auctions = self.nft_marketplace.clone();
        let marketplace_auctions = warp::path!("marketplace" / "auctions")
            .and(warp::get())
            .and_then(move || {
                let market = market_get_auctions.clone();
                async move {
                    match market.get_auctions().await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let market_get_nft = self.nft_marketplace.clone();
        let marketplace_get_nft = warp::path!("marketplace" / "nft" / String)
            .and(warp::get())
            .and_then(move |nft_id: String| {
                let market = market_get_nft.clone();
                async move {
                    match market.get_nft(nft_id).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // ========== DEX ENDPOINTS ==========
        let dex_create_pool = self.dex.clone();
        let dex_create = warp::path!("dex" / "pool" / "create")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: CreatePoolRequest| {
                let dex = dex_create_pool.clone();
                async move {
                    match dex.create_pool(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // Operator-only: bootstrap the global ZRAX-USDC / ZRAXD-USDC pools.
        let dex_bootstrap_pools = self.dex.clone();
        let dex_bootstrap = warp::path!("dex" / "pool" / "bootstrap")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: DexBootstrapRequest| {
                let dex = dex_bootstrap_pools.clone();
                async move {
                    match dex.bootstrap_global_pools(body.operator.as_deref()).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_add_liq = self.dex.clone();
        let dex_add_liquidity = warp::path!("dex" / "liquidity" / "add")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: AddLiquidityRequest| {
                let dex = dex_add_liq.clone();
                async move {
                    match dex.add_liquidity(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_remove_liq = self.dex.clone();
        let dex_remove_liquidity = warp::path!("dex" / "liquidity" / "remove")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: RemoveLiquidityRequest| {
                let dex = dex_remove_liq.clone();
                async move {
                    match dex.remove_liquidity(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_transfer_shares_exec = self.dex.clone();
        let dex_transfer_shares = warp::path!("dex" / "liquidity" / "transfer")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: TransferSharesRequest| {
                let dex = dex_transfer_shares_exec.clone();
                async move {
                    match dex.transfer_shares(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_swap_exec = self.dex.clone();
        let dex_swap = warp::path!("dex" / "swap")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: SwapRequest| {
                let dex = dex_swap_exec.clone();
                async move {
                    match dex.swap(body).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_get_pool = self.dex.clone();
        let dex_pool_info = warp::path!("dex" / "pool" / String)
            .and(warp::get())
            .and_then(move |pool_id: String| {
                let dex = dex_get_pool.clone();
                async move {
                    match dex.get_pool(pool_id).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_list_all = self.dex.clone();
        let dex_list_pools = warp::path!("dex" / "pools")
            .and(warp::get())
            .and_then(move || {
                let dex = dex_list_all.clone();
                async move {
                    match dex.list_pools().await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_get_positions = self.dex.clone();
        let dex_positions = warp::path!("dex" / "positions" / String)
            .and(warp::get())
            .and_then(move |user: String| {
                let dex = dex_get_positions.clone();
                async move {
                    match dex.get_positions(user).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let dex_quote = self.dex.clone();
        let dex_quote_swap = warp::path!("dex" / "quote" / String / String / String)
            .and(warp::get())
            .and_then(move |pool_id: String, token_in: String, amount: String| {
                let dex = dex_quote.clone();
                async move {
                    match amount.parse::<u128>() {
                        Ok(amt) => match dex.quote_swap(pool_id, token_in, amt).await {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                            Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                        },
                        Err(_) => Ok(warp::reply::json(&json!({"error": "Invalid amount"}))),
                    }
                }
            });

        // ===== LENDING ENDPOINTS =====

        // POST /lending/pool/create - Create lending pool
        let lending = self.lending.clone();
        let lending_create_pool = warp::path!("lending" / "pool" / "create")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: LendingCreatePoolRequest| {
                let lending = lending.clone();
                async move {
                    match lending.create_pool(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/supply - Supply assets to earn interest
        let lending = self.lending.clone();
        let lending_supply = warp::path!("lending" / "supply")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: SupplyRequest| {
                let lending = lending.clone();
                async move {
                    match lending.supply(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/withdraw - Withdraw supplied assets + accrued interest
        let lending = self.lending.clone();
        let lending_withdraw = warp::path!("lending" / "withdraw")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: WithdrawRequest| {
                let lending = lending.clone();
                async move {
                    match lending.withdraw(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/borrow - Borrow assets (requires collateral)
        let lending = self.lending.clone();
        let lending_borrow = warp::path!("lending" / "borrow")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: BorrowRequest| {
                let lending = lending.clone();
                async move {
                    match lending.borrow(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/collateral/deposit - Deposit collateral
        let lending = self.lending.clone();
        let lending_deposit = warp::path!("lending" / "collateral" / "deposit")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: DepositCollateralRequest| {
                let lending = lending.clone();
                async move {
                    match lending.deposit_collateral(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/withdraw-collateral & /lending/collateral/withdraw
        let lending = self.lending.clone();
        let lending_withdraw_collateral = warp::path!("lending" / "withdraw-collateral")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: WithdrawCollateralRequest| {
                let lending = lending.clone();
                async move {
                    match lending.withdraw_collateral(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let lending = self.lending.clone();
        let lending_withdraw_collateral_alias = warp::path!("lending" / "collateral" / "withdraw")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: WithdrawCollateralRequest| {
                let lending = lending.clone();
                async move {
                    match lending.withdraw_collateral(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/repay - Repay borrowed assets
        let lending = self.lending.clone();
        let lending_repay = warp::path!("lending" / "repay")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: RepayRequest| {
                let lending = lending.clone();
                async move {
                    match lending.repay(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/flashloan - Execute flash loan
        let lending = self.lending.clone();
        let lending_flashloan = warp::path!("lending" / "flashloan")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: FlashLoanRequest| {
                let lending = lending.clone();
                async move {
                    match lending.flash_loan(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // POST /lending/liquidate - Liquidate undercollateralized position
        let lending = self.lending.clone();
        let lending_liquidate = warp::path!("lending" / "liquidate")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: LiquidateRequest| {
                let lending = lending.clone();
                async move {
                    match lending.liquidate(req).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // GET /lending/pool/:asset - Get pool information
        let lending = self.lending.clone();
        let lending_pool_info = warp::path!("lending" / "pool" / String)
            .and(warp::get())
            .and_then(move |asset: String| {
                let lending = lending.clone();
                async move {
                    match lending.get_pool(&asset).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // GET /lending/pools - List all lending pools
        let lending = self.lending.clone();
        let lending_list_pools =
            warp::path!("lending" / "pools")
                .and(warp::get())
                .and_then(move || {
                    let lending = lending.clone();
                    async move {
                        // Batch 41: corrupt tip = 500, not a pool
                        // list accrued against a fake height 0.
                        match lending.list_pools().await {
                            Ok(result) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&result),
                                warp::http::StatusCode::OK,
                            )),
                            Err(err) => Ok(warp::reply::with_status(
                                warp::reply::json(&json!({"error": err})),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            )),
                        }
                    }
                });

        // GET /lending/position/:user - Get user lending position
        let lending = self.lending.clone();
        let lending_position = warp::path!("lending" / "position" / String)
            .and(warp::get())
            .and_then(move |user: String| {
                let lending = lending.clone();
                async move {
                    match lending.get_position(&user).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        let p2p_status_self = self.clone();
        let p2p_status = warp::path!("p2p" / "status")
            .and(warp::get())
            .and_then(move || {
                let server = p2p_status_self.clone();
                async move {
                    let node = server.p2p.lock().await.clone();
                    let body = match node {
                        Some(n) => n.status_json().await,
                        None => json!({"enabled": false, "note": "single-node mode; set VALIDATORS + P2P_LISTEN/P2P_PEERS for consensus mode"}),
                    };
                    Ok::<_, warp::Rejection>(warp::reply::json(&body))
                }
            });

        // Fast state-sync snapshot export / import (Poin #5).
        // Export dumps full state, so it is fail-closed API-key gated
        // (see api_key_authorized) even though it is a GET: the
        // general POST-only x-api-key gate never covered it.
        let snap_export_self = self.clone();
        let state_snapshot_export = warp::path!("state" / "snapshot" / "export")
            .and(warp::get())
            .and(require_api_key(self.api_keys.internal.clone()))
            .and_then(move |authorized: bool| {
                let server = snap_export_self.clone();
                async move {
                    if !authorized {
                        return Ok::<_, warp::Rejection>(unauthorized_reply().into_response());
                    }
                    match server.export_state_snapshot_http_reply().await {
                        Ok(reply) => Ok::<_, warp::Rejection>(reply),
                        Err((status, msg)) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"error": msg})),
                            status,
                        )
                        .into_response()),
                    }
                }
            });
        let snap_import_self = self.clone();
        let state_snapshot_import = warp::path!("state" / "snapshot" / "import")
            .and(warp::post())
            .and(require_api_key(self.api_keys.internal.clone()))
            .and(warp::body::json::<crate::core::state::ExportedStateSnapshot>())
            .and_then(
                move |authorized: bool, snap: crate::core::state::ExportedStateSnapshot| {
                    let server = snap_import_self.clone();
                    async move {
                        if !authorized {
                            return Ok::<_, warp::Rejection>(unauthorized_reply());
                        }
                        match server.import_state_snapshot_reply(&snap).await {
                            Ok(body) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&body),
                                warp::http::StatusCode::OK,
                            )),
                            Err((status, msg)) => Ok(warp::reply::with_status(
                                warp::reply::json(&json!({"error": msg})),
                                status,
                            )),
                        }
                    }
                },
            );

        // Phase 4: live module state hash + finalized op receipts (strictly read-only).
        let module_hash_self = self.clone();
        let module_state_hash = warp::path!("module" / "state-hash")
            .and(warp::get())
            .and_then(move || {
                let server = module_hash_self.clone();
                async move {
                    // Batch 41: corrupt tip/root/payload is a
                    // 500, not null fields over a broken DB;
                    // absent tip (empty chain) stays 200 with
                    // null height. The root is computed ONCE:
                    // module_state_hash IS state_merkle_root
                    // (batch 34) — the old route paid for it
                    // twice per request.
                    let err500 = |e: String| {
                        warp::reply::with_status(
                            warp::reply::json(&json!({"error": e})),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        )
                    };
                    let tip = match server.state.try_latest_block().await {
                        Ok(tip) => tip,
                        Err(e) => return Ok::<_, warp::Rejection>(err500(e)),
                    };
                    let merkle_root = match server.state.state_merkle_root().await {
                        Ok(root) => root,
                        Err(e) => return Ok(err500(e)),
                    };
                    let stored = match &tip {
                        Some(t) => match server.state.load_block_payload(t.height).await {
                            Ok(payload) => payload
                                .and_then(|v| {
                                    v.get("module_state_hash")
                                        .and_then(|h| h.as_str())
                                        .map(|h| h.to_string())
                                })
                                .filter(|h| !h.is_empty()),
                            Err(e) => return Ok(err500(e)),
                        },
                        None => None,
                    };
                    Ok(warp::reply::with_status(
                        warp::reply::json(&json!({
                            "height": tip.as_ref().map(|t| t.height),
                            "tip_hash": tip.as_ref().map(|t| t.hash.clone()),
                            "module_state_hash": merkle_root,
                            "merkle_root": merkle_root,
                            "merkle_root_committed": true,
                            "state_hash_scheme": crate::core::state::STATE_HASH_SCHEME,
                            "stored_module_state_hash": stored,
                            "pending_module_ops": server.module_mempool.size().await,
                        })),
                        warp::http::StatusCode::OK,
                    ))
                }
            });
        let module_op_self = self.clone();
        let module_op_receipt = warp::path!("module" / "op" / String)
            .and(warp::get())
            .and_then(move |op_id: String| {
                let server = module_op_self.clone();
                async move {
                    match server.module_mempool.receipt(&op_id).await {
                        Some(receipt) => Ok::<_, warp::Rejection>(warp::reply::json(
                            &serde_json::to_value(receipt).unwrap_or(json!(null)),
                        )),
                        None => Ok(warp::reply::json(
                            &json!({"error": "op not finalized on this node (pending or unknown)"}),
                        )),
                    }
                }
            });

        // Batch 36: light-client Merkle proof (read-only,
        // fail-closed vs committed tip root; see
        // state_proof_reply). GET /v1/state/proof?key=account/0x..
        let proof_self = self.clone();
        let state_proof = warp::path!("v1" / "state" / "proof")
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(move |params: std::collections::HashMap<String, String>| {
                let server = proof_self.clone();
                async move {
                    let key = params.get("key").cloned().unwrap_or_default();
                    match server.state_proof_reply(&key).await {
                        Ok(body) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&body),
                            warp::http::StatusCode::OK,
                        )),
                        Err((status, msg)) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"error": msg})),
                            status,
                        )),
                    }
                }
            });

        // Admin-signed upgrade proposals (batch 9): GET
        // /upgrade/status, POST /upgrade/propose, POST
        // /upgrade/execute. Authorization is the admin Ed25519
        // signature in the body (see rpc::upgrade); disabled
        // (no NUSA_UPGRADE_ADMIN_PUBKEY) fails closed with 503.
        let upgrade_routes = self.upgrade.routes();

        let rollup_audit = rollup_audit_route(self.clone());
        let routes = rpc
            .or(upgrade_routes)
            .or(p2p_status)
            .or(state_snapshot_export)
            .or(rollup_audit)
            .or(state_snapshot_import)
            .or(module_state_hash)
            .or(module_op_receipt)
            .or(state_proof)
            .or(root)
            .or(health)
            .or(chain_identity)
            .or(events_poll)
            .or(metrics)
            .or(control_produce)
            .or(pq_schemes)
            .or(wasm_commit)
            .or(wasm_deploy)
            .or(wasm_execute)
            .or(wasm_list)
            .or(contract_deploy)
            .or(contract_call)
            .or(contract_code)
            .or(contract_abi)
            .or(assets);

        // Group governance routes
        let gov_routes = gov_create_proposal
            .or(gov_vote)
            .or(gov_get_proposal)
            .or(gov_get_proposals)
            .or(gov_cancel)
            .or(gov_execute);

        // Group token routes
        let token_routes = token_create
            .or(token_balance)
            .or(token_transfer)
            .or(token_approve)
            .or(token_allowance)
            .or(token_transfer_from)
            .or(token_list);

        // Group NFT routes
        let nft_routes = nft_mint
            .or(nft_owner)
            .or(nft_transfer)
            .or(nft_approve)
            .or(nft_approved)
            .or(nft_set_approval)
            .or(nft_is_approved)
            .or(nft_transfer_from)
            .or(nft_list);

        // Group marketplace routes
        let marketplace_routes = marketplace_mint
            .or(marketplace_list_nft)
            .or(marketplace_buy)
            .or(marketplace_create_auction)
            .or(marketplace_place_bid)
            .or(marketplace_end_auction)
            .or(marketplace_cancel_listing)
            .or(marketplace_cancel_auction)
            .or(marketplace_listings)
            .or(marketplace_auctions)
            .or(marketplace_get_nft);

        // Group DEX routes
        let dex_routes = dex_create
            .or(dex_bootstrap)
            .or(dex_add_liquidity)
            .or(dex_transfer_shares)
            .or(dex_remove_liquidity)
            .or(dex_swap)
            .or(dex_pool_info)
            .or(dex_list_pools)
            .or(dex_positions)
            .or(dex_quote_swap);

        // POST /lending/pause & /lending/unpause (batch 25, operator)
        let lending = self.lending.clone();
        let lending_pause = warp::path!("lending" / "pause")
            .and(warp::post())
            .and(warp::body::bytes())
            .and_then(move |body: bytes::Bytes| {
                let lending = lending.clone();
                async move {
                    let operator = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| {
                            v.get("operator")
                                .and_then(|o| o.as_str())
                                .map(|s| s.to_string())
                        });
                    match lending.pause(operator.as_deref()).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });
        let lending = self.lending.clone();
        let lending_unpause = warp::path!("lending" / "unpause")
            .and(warp::post())
            .and(warp::body::bytes())
            .and_then(move |body: bytes::Bytes| {
                let lending = lending.clone();
                async move {
                    let operator = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| {
                            v.get("operator")
                                .and_then(|o| o.as_str())
                                .map(|s| s.to_string())
                        });
                    match lending.unpause(operator.as_deref()).await {
                        Ok(result) => Ok::<_, warp::Rejection>(warp::reply::json(&result)),
                        Err(err) => Ok(warp::reply::json(&json!({"error": err}))),
                    }
                }
            });

        // Group Lending routes
        let lending_routes = lending_create_pool
            .or(lending_supply)
            .or(lending_withdraw)
            .or(lending_borrow)
            .or(lending_deposit)
            .or(lending_withdraw_collateral)
            .or(lending_withdraw_collateral_alias)
            .or(lending_repay)
            .or(lending_flashloan)
            .or(lending_liquidate)
            .or(lending_pause)
            .or(lending_unpause)
            .or(lending_pool_info)
            .or(lending_list_pools)
            .or(lending_position);

        // ===== Stablecoin Routes =====

        let server_stablecoin_mint = self.clone();
        let stablecoin_mint = warp::path!("stablecoin" / "mint")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: StablecoinMintRequest| {
                let server = server_stablecoin_mint.clone();
                async move {
                    match server.stablecoin.mint(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_stablecoin_burn = self.clone();
        let stablecoin_burn = warp::path!("stablecoin" / "burn")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: StablecoinBurnRequest| {
                let server = server_stablecoin_burn.clone();
                async move {
                    match server.stablecoin.burn(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_stablecoin_rebalance = self.clone();
        let stablecoin_rebalance = warp::path!("stablecoin" / "rebalance")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: RebalanceRequest| {
                let server = server_stablecoin_rebalance.clone();
                async move {
                    match server.stablecoin.rebalance(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_stablecoin_stats = self.clone();
        let stablecoin_stats = warp::path!("stablecoin" / "stats")
            .and(warp::get())
            .and_then(move || {
                let server = server_stablecoin_stats.clone();
                async move {
                    let stats = server.stablecoin.get_stats().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&stats))
                }
            });

        let server_stablecoin_position = self.clone();
        let stablecoin_position = warp::path!("stablecoin" / "position" / String)
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(
                move |user: String, params: std::collections::HashMap<String, String>| {
                    let server = server_stablecoin_position.clone();
                    async move {
                        let nusa_price = params
                            .get("nusa_price")
                            .and_then(|p| p.parse::<f64>().ok())
                            .unwrap_or(1.0);

                        match server.stablecoin.get_position(&user, nusa_price).await {
                            Ok(pos) => Ok::<_, warp::Rejection>(warp::reply::json(&pos)),
                            Err(e) => Ok(warp::reply::json(&serde_json::json!({"error": e}))),
                        }
                    }
                },
            );

        let server_stablecoin_positions = self.clone();
        let stablecoin_positions = warp::path!("stablecoin" / "positions")
            .and(warp::get())
            .and_then(move || {
                let server = server_stablecoin_positions.clone();
                async move {
                    match server.stablecoin.list_positions().await {
                        Ok(list) => Ok::<_, warp::Rejection>(warp::reply::json(&list)),
                        Err(e) => Ok(warp::reply::json(&serde_json::json!({"error": e}))),
                    }
                }
            });

        let server_stablecoin_liquidate = self.clone();
        let stablecoin_liquidate = warp::path!("stablecoin" / "liquidate" / String)
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and(warp::body::bytes())
            .and_then(
                move |user: String,
                      signer_hdr: Option<String>,
                      params: std::collections::HashMap<String, String>,
                      body: bytes::Bytes| {
                    let server = server_stablecoin_liquidate.clone();
                    async move {
                        let nusa_price = params
                            .get("nusa_price")
                            .and_then(|p| p.parse::<f64>().ok())
                            .unwrap_or(1.0);
                        let liquidator = serde_json::from_slice::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.get("liquidator")
                                    .and_then(|x| x.as_str())
                                    .map(|s| s.trim().to_string())
                            })
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                signer_hdr
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                            });
                        let res = match liquidator {
                            Some(liq) => {
                                server
                                    .stablecoin
                                    .liquidate_with_liquidator(&liq, &user, nusa_price)
                                    .await
                            }
                            None => server.stablecoin.liquidate(&user, nusa_price).await,
                        };
                        match res {
                            Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                            Err(e) => Ok(warp::reply::json(
                                &serde_json::json!({"success": false, "error": e}),
                            )),
                        }
                    }
                },
            );

        let server_stablecoin_pause = self.clone();
        let stablecoin_pause = warp::path!("stablecoin" / "pause")
            .and(warp::post())
            .and(warp::body::bytes())
            .and_then(move |body: bytes::Bytes| {
                let server = server_stablecoin_pause.clone();
                async move {
                    // Operator-only (phase 5): body {"operator":"nusa1..."}
                    let operator = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| {
                            v.get("operator")
                                .and_then(|o| o.as_str())
                                .map(|s| s.to_string())
                        });
                    match server.stablecoin.pause(operator.as_deref()).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_stablecoin_unpause = self.clone();
        let stablecoin_unpause = warp::path!("stablecoin" / "unpause")
            .and(warp::post())
            .and(warp::body::bytes())
            .and_then(move |body: bytes::Bytes| {
                let server = server_stablecoin_unpause.clone();
                async move {
                    // Operator-only (phase 5): body {"operator":"nusa1..."}
                    let operator = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| {
                            v.get("operator")
                                .and_then(|o| o.as_str())
                                .map(|s| s.to_string())
                        });
                    match server.stablecoin.unpause(operator.as_deref()).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        // Group Stablecoin routes
        let stablecoin_routes = stablecoin_mint
            .or(stablecoin_burn)
            .or(stablecoin_rebalance)
            .or(stablecoin_stats)
            .or(stablecoin_position)
            .or(stablecoin_positions)
            .or(stablecoin_liquidate)
            .or(stablecoin_pause)
            .or(stablecoin_unpause);

        // ===== Bridge Routes =====

        let server_bridge_lock = self.clone();
        let bridge_lock = warp::path!("bridge" / "lock")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: LockAssetsRequest| {
                let server = server_bridge_lock.clone();
                async move {
                    match server.bridge.lock_assets(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_mint = self.clone();
        let bridge_mint = warp::path!("bridge" / "mint")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: MintWrappedRequest| {
                let server = server_bridge_mint.clone();
                async move {
                    match server.bridge.mint_wrapped(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_burn = self.clone();
        let bridge_burn = warp::path!("bridge" / "burn")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: BurnUnlockRequest| {
                let server = server_bridge_burn.clone();
                async move {
                    match server.bridge.burn_and_unlock(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_tx = self.clone();
        let bridge_transaction = warp::path!("bridge" / "transaction" / String)
            .and(warp::get())
            .and_then(move |tx_id: String| {
                let server = server_bridge_tx.clone();
                async move {
                    match server.bridge.get_transaction(&tx_id).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_transactions = self.clone();
        let bridge_transactions = warp::path!("bridge" / "transactions")
            .and(warp::get())
            .and_then(move || {
                let server = server_bridge_transactions.clone();
                async move {
                    let list = server.bridge.list_transactions().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&list))
                }
            });

        let server_bridge_stats = self.clone();
        let bridge_stats = warp::path!("bridge" / "stats")
            .and(warp::get())
            .and_then(move || {
                let server = server_bridge_stats.clone();
                async move {
                    let stats = server.bridge.get_stats().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&stats))
                }
            });

        let server_bridge_fee = self.clone();
        let bridge_fee_estimate = warp::path!("bridge" / "fee" / "estimate")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: BridgeFeeEstimateRequest| {
                let server = server_bridge_fee.clone();
                async move {
                    let from_chain = RpcServer::parse_bridge_chain(&req.from_chain);
                    let to_chain = RpcServer::parse_bridge_chain(&req.to_chain);
                    match server
                        .bridge
                        .estimate_fee(req.amount, from_chain, to_chain)
                        .await
                    {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_deposit = self.clone();
        let bridge_deposit = warp::path!("bridge" / "deposit")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: ExternalDepositRequest| {
                let server = server_bridge_deposit.clone();
                async move {
                    match server.bridge.deposit_external(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_withdraw = self.clone();
        let bridge_withdraw = warp::path!("bridge" / "withdraw")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: ExternalWithdrawRequest| {
                let server = server_bridge_withdraw.clone();
                async move {
                    match server.bridge.withdraw_external(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_bridge_assets = self.clone();
        let bridge_assets = warp::path!("bridge" / "assets")
            .and(warp::get())
            .and_then(move || {
                let server = server_bridge_assets.clone();
                async move {
                    let assets = server.bridge.list_assets().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&assets))
                }
            });

        let server_bridge_withdrawals = self.clone();
        let bridge_withdrawals = warp::path!("bridge" / "withdrawals")
            .and(warp::get())
            .and_then(move || {
                let server = server_bridge_withdrawals.clone();
                async move {
                    let list = server.bridge.list_withdrawals().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&list))
                }
            });

        let bridge_routes = bridge_lock
            .or(bridge_deposit)
            .or(bridge_withdraw)
            .or(bridge_assets)
            .or(bridge_withdrawals)
            .or(bridge_mint)
            .or(bridge_burn)
            .or(bridge_transaction)
            .or(bridge_transactions)
            .or(bridge_stats)
            .or(bridge_fee_estimate);

        // Legacy /privacy/* routes were removed (batch 6): the
        // stub had no ZK/real encryption and its semantics do not
        // map onto the fixed-denomination shielded pool below.
        // Requests to /privacy/* now 404.

        // ===== Shielded Pool Routes (phase 6) =====
        let server_shielded_deposit = self.clone();
        let shielded_deposit = warp::path!("shielded" / "deposit")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let server = server_shielded_deposit.clone();
                async move {
                    let resp = server.shielded_deposit(body).await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&resp))
                }
            });
        let server_shielded_withdraw = self.clone();
        let shielded_withdraw = warp::path!("shielded" / "withdraw")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let server = server_shielded_withdraw.clone();
                async move {
                    let resp = server.shielded_withdraw(body).await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&resp))
                }
            });
        let server_shielded_root = self.clone();
        let shielded_root =
            warp::path!("shielded" / "root")
                .and(warp::get())
                .and_then(move || {
                    let server = server_shielded_root.clone();
                    async move {
                        Ok::<_, warp::Rejection>(warp::reply::json(&server.shielded_root().await))
                    }
                });
        let server_shielded_path = self.clone();
        let shielded_path = warp::path!("shielded" / "path" / String)
            .and(warp::get())
            .and_then(move |index: String| {
                let server = server_shielded_path.clone();
                async move {
                    let (status, body) = server.shielded_path(&index).await;
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&body),
                        warp::http::StatusCode::from_u16(status).unwrap(),
                    ))
                }
            });
        let server_shielded_stats = self.clone();
        let shielded_stats =
            warp::path!("shielded" / "stats")
                .and(warp::get())
                .and_then(move || {
                    let server = server_shielded_stats.clone();
                    async move {
                        Ok::<_, warp::Rejection>(warp::reply::json(&server.shielded_stats().await))
                    }
                });
        let shielded_routes = shielded_deposit
            .or(shielded_withdraw)
            .or(shielded_root)
            .or(shielded_path)
            .or(shielded_stats);

        let server_pc_deploy = self.clone();
        let pc_deploy = warp::path!("private-contracts" / "deploy")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let server = server_pc_deploy.clone();
                async move {
                    Ok::<_, warp::Rejection>(warp::reply::json(
                        &server.private_contract_deploy(body).await,
                    ))
                }
            });
        let server_pc_call = self.clone();
        let pc_call = warp::path!("private-contracts" / "call")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let server = server_pc_call.clone();
                async move {
                    Ok::<_, warp::Rejection>(warp::reply::json(
                        &server.private_contract_call(body).await,
                    ))
                }
            });
        let server_pc_stats = self.clone();
        let pc_stats = warp::path!("private-contracts" / "stats")
            .and(warp::get())
            .and_then(move || {
                let server = server_pc_stats.clone();
                async move {
                    Ok::<_, warp::Rejection>(warp::reply::json(
                        &server.private_contract_stats().await,
                    ))
                }
            });
        let private_contract_routes = pc_deploy.or(pc_call).or(pc_stats);

        // ===== zkVM Routes =====

        let server_zkvm_execute = self.clone();
        let zkvm_execute = warp::path!("zkvm" / "execute")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: ExecuteZkVmRequest| {
                let server = server_zkvm_execute.clone();
                async move {
                    match server.zkvm.execute(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_zkvm_prove = self.clone();
        let zkvm_prove = warp::path!("zkvm" / "prove")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: ExecuteZkVmRequest| {
                let server = server_zkvm_prove.clone();
                async move {
                    let _permit = match server.compute_semaphore.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(
                                &serde_json::json!({
                                    "success": false,
                                    "error": "compute limiter closed"
                                }),
                            ));
                        }
                    };
                    match server.zkvm.prove(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_zkvm_verify = self.clone();
        let zkvm_verify = warp::path!("zkvm" / "verify")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: VerifyZkProofRequest| {
                let server = server_zkvm_verify.clone();
                async move {
                    let resp = server.zkvm.verify(req).await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&resp))
                }
            });

        // Batch proof compression: 2..=5 v1 executions proved as
        // one aggregate v2 STARK (see rpc::zkvm docs). Not block
        // compression, not recursive proof aggregation. Proving is
        // CPU work, so it takes the compute semaphore like prove.
        let server_zkvm_compress = self.clone();
        let zkvm_compress = warp::path!("zkvm" / "compress")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: CompressZkVmRequest| {
                let server = server_zkvm_compress.clone();
                async move {
                    let _permit = match server.compute_semaphore.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(
                                &serde_json::json!({
                                    "success": false,
                                    "error": "compute limiter closed"
                                }),
                            ));
                        }
                    };
                    match server.zkvm.compress(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_zkvm_compress_verify = self.clone();
        let zkvm_compress_verify = warp::path!("zkvm" / "compress" / "verify")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: VerifyCompressedRequest| {
                let server = server_zkvm_compress_verify.clone();
                async move {
                    let resp = server.zkvm.verify_compressed(req).await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&resp))
                }
            });

        let server_zkvm_stats = self.clone();
        let zkvm_stats = warp::path!("zkvm" / "stats")
            .and(warp::get())
            .and_then(move || {
                let server = server_zkvm_stats.clone();
                async move {
                    let stats = server.zkvm.get_stats().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&stats))
                }
            });

        let zkvm_routes = zkvm_execute
            .or(zkvm_prove)
            .or(zkvm_verify)
            .or(zkvm_compress)
            .or(zkvm_compress_verify)
            .or(zkvm_stats);

        // ===== WASM Routes =====

        let server_wasm_deploy = self.clone();
        let wasm_deploy = warp::path!("wasm" / "deploy")
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::body::json())
            .and_then(move |signer_hdr: Option<String>, req: WasmDeployRequest| {
                let server = server_wasm_deploy.clone();
                async move {
                    // Batch 19/23: validate (compile + imports +
                    // duplicate) BEFORE charging any deploy fee,
                    // and the payer is the verified signer —
                    // never a body-named third party. Invalid
                    // payloads and idempotent re-deploys are
                    // never charged, identically on every replica.
                    // If the deploy then fails after the fee
                    // (persist), the fee is refunded in full;
                    // in replicated execution the per-op
                    // savepoint would roll it back regardless.
                    let fee: u128 = match req.fee.as_deref() {
                        None => 0,
                        Some(fee_str) => match fee_str.trim().parse::<u128>() {
                            Ok(fee) => fee,
                            Err(_) => {
                                return Ok::<_, warp::Rejection>(warp::reply::json(
                                    &serde_json::json!({"success": false, "error": "invalid deploy fee"}),
                                ));
                            }
                        },
                    };
                    let payer = match resolve_deploy_payer(
                        signer_hdr.as_deref(),
                        req.deployer.as_deref(),
                        fee,
                    ) {
                        Ok(payer) => payer,
                        Err(e) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(
                                &serde_json::json!({"success": false, "error": e}),
                            ));
                        }
                    };
                    let already_deployed = match server.wasm_rpc.deploy_preview(&req.code).await {
                        Ok((_id, already)) => already,
                        Err(e) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(
                                &serde_json::json!({"success": false, "error": e}),
                            ));
                        }
                    };
                    let mut fee_cuts = (0u128, 0u128);
                    if !already_deployed && fee > 0 {
                        let payer = payer.as_deref().unwrap_or_default();
                        match server.state.apply_contract_deploy_fee(payer, fee).await {
                            Ok(cuts) => fee_cuts = cuts,
                            Err(e) => {
                                return Ok::<_, warp::Rejection>(warp::reply::json(
                                    &serde_json::json!({"success": false, "error": e}),
                                ));
                            }
                        }
                    }
                    match server.wasm_rpc.deploy_contract(req.code).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => {
                            let mut note = String::new();
                            if let Some(payer) = payer.as_deref() {
                                if fee_cuts.0 + fee_cuts.1 > 0 {
                                    if let Err(re) = server
                                        .state
                                        .refund_contract_deploy_fee(payer, fee_cuts.0, fee_cuts.1)
                                        .await
                                    {
                                        note = format!(" (additionally fee refund failed: {re})");
                                    }
                                }
                            }
                            Ok(warp::reply::json(
                                &serde_json::json!({"success": false, "error": format!("{e}{note}")}),
                            ))
                        }
                    }
                }
            });

        let server_wasm_execute = self.clone();
        let wasm_execute = warp::path!("wasm" / "execute")
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::body::json())
            .and_then(move |signer_hdr: Option<String>, req: WasmExecuteRequest| {
                let server = server_wasm_execute.clone();
                async move {
                    let _permit = match server.compute_semaphore.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(&serde_json::json!({"success": false, "error": "compute limiter closed"})));
                        }
                    };
                    match server.wasm_rpc.execute_contract_with_caller(req.contract_id, req.method, req.params, signer_hdr).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(&serde_json::json!({"success": false, "error": e}))),
                    }
                }
            });

        let server_wasm_call = self.clone();
        let wasm_call = warp::path!("wasm" / "call")
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::body::json())
            .and_then(move |signer_hdr: Option<String>, req: WasmCallRequest| {
                let server = server_wasm_call.clone();
                async move {
                    let _permit = match server.compute_semaphore.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok::<_, warp::Rejection>(warp::reply::json(&serde_json::json!({"success": false, "error": "compute busy; retry"})));
                        }
                    };
                    match server.wasm_rpc.call_contract_with_caller(req.contract_id, req.method, req.params, signer_hdr).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(&serde_json::json!({"success": false, "error": e}))),
                    }
                }
            });

        let server_wasm_get = self.clone();
        let wasm_get = warp::path!("wasm" / "contract" / String)
            .and(warp::get())
            .and_then(move |contract_id: String| {
                let server = server_wasm_get.clone();
                async move {
                    match server.wasm_rpc.get_contract(contract_id).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_wasm_list = self.clone();
        let wasm_list = warp::path!("wasm" / "contracts")
            .and(warp::get())
            .and_then(move || {
                let server = server_wasm_list.clone();
                async move {
                    match server.wasm_rpc.list_contracts().await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let server_wasm_stats = self.clone();
        let wasm_stats = warp::path!("wasm" / "stats")
            .and(warp::get())
            .and_then(move || {
                let server = server_wasm_stats.clone();
                async move {
                    match server.wasm_rpc.get_stats().await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });

        let wasm_routes = wasm_deploy
            .or(wasm_execute)
            .or(wasm_call)
            .or(wasm_get)
            .or(wasm_list)
            .or(wasm_stats);

        // ===== Oracle Routes (phase 5) =====
        let server_oracle_submit = self.clone();
        let oracle_submit = warp::path!("oracle" / "price")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |req: SubmitPriceRequest| {
                let server = server_oracle_submit.clone();
                async move {
                    match server.oracle.submit_price(req).await {
                        Ok(resp) => Ok::<_, warp::Rejection>(warp::reply::json(&resp)),
                        Err(e) => Ok(warp::reply::json(
                            &serde_json::json!({"success": false, "error": e}),
                        )),
                    }
                }
            });
        let server_oracle_get = self.clone();
        let oracle_get = warp::path!("oracle" / "price")
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(move |params: std::collections::HashMap<String, String>| {
                let server = server_oracle_get.clone();
                async move {
                    // Phase 6: ?asset=SYM returns that asset's view;
                    // no param keeps the phase 5 ZRAX + assets map.
                    let view = match params.get("asset") {
                        Some(asset) if !asset.trim().is_empty() => {
                            server.oracle.price_view_asset(asset).await
                        }
                        _ => server.oracle.price_view().await,
                    };
                    Ok::<_, warp::Rejection>(warp::reply::json(&view))
                }
            });
        // Phase 6: recorded deviation slash evidence, for reporters
        // building a /validator/slash-oracle op (attach the original
        // submission envelope; see module_log docs).
        let server_oracle_evidence = self.clone();
        let oracle_evidence = warp::path!("oracle" / "evidence")
            .and(warp::get())
            .and_then(move || {
                let server = server_oracle_evidence.clone();
                async move {
                    let evidence = server.oracle.slash_evidence().await;
                    Ok::<_, warp::Rejection>(warp::reply::json(&json!({
                        "slash_evidence": evidence,
                        "count": evidence.len(),
                    })))
                }
            });
        let oracle_routes = oracle_submit.or(oracle_get).or(oracle_evidence);

        // ===== Explorer Routes (phase 5) =====
        // JSON errors with 404/400 (never plain-text 404: the
        // explorer backend would surface that as a missing endpoint).
        let server_explorer_block = self.clone();
        let explorer_block = warp::path!("explorer" / "block" / String)
            .and(warp::get())
            .and_then(move |height: String| {
                let server = server_explorer_block.clone();
                async move {
                    let (status, body) = server.explorer_block(&height).await;
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&body),
                        warp::http::StatusCode::from_u16(status).unwrap(),
                    ))
                }
            });
        let server_explorer_address = self.clone();
        let explorer_address = warp::path!("explorer" / "address" / String / "history")
            .and(warp::get())
            .and(warp::query::<std::collections::HashMap<String, String>>())
            .and_then(
                move |addr: String, q: std::collections::HashMap<String, String>| {
                    let server = server_explorer_address.clone();
                    async move {
                        let (status, body) = server
                            .explorer_address_history(
                                &addr,
                                q.get("limit").map(|v| v.as_str()),
                                q.get("offset").map(|v| v.as_str()),
                            )
                            .await;
                        Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&body),
                            warp::http::StatusCode::from_u16(status).unwrap(),
                        ))
                    }
                },
            );
        let explorer_routes = explorer_block.or(explorer_address);

        // ===== Rollups Routes =====
        let rollups_routes = crate::rpc::rollups::rollup_routes(self.rollups.clone());

        // ===== GameFi Routes =====
        let gamefi_routes = crate::rpc::gamefi::gamefi_routes(self.gamefi.clone());

        // ===== Tokenomics Supply & Unified L1 UBI Routes =====
        let supply_state = self.state.clone();
        let supply_route = warp::path!("supply").and(warp::get()).and_then(move || {
            let state = supply_state.clone();
            async move {
                let now_ts = chrono::Utc::now().timestamp();
                match state.supply_summary(now_ts).await {
                    Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&val),
                        warp::http::StatusCode::OK,
                    )),
                    Err(e) => Ok(warp::reply::with_status(
                        warp::reply::json(&json!({"error": e})),
                        warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                    )),
                }
            }
        });

        let circ_state = self.state.clone();
        let circulating_supply_route =
            warp::path!("circulating-supply")
                .and(warp::get())
                .and_then(move || {
                    let state = circ_state.clone();
                    async move {
                        let now_ts = chrono::Utc::now().timestamp();
                        match state.supply_summary(now_ts).await {
                            Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                                warp::reply::json(&json!({
                                    "decimals": val["decimals"],
                                    "max_supply": val["max_supply"],
                                    "total_supply": val["total_supply"],
                                    "total_supply_nusa": val["total_supply_nusa"],
                                    "circulating_supply": val["circulating_supply"],
                                    "circulating_supply_nusa": val["circulating_supply_nusa"],
                                    "total_burned": val["total_burned"],
                                    "dev_fund_locked": val["dev_fund_locked"],
                                    "ubi_pool_balance": val["ubi_pool_balance"],
                                })),
                                warp::http::StatusCode::OK,
                            )),
                            Err(e) => Ok(warp::reply::with_status(
                                warp::reply::json(&json!({"error": e})),
                                warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                            )),
                        }
                    }
                });

        let ubi_pool_state = self.state.clone();
        let ubi_pool_route = warp::path!("ubi" / "pool")
            .and(warp::get())
            .and_then(move || {
                let state = ubi_pool_state.clone();
                async move {
                    match state.ubi_pool_info().await {
                        Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&val),
                            warp::http::StatusCode::OK,
                        )),
                        Err(e) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"error": e})),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        )),
                    }
                }
            });

        let ubi_status_state = self.state.clone();
        let ubi_status_route = warp::path!("ubi" / "status" / String)
            .and(warp::get())
            .and_then(move |address: String| {
                let state = ubi_status_state.clone();
                async move {
                    let now_ts = chrono::Utc::now().timestamp();
                    match state.ubi_account_status(&address, now_ts).await {
                        Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&val),
                            warp::http::StatusCode::OK,
                        )),
                        Err(e) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"error": e})),
                            warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                        )),
                    }
                }
            });

        let ubi_verify_state = self.state.clone();
        let ubi_verify_route = warp::path!("ubi" / "verify")
            .and(warp::post())
            .and(warp::body::json())
            .and_then(move |body: serde_json::Value| {
                let state = ubi_verify_state.clone();
                async move {
                    let address = body.get("address").and_then(|v| v.as_str()).unwrap_or("");
                    let provider = body
                        .get("provider")
                        .and_then(|v| v.as_str())
                        .unwrap_or("registry");
                    let proof_id = body
                        .get("proof_id")
                        .or_else(|| body.get("human_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let now_ts = crate::core::module_log::deterministic_now_secs();
                    match state
                        .ubi_verify_identity(address, provider, proof_id, now_ts)
                        .await
                    {
                        Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&val),
                            warp::http::StatusCode::OK,
                        )),
                        Err(e) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"success": false, "error": e})),
                            warp::http::StatusCode::BAD_REQUEST,
                        )),
                    }
                }
            });

        let ubi_claim_state = self.state.clone();
        let ubi_claim_route = warp::path!("ubi" / "claim")
            .and(warp::post())
            .and(warp::header::optional::<String>("x-nusa-signer"))
            .and(warp::body::json())
            .and_then(move |signer_hdr: Option<String>, body: serde_json::Value| {
                let state = ubi_claim_state.clone();
                async move {
                    let address = body
                        .get("address")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            signer_hdr
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or_default();
                    let provider = body
                        .get("provider")
                        .and_then(|v| v.as_str())
                        .or(Some("worldid"));
                    let proof_id = body
                        .get("proof_id")
                        .or_else(|| body.get("human_id"))
                        .and_then(|v| v.as_str());
                    let now_ts = crate::core::module_log::deterministic_now_secs();
                    // Batch 41: corrupt tip must not pin a
                    // UBI claim to fake height 0.
                    let height = match crate::core::module_log::deterministic_block_height() {
                        Some(h) => h,
                        None => match state.try_latest_block().await {
                            Ok(tip) => tip
                                .map(|b| u64::try_from(b.height).unwrap_or(u64::MAX))
                                .unwrap_or(0),
                            Err(e) => {
                                return Ok::<_, warp::Rejection>(warp::reply::with_status(
                                    warp::reply::json(&json!({"success": false, "error": e})),
                                    warp::http::StatusCode::INTERNAL_SERVER_ERROR,
                                ))
                            }
                        },
                    };
                    match state
                        .ubi_claim(&address, provider, proof_id, now_ts, height)
                        .await
                    {
                        Ok(val) => Ok::<_, warp::Rejection>(warp::reply::with_status(
                            warp::reply::json(&val),
                            warp::http::StatusCode::OK,
                        )),
                        Err(e) => Ok(warp::reply::with_status(
                            warp::reply::json(&json!({"success": false, "error": e})),
                            warp::http::StatusCode::BAD_REQUEST,
                        )),
                    }
                }
            });

        let tokenomics_routes = supply_route
            .or(circulating_supply_route)
            .or(ubi_pool_route)
            .or(ubi_status_route)
            .or(ubi_verify_route)
            .or(ubi_claim_route);

        let all_routes = routes
            .or(tokenomics_routes)
            .or(gov_routes)
            .or(token_routes)
            .or(nft_routes)
            .or(marketplace_routes)
            .or(dex_routes)
            .or(lending_routes)
            .or(stablecoin_routes)
            .or(bridge_routes)
            .or(shielded_routes)
            .or(private_contract_routes)
            .or(zkvm_routes)
            .or(rollups_routes)
            .or(wasm_routes)
            .or(gamefi_routes)
            .or(oracle_routes)
            .or(explorer_routes);

        // Phase 2 RPC hardening:
        // - Bind 127.0.0.1 by default (env RPC_BIND to widen, RPC_PORT).
        // - If RPC_API_KEY is set, every POST needs header x-api-key.
        // - After each request, snapshot module state to Postgres.
        #[derive(Debug)]
        struct Unauthorized;
        impl warp::reject::Reject for Unauthorized {}
        let api_keys = self.api_keys.clone();
        let auth = warp::method()
            .and(warp::path::full())
            .and(warp::header::optional::<String>("x-api-key"))
            .and_then(
                move |method: warp::http::Method,
                      path: warp::path::FullPath,
                      key: Option<String>| {
                    let api_keys = api_keys.clone();
                    async move {
                        if (api_keys.is_watchdog(key.as_deref())
                            && !RpcApiKeys::watchdog_route_allowed(method.as_str(), path.as_str()))
                            || (method == warp::http::Method::POST
                                && api_keys.is_configured()
                                && !api_keys.accepts_post(path.as_str(), key.as_deref()))
                        {
                            Err(warp::reject::custom(Unauthorized))
                        } else {
                            Ok::<(), warp::Rejection>(())
                        }
                    }
                },
            );
        // Phase 6: persist-after-request moved to the hyper layer
        // below, which knows whether the request is internal
        // loopback dispatch (persist inside the block transaction,
        // unguarded), a local-only mutation (persist under the
        // already-held local-mutation guard), or external (persist
        // under a fresh local-mutation guard). The warp layer
        // cannot distinguish these.
        let all_routes = warp::body::content_length_limit(self.max_body_bytes as u64)
            .and(auth)
            .and(all_routes)
            .map(|(), reply| reply)
            .recover(|rej: warp::Rejection| async move {
                if rej.find::<Unauthorized>().is_some() {
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(
                            &json!({"error": "unauthorized: missing or wrong x-api-key"}),
                        ),
                        warp::http::StatusCode::UNAUTHORIZED,
                    ))
                } else if rej.find::<warp::reject::PayloadTooLarge>().is_some() {
                    Ok::<_, warp::Rejection>(warp::reply::with_status(
                        warp::reply::json(&json!({"error": "payload too large"})),
                        warp::http::StatusCode::PAYLOAD_TOO_LARGE,
                    ))
                } else {
                    Err(rej)
                }
            });
        let bind_ip: std::net::IpAddr = std::env::var("RPC_BIND")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| "127.0.0.1".parse().unwrap());
        let bind_port: u16 = std::env::var("RPC_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8545);
        println!(
            "📡 RPC bind: {}:{} (RPC_BIND/RPC_PORT to override)",
            bind_ip, bind_port
        );
        if self.api_keys.is_configured() {
            println!("🔐 RPC API keys set ({} internal, public proxy key {}): POST requests require x-api-key header", self.api_keys.internal.len(), if self.api_keys.public.is_some() { "configured" } else { "not configured" });
        } else {
            println!("🔐 RPC API keys unset: POST /v1/control/produce_block and GET /state/snapshot/export and POST /state/snapshot/import are fail-closed (401) until an internal RPC_API_KEY is set");
        }
        println!("🔏 Signed-request auth ON for mutating module endpoints (x-nusa-* headers, window {}s)", self.auth_window_secs);
        // Phase 3 auth layer: hyper service in front of warp so the raw
        // body can be size-limited and hashed/verified before warp consumes it.
        use http_body_util::Full;
        use tower_service::Service as _;
        let warp_svc = warp::service(all_routes);
        let auth_state = self.state.clone();
        let auth_window = self.auth_window_secs;
        let admission_server = self.clone();
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(self.max_connections));
        let cors_origins = Arc::new(parse_cors_origins_from_env());
        // Batch 61: websocket tip stream (`GET /events/ws`,
        // src/rpc/websocket.rs). One shared watcher polls the
        // tip (same 250 ms cadence the long-poll used per
        // waiter) and publishes only the latest value on a
        // watch channel, so N sessions cost one tip read and a
        // lagging session resyncs to the newest height instead
        // of queueing events. `/events/poll` stays as fallback.
        let (ws_tip_tx, ws_tip_rx) =
            tokio::sync::watch::channel(None::<crate::rpc::websocket::TipEvent>);
        let (ws_shutdown_tx, ws_shutdown_rx) = tokio::sync::watch::channel(false);
        let ws_limiter = crate::rpc::websocket::WsConnectionLimiter::new(resolve_capped_usize_env(
            std::env::var("RPC_WS_MAX_CONNECTIONS").ok().as_deref(),
            crate::rpc::websocket::DEFAULT_MAX_WS_CONNECTIONS,
            1,
            1_024,
        ));
        {
            let watcher_state = self.state.clone();
            let mut watcher_shutdown = ws_shutdown_rx.clone();
            tokio::spawn(async move {
                let mut last_err = false;
                loop {
                    tokio::select! {
                        _ = watcher_shutdown.changed() => {
                            if *watcher_shutdown.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    }
                    let Some(_read) = try_committed_read_guard() else {
                        continue;
                    };
                    match watcher_state.try_latest_block().await {
                        Ok(tip) => {
                            last_err = false;
                            let event = tip.map(|b| crate::rpc::websocket::TipEvent {
                                height: Some(b.height),
                                hash: Some(b.hash),
                            });
                            ws_tip_tx.send_if_modified(|current| {
                                if *current != event {
                                    *current = event;
                                    true
                                } else {
                                    false
                                }
                            });
                        }
                        Err(e) => {
                            // Fail-closed like the long-poll: a
                            // corrupt tip read publishes nothing
                            // (never a fake height); log once per
                            // error streak, not every 250 ms.
                            if !last_err {
                                eprintln!("⛔ /events/ws tip read failed: {}", e);
                                last_err = true;
                            }
                        }
                    }
                }
            });
        }
        println!("🔌 WebSocket tip stream: GET /events/ws (long-poll fallback: GET /events/poll)");
        let max_body_bytes = self.max_body_bytes;
        let header_read_timeout_secs = self.header_read_timeout_secs;
        let body_read_timeout = std::time::Duration::from_secs(self.body_read_timeout_secs);
        let addr = std::net::SocketAddr::new(bind_ip, bind_port);
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("⚠️ RPC bind {} failed: {}", addr, e);
                return;
            }
        };
        loop {
            // Batch 61: Ctrl-C now shuts down cleanly — signal
            // websocket sessions to send close 1001, give them a
            // brief drain window, then return (main ends, the
            // process exits as it did under the default SIGINT
            // kill, just without dropping sockets mid-frame).
            let conn_permit = tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    println!("🛑 RPC shutdown: closing websocket sessions");
                    ws_shutdown_tx.send_replace(true);
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    break;
                }
                permit = conn_semaphore.clone().acquire_owned() => match permit {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            let (stream, _remote) = tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    println!("🛑 RPC shutdown: closing websocket sessions");
                    ws_shutdown_tx.send_replace(true);
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    break;
                }
                accepted = listener.accept() => match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("⚠️ RPC accept error: {}", e);
                        continue;
                    }
                },
            };
            let warp_svc = warp_svc.clone();
            let auth_state = auth_state.clone();
            let admission_server = admission_server.clone();
            let cors_origins = cors_origins.clone();
            let ws_tip_rx = ws_tip_rx.clone();
            let ws_shutdown_rx = ws_shutdown_rx.clone();
            let ws_limiter = ws_limiter.clone();
            let conn_semaphore = conn_semaphore.clone();
            tokio::spawn(async move {
                let _conn_permit = conn_permit;
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    move |req: warp::http::Request<hyper::body::Incoming>| {
                        let mut warp_svc = warp_svc.clone();
                        let auth_state = auth_state.clone();
                        let server = admission_server.clone();
                        let cors_origins = cors_origins.clone();
                        let ws_tip_rx = ws_tip_rx.clone();
                        let ws_shutdown_rx = ws_shutdown_rx.clone();
                        let ws_limiter = ws_limiter.clone();
                        let conn_semaphore = conn_semaphore.clone();
                        async move {
                            let req_origin = req
                                .headers()
                                .get("origin")
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string());
                            if req.method() == warp::http::Method::OPTIONS {
                                return Ok::<_, std::convert::Infallible>(cors_preflight_response(
                                    req_origin.as_deref(),
                                    &cors_origins,
                                ));
                            }
                            // Batch 61: websocket upgrade is
                            // intercepted here, BEFORE the body
                            // collect below (collecting would
                            // never flush a stream — the batch-46
                            // blocker). Auth/origin/caps are
                            // enforced inside handle_ws_upgrade;
                            // nothing reaches warp for this path.
                            if req.uri().path() == "/events/ws" {
                                return Ok::<_, std::convert::Infallible>(
                                    handle_ws_upgrade(
                                        req,
                                        server.api_keys.clone(),
                                        req_origin.as_deref(),
                                        &cors_origins,
                                        &ws_limiter,
                                        &conn_semaphore,
                                        ws_tip_rx,
                                        ws_shutdown_rx,
                                    )
                                    .await,
                                );
                            }
                            let res: Result<
                                warp::http::Response<Full<bytes::Bytes>>,
                                std::convert::Infallible,
                            > = (async move {
                            let (parts, body) = req.into_parts();
                            let method = parts.method.as_str().to_string();
                            let path = parts.uri.path().to_string();
                            let headers: std::collections::HashMap<String, String> = parts
                                .headers
                                .iter()
                                .filter_map(|(k, v)| {
                                    v.to_str().ok().map(|v| (k.as_str().to_lowercase(), v.to_string()))
                                })
                                .collect();
                            let json_err = |status: u16, msg: String| {
                                let payload = serde_json::json!({"error": msg}).to_string();
                                let sc = warp::http::StatusCode::from_u16(status)
                                    .unwrap_or(warp::http::StatusCode::INTERNAL_SERVER_ERROR);
                                warp::http::Response::builder()
                                    .status(sc)
                                    .header("content-type", "application/json")
                                    .body(Full::new(bytes::Bytes::from(payload)))
                                    .unwrap_or_else(|_| {
                                        warp::http::Response::new(Full::new(bytes::Bytes::from_static(
                                            b"{\"error\":\"internal error\"}",
                                        )))
                                    })
                            };
                            if server.api_keys.is_watchdog(headers.get("x-api-key").map(|v| v.as_str()))
                                && !RpcApiKeys::watchdog_route_allowed(&method, &path)
                            {
                                return Ok(json_err(403, "RPC service credential is not authorized for this route".to_string()));
                            }
                            if path == "/state/rollup-replay/page"
                                && parts.uri.query().is_some_and(|query| query.len() > 16 * 1024)
                            {
                                return Ok(json_err(414, "audit query too large".to_string()));
                            }
                            let content_len = headers.get("content-length").map(|s| s.as_str());
                            let body_bytes = match read_limited_body(
                                body,
                                content_len,
                                max_body_bytes,
                                body_read_timeout,
                            )
                            .await
                            {
                                Ok(b) => b,
                                Err((code, msg)) => {
                                    return Ok::<_, std::convert::Infallible>(json_err(code, msg));
                                }
                            };
                            // Phase 4 admission. Internal loopback dispatch
                            // of a finalized module op carries the
                            // per-process secret and skips admission: the
                            // op was verified deterministically at
                            // execution and its nonce already claimed.
                            let query = parts.uri.query().unwrap_or("").to_string();
                            let internal_dispatch = method == "POST"
                                && is_replicated_path(&path)
                                && headers
                                    .get("x-nusa-internal")
                                    .map(|v| ct_eq(v.as_str(), server.internal_secret.as_str()))
                                    .unwrap_or(false);
                            if method == "POST" && !internal_dispatch {
                                if server.api_keys.is_configured()
                                    && !server.api_keys.accepts_post(
                                        &path, headers.get("x-api-key").map(|v| v.as_str()),
                                    )
                                {
                                    return Ok(json_err(
                                        401,
                                        "unauthorized: missing or wrong x-api-key".to_string(),
                                    ));
                                }
                            }
                            // Phase 6 local-mutation guard: only actual state-mutating
                            // non-replicated endpoints hold EXECUTION_LOCK; read/CPU-only
                            // endpoints (/zkvm/prove, /wasm/call, GETs) do not.
                            let local_mutation = needs_local_mutation_guard(
                                &method,
                                &path,
                                internal_dispatch,
                                server.mining_mode,
                            );
                            let _local_guard = if local_mutation {
                                Some(local_mutation_guard().await)
                            } else {
                                None
                            };
                            if auth::is_protected_path(&method, &path) && !internal_dispatch {
                                let now = chrono::Utc::now().timestamp();
                                // Query string is part of the signed payload
                                // when present (sign "path?query"), so a
                                // proposer cannot tamper with it.
                                let signed_path = if query.is_empty() {
                                    path.clone()
                                } else {
                                    format!("{}?{}", path, query)
                                };
                                match auth::verify_signed_request(&method, &signed_path, &body_bytes, &headers, now, auth_window) {
                                    Err(e) => return Ok::<_, std::convert::Infallible>(json_err(e.status, e.message)),
                                    Ok(verified) => {
                                        let body_json: serde_json::Value =
                                            serde_json::from_slice(&body_bytes).unwrap_or(serde_json::Value::Null);
                                        if let Some(actor) = auth::actor_for_path(&path, &body_json) {
                                            if actor != verified.address {
                                                return Ok(json_err(403, format!(
                                                    "signer {} does not match account {} for {}",
                                                    verified.address, actor, path
                                                )));
                                            }
                                        }
                                        // Phase 5 role check (operator/oracle):
                                        // 403 before the op enters the log;
                                        // handlers re-check at execution.
                                        if let Err(e) = auth::check_role(&path, &verified.address) {
                                            return Ok(json_err(e.status, e.message));
                                        }
                                        if is_replicated_path(&path) && !server.mining_mode {
                                            // Replicated path: admit to the
                                            // ordered log, gossip, and wait
                                            // for finalization. The nonce is
                                            // NOT claimed here; execution
                                            // claims it on every node.
                                            if server.api_keys.is_configured()
                                                && !server.api_keys.accepts_post(
                                                    &path, headers.get("x-api-key").map(|v| v.as_str()),
                                                )
                                            {
                                                return Ok(json_err(401, "unauthorized: missing or wrong x-api-key".to_string()));
                                            }
                                            let body = match String::from_utf8(body_bytes.to_vec()) {
                                                Ok(b) => b,
                                                Err(_) => return Ok(json_err(400, "module op body must be UTF-8 JSON".to_string())),
                                            };
                                            if crate::core::module_log::contains_nul_or_json_nul(&body)
                                                || path.contains('\0')
                                                || query.contains('\0')
                                            {
                                                return Ok(json_err(
                                                    400,
                                                    "module op contains NUL (\\u0000) character".to_string(),
                                                ));
                                            }
                                            // Check replay state and admit against a finalized state,
                                            // not a speculative ambient execution. Drop before waiting
                                            // for a receipt, which requires block execution.
                                            let admission_guard = local_mutation_guard().await;
                                            match auth_state.auth_nonce_claimed(&verified.address, verified.nonce).await {
                                                Ok(true) => {
                                                    return Ok(json_err(401, "replayed nonce: module op already executed".to_string()));
                                                }
                                                Ok(false) => {}
                                                Err(e) => {
                                                    return Ok(json_err(500, format!("nonce store error: {}", e)));
                                                }
                                            }
                                            let op = ModuleOp {
                                                path: path.clone(),
                                                query: query.clone(),
                                                body,
                                                signer: verified.address.clone(),
                                                pubkey: headers.get(auth::HEADER_PUBKEY).cloned().unwrap_or_default(),
                                                nonce: verified.nonce,
                                                timestamp: headers.get(auth::HEADER_TIMESTAMP).and_then(|v| v.trim().parse::<i64>().ok()).unwrap_or(now),
                                                signature: headers.get(auth::HEADER_SIGNATURE).cloned().unwrap_or_default(),
                                                chain_id: headers
                                                    .get(auth::HEADER_CHAIN_ID)
                                                    .and_then(|v| v.trim().parse::<u32>().ok())
                                                    .unwrap_or_else(crate::core::nusa_tx::active_chain_id),
                                                pq_pubkey: headers.get(auth::HEADER_PQ_PUBKEY).cloned(),
                                                pq_signature: headers.get(auth::HEADER_PQ_SIGNATURE).cloned(),
                                            };
                                            let op_id = op.id();
                                            match server.module_mempool.admit(op.clone()).await {
                                                AdmitOutcome::New => {
                                                    if let Some(node) = server.p2p.lock().await.clone() {
                                                        let gossip = op.clone();
                                                        tokio::spawn(async move {
                                                            node.broadcast_module_op(&gossip).await;
                                                        });
                                                    }
                                                }
                                                AdmitOutcome::AlreadyPending => {}
                                                AdmitOutcome::AlreadyFinalized(receipt) => {
                                                    let payload = receipt.response.to_string();
                                                    return Ok(warp::http::Response::builder()
                                                        .status(receipt.http_status)
                                                        .header("content-type", "application/json")
                                                        .header("x-nusa-module-op-id", op_id)
                                                        .header("x-nusa-block-height", receipt.height.to_string())
                                                        .body(Full::new(bytes::Bytes::from(payload)))
                                                        .unwrap());
                                                }
                                                AdmitOutcome::NonceConflict => {
                                                    return Ok(json_err(409, "another module op with this signer+nonce is pending".to_string()));
                                                }
                                                AdmitOutcome::Rejected(msg) => {
                                                    return Ok(json_err(400, msg));
                                                }
                                                AdmitOutcome::StorageError(msg) => {
                                                    return Ok(json_err(500, format!("failed to persist pending module op: {}", msg)));
                                                }
                                            }
                                            drop(admission_guard);
                                            let wait = std::time::Duration::from_secs(server.module_wait_secs);
                                            match server.module_mempool.wait_receipt(&op_id, wait).await {
                                                Some(receipt) => {
                                                    let payload = receipt.response.to_string();
                                                    return Ok(warp::http::Response::builder()
                                                        .status(receipt.http_status)
                                                        .header("content-type", "application/json")
                                                        .header("x-nusa-module-op-id", op_id)
                                                        .header("x-nusa-block-height", receipt.height.to_string())
                                                        .body(Full::new(bytes::Bytes::from(payload)))
                                                        .unwrap());
                                                }
                                                None => {
                                                    let payload = serde_json::json!({
                                                        "error": "module op pending finalization; check GET /module/op/<id>",
                                                        "module_op_id": op_id,
                                                        "pending": true,
                                                    }).to_string();
                                                    return Ok(warp::http::Response::builder()
                                                        .status(202)
                                                        .header("content-type", "application/json")
                                                        .header("x-nusa-module-op-id", op_id)
                                                        .body(Full::new(bytes::Bytes::from(payload)))
                                                        .unwrap());
                                                }
                                            }
                                        }
                                        // Local-only execution: claim in the separate local replay
                                        // namespace. Short guard prevents joining speculative state.
                                        let _nonce_guard = if local_mutation {
                                            None
                                        } else {
                                            Some(local_mutation_guard().await)
                                        };
                                        match auth_state.claim_local_auth_nonce(&verified.address, verified.nonce).await {
                                            Ok(true) => {}
                                            Ok(false) => {
                                                return Ok(json_err(401, "replayed nonce".to_string()));
                                            }
                                            Err(e) => {
                                                return Ok(json_err(500, format!("nonce store error: {}", e)));
                                            }
                                        }
                                    }
                                }
                            }
                            let _committed_read = if needs_rest_committed_guard(&method, &path, internal_dispatch) && !local_mutation {
                                match tokio::time::timeout(std::time::Duration::from_secs(5), local_mutation_guard()).await {
                                    Ok(guard) => Some(guard),
                                    Err(_) => return Ok(json_err(503, "state busy; retry against finalized state".to_string())),
                                }
                            } else { None };
                            let mut parts = parts;
                            if !parts.headers.contains_key("content-length") {
                                if let Ok(v) = warp::http::HeaderValue::from_str(&body_bytes.len().to_string()) {
                                    parts.headers.insert("content-length", v);
                                }
                            }
                            let req = warp::http::Request::from_parts(parts, Full::new(body_bytes));
                            let respond = async {
                                match warp_svc.call(req).await {
                                    Ok(resp) => {
                                        let (parts, body) = resp.into_parts();
                                        let bytes = match http_body_util::BodyExt::collect(body).await {
                                            Ok(c) => c.to_bytes(),
                                            Err(_) => bytes::Bytes::new(),
                                        };
                                        warp::http::Response::from_parts(parts, Full::new(bytes))
                                    }
                                    Err(e) => json_err(500, format!("internal error: {:?}", e)),
                                }
                            };
                            let response = if _committed_read.is_some() {
                                match tokio::time::timeout(std::time::Duration::from_secs(5), respond).await {
                                    Ok(response) => response,
                                    Err(_) => return Ok(json_err(503, "committed state query timed out; retry".to_string())),
                                }
                            } else { respond.await };
                            // Persist dirty module snapshots ONLY on successful mutating
                            // module paths (never on GET, read-only JSON-RPC, or 401/404).
                            if should_persist_module_states(
                                &method,
                                &path,
                                internal_dispatch,
                                server.mining_mode,
                                response.status().as_u16(),
                            ) {
                                server.mark_path_dirty(&path);
                                if let Err(e) = server.persist_module_states_inner().await {
                                    eprintln!("⚠️  Module state persistence failed: {}", e);
                                    return Ok(json_err(
                                        500,
                                        format!("module state persistence failed: {}", e),
                                    ));
                                }
                            }
                            Ok(response)
                            }).await;
                            match res {
                                Ok(mut resp) => {
                                    attach_cors_headers(
                                        &mut resp,
                                        req_origin.as_deref(),
                                        &cors_origins,
                                    );
                                    Ok(resp)
                                }
                                Err(e) => match e {},
                            }
                        }
                    },
                );
                let mut conn_builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                conn_builder
                    .http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(std::time::Duration::from_secs(header_read_timeout_secs));
                // Batch 61: with_upgrades is required for the
                // /events/ws websocket handoff; plain
                // serve_connection rejects upgrades ("upgrade
                // expected but low level API in use").
                if let Err(e) = conn_builder.serve_connection_with_upgrades(io, svc).await {
                    eprintln!("⚠️ RPC connection error: {}", e);
                }
            });
        }
    }
    /// Batch 36: light-client Merkle inclusion proof for one
    /// canonical state key (`GET /v1/state/proof?key=...`).
    /// Read-only. Fail-closed against the COMMITTED root:
    /// the proof is served only for the `module_state_hash`
    /// stored in the tip block payload — from the batch-37
    /// per-root cache when present (correct even after local
    /// state moved past the tip), otherwise built from
    /// current state only if it is still at that root. A
    /// node past its tip with no cached tree answers 409
    /// instead of handing out a proof against an uncommitted
    /// root a light client cannot anchor to a block. The client still verifies the proof against
    /// the root from a block header it trusts; `height` /
    /// `tip_hash` here only say which block to anchor to.
    ///
    /// Abuse bounds (no fee — anti-spam fee was rejected):
    /// key length + prefix allowlist, dedicated concurrency
    /// semaphore with fail-fast 429, and a value-size cap
    /// (whole-module snapshots can be megabytes; account /
    /// validators / governance / scheme values are small).
    pub(crate) async fn state_proof_reply(
        &self,
        key: &str,
    ) -> Result<serde_json::Value, (warp::http::StatusCode, String)> {
        use warp::http::StatusCode;
        const MAX_KEY_BYTES: usize = 256;
        const MAX_VALUE_BYTES: usize = 64 * 1024;
        let key_ok = !key.is_empty()
            && key.len() <= MAX_KEY_BYTES
            && !key.chars().any(|c| c.is_control())
            && (key == "scheme"
                || key == "validators"
                || key.starts_with("account/")
                || key.starts_with("module/")
                || key.starts_with("governance/proposal/")
                || key.starts_with("governance/vote/"));
        if !key_ok {
            return Err((
                StatusCode::BAD_REQUEST,
                "key must be one of scheme, validators, account/<addr>, module/<name>, \
                 governance/proposal/<id>, governance/vote/<id>/<voter> (max 256 bytes)"
                    .to_string(),
            ));
        }
        let _permit = self
            .proof_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many concurrent proof requests; retry shortly".to_string(),
                )
            })?;
        // Batch 41: absent tip = 409 (nothing committed
        // yet), corrupt tip row = 500 — different operator
        // responses, no longer folded together.
        let tip = self
            .state
            .try_latest_block()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
            .ok_or((
                StatusCode::CONFLICT,
                "no committed tip block yet; proof unavailable".to_string(),
            ))?;
        let committed = self
            .state
            .load_block_payload(tip.height)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
            .and_then(|v| {
                v.get("module_state_hash")
                    .and_then(|h| h.as_str())
                    .map(|h| h.to_string())
            })
            .filter(|h| !h.is_empty())
            .ok_or((
                StatusCode::CONFLICT,
                "tip block payload carries no committed module_state_hash; proof unavailable"
                    .to_string(),
            ))?;
        // Batch 37: proof for the committed root exactly.
        // Cache hit serves O(log n) even after local state
        // moved past the tip (the proof anchors to the tip
        // root either way); cache miss + state past the tip
        // stays fail-closed 409, as batch 36.
        let found = match self
            .state
            .state_merkle_proof_for_root(&committed, key)
            .await
        {
            Ok(found) => found,
            Err(crate::core::state::ProofForRootError::Diverged { current }) => {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "current state root {} != committed tip root {} at height {}; \
                         retry after the next block",
                        current, committed, tip.height
                    ),
                ));
            }
            Err(crate::core::state::ProofForRootError::Internal(e)) => {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, e));
            }
        };
        let root = committed.clone();
        let (value, proof) = found.ok_or((
            StatusCode::NOT_FOUND,
            format!(
                "key not present in committed state at height {}",
                tip.height
            ),
        ))?;
        if value.len() > MAX_VALUE_BYTES {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "committed value for {} is {} bytes, over the {}-byte proof cap; \
                     whole-module values this large are not served as proofs",
                    key,
                    value.len(),
                    MAX_VALUE_BYTES
                ),
            ));
        }
        Ok(json!({
            "key": key,
            // Canonical committed bytes, hex: exactly what the
            // leaf hashes (account: "balance|nonce|sequence",
            // module/governance/validators: canonical JSON,
            // scheme includes the nonce-aware Merkle version and chain/genesis).
            "value_hex": format!("0x{}", hex::encode(&value)),
            "value_utf8": String::from_utf8(value).ok(),
            "root": root,
            "committed_root": committed,
            "height": tip.height,
            "tip_hash": tip.hash,
            "state_hash_scheme": crate::core::state::STATE_HASH_SCHEME,
            "proof": proof,
        }))
    }

    /// Export a finalized state-sync snapshot (certified with +2/3 precommits when P2P is active).
    async fn export_state_snapshot_from(
        &self,
        p2p: Option<Arc<P2pNode>>,
    ) -> Result<crate::core::state::ExportedStateSnapshot, (warp::http::StatusCode, String)> {
        let res = match p2p {
            Some(node) => node.export_certified_snapshot().await,
            None => {
                let _guard = local_mutation_guard().await;
                self.state.export_state_snapshot(Vec::new()).await
            }
        };
        res.map_err(|e| (warp::http::StatusCode::INTERNAL_SERVER_ERROR, e))
    }

    #[cfg(test)]
    async fn export_state_snapshot_reply(
        &self,
    ) -> Result<crate::core::state::ExportedStateSnapshot, (warp::http::StatusCode, String)> {
        let p2p = self.p2p.lock().await.clone();
        self.export_state_snapshot_from(p2p).await
    }

    /// Acquire admission before reading state, then retain the same slot
    /// in the serialized HTTP response bytes until the body is dropped.
    async fn export_state_snapshot_http_reply(
        &self,
    ) -> Result<warp::reply::Response, (warp::http::StatusCode, String)> {
        use warp::http::StatusCode;
        let p2p = self.p2p.lock().await.clone();
        let slot = match &p2p {
            Some(node) => node.try_snapshot_export_slot(),
            None => self
                .local_snapshot_export_slots
                .clone()
                .try_acquire_owned()
                .ok(),
        }
        .ok_or_else(|| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                "snapshot export busy; retry".to_string(),
            )
        })?;
        let snap = self.export_state_snapshot_from(p2p).await?;
        let bytes = crate::consensus::p2p::serialize_snapshot_wire(&snap).map_err(|e| {
            let status = if e.is_io() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, format!("serialize snapshot: {e}"))
        })?;

        let body = bytes::Bytes::from_owner(SnapshotExportBody { bytes, _slot: slot });
        let mut reply = warp::reply::Response::new(body.into());
        reply.headers_mut().insert(
            warp::http::header::CONTENT_TYPE,
            warp::http::HeaderValue::from_static("application/json"),
        );
        Ok(reply)
    }

    /// Import a state-sync snapshot and synchronize in-memory module states.
    pub(crate) async fn import_state_snapshot_reply(
        &self,
        snap: &crate::core::state::ExportedStateSnapshot,
    ) -> Result<serde_json::Value, (warp::http::StatusCode, String)> {
        let p2p = self.p2p.lock().await.clone();
        let state_hash = match p2p {
            Some(node) => node
                .import_certified_snapshot(snap)
                .await
                .map_err(|e| (warp::http::StatusCode::BAD_REQUEST, e))?,
            None => {
                #[cfg(not(test))]
                {
                    let allow_unverified = std::env::var("NUSA_ALLOW_UNVERIFIED_SNAPSHOT_IMPORT")
                        .map(|v| v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    if !allow_unverified {
                        return Err((
                            warp::http::StatusCode::FORBIDDEN,
                            "uncertified snapshot import disabled without active P2P quorum; set VALIDATORS or NUSA_ALLOW_UNVERIFIED_SNAPSHOT_IMPORT=true for local recovery".to_string(),
                        ));
                    }
                }
                // Certified imports own their apply/execution locks.
                // Only local recovery acquires the execution lock here.
                let _guard = local_mutation_guard().await;
                let hash = self
                    .state
                    .import_state_snapshot(snap)
                    .await
                    .map_err(|e| (warp::http::StatusCode::BAD_REQUEST, e))?;
                let modules = self
                    .state
                    .load_all_module_states()
                    .await
                    .map_err(|e| (warp::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
                self.restore_module_states_from_snapshots(modules)
                    .await
                    .map_err(|e| (warp::http::StatusCode::INTERNAL_SERVER_ERROR, e))?;
                self.clear_dirty_modules();
                hash
            }
        };
        Ok(json!({
            "status": "imported",
            "height": snap.height,
            "module_state_hash": state_hash,
        }))
    }
}

// Keep the export budget alive with the response allocation, including
// Bytes clones retained by the HTTP writer. Cancellation/error drops it.
struct SnapshotExportBody {
    bytes: Vec<u8>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl AsRef<[u8]> for SnapshotExportBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// True only for HTTP responses that actually mutated persisted module state.
pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_cors_origins_from_env() -> Vec<String> {
    std::env::var("RPC_CORS_ORIGINS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty() && s != "*")
        .collect()
}

fn attach_cors_headers<B>(
    resp: &mut warp::http::Response<B>,
    req_origin: Option<&str>,
    allowed: &[String],
) {
    let Some(origin) = req_origin else {
        return;
    };
    let clean = origin.trim_end_matches('/');
    if !allowed.iter().any(|o| o.eq_ignore_ascii_case(clean)) {
        return;
    }
    if let Ok(val) = warp::http::HeaderValue::from_str(origin) {
        resp.headers_mut()
            .insert(warp::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        resp.headers_mut().insert(
            warp::http::header::VARY,
            warp::http::HeaderValue::from_static("Origin"),
        );
    }
}

fn cors_preflight_response(
    req_origin: Option<&str>,
    allowed: &[String],
) -> warp::http::Response<http_body_util::Full<bytes::Bytes>> {
    let mut builder = warp::http::Response::builder().status(warp::http::StatusCode::NO_CONTENT);
    if let Some(origin) = req_origin {
        let clean = origin.trim_end_matches('/');
        if allowed.iter().any(|o| o.eq_ignore_ascii_case(clean)) {
            builder = builder
                .header("access-control-allow-origin", origin)
                .header("vary", "Origin")
                .header("access-control-allow-methods", "GET, POST, OPTIONS")
                .header(
                    "access-control-allow-headers",
                    "Content-Type, x-api-key, x-nusa-signer, x-nusa-pubkey, x-nusa-nonce, x-nusa-timestamp, x-nusa-chain-id, x-nusa-signature, x-nusa-mldsa44-pubkey, x-nusa-mldsa44-sig",
                )
                .header("access-control-max-age", "600");
        }
    }
    builder
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap_or_else(|_| {
            warp::http::Response::new(http_body_util::Full::new(bytes::Bytes::new()))
        })
}

/// Batch 29: legacy local-only contract routes
/// (`/v1/wasm/deploy|execute`, `/v1/contract/deploy|call`)
/// mutate node-local state that is NOT replicated and NOT in
/// the committed state hash — on a multi-validator network
/// they silently diverge balances/storage between nodes.
/// The replicated path is `/wasm/deploy` + `/wasm/execute`
/// (batch 19). These legacy mutating routes therefore fail
/// closed by default (410 Gone, pointing at the replicated
/// routes); a single-node dev operator can explicitly opt in
/// with `NUSA_ALLOW_LOCAL_CONTRACT_ROUTES=1`, accepting that
/// the state is local-only. Read-only legacy GETs
/// (commit/list/code/abi) stay available.
pub(crate) fn local_contract_routes_allowed(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true") | Some("TRUE") | Some("yes"))
}

pub(crate) fn has_configured_validators(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| v.split(',').any(|id| !id.trim().is_empty()))
}

fn local_contract_route_gate(
    active_p2p: bool,
) -> Option<warp::reply::WithStatus<warp::reply::Json>> {
    local_contract_route_gate_with(
        std::env::var("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES")
            .ok()
            .as_deref(),
        auth::production_env(),
        has_configured_validators(std::env::var("VALIDATORS").ok().as_deref()),
        active_p2p,
    )
}

fn local_contract_route_gate_with(
    value: Option<&str>,
    production: bool,
    configured_validators: bool,
    active_p2p: bool,
) -> Option<warp::reply::WithStatus<warp::reply::Json>> {
    if local_contract_routes_allowed(value) && !production && !configured_validators && !active_p2p
    {
        return None;
    }
    Some(warp::reply::with_status(
        warp::reply::json(&json!({
            "error": "legacy local-only contract route disabled (not replicated, would diverge state); use POST /wasm/deploy and /wasm/execute, or set NUSA_ALLOW_LOCAL_CONTRACT_ROUTES=1 on a single-node dev node",
            "replicated": false,
            "replicated_alternative": ["/wasm/deploy", "/wasm/execute"],
        })),
        warp::http::StatusCode::GONE,
    ))
}

/// Batch 23: resolve who pays a wasm deploy fee. The payer is
/// always the verified signer: a body `deployer` naming anyone
/// else is rejected (victim fee drain), and a fee with no signer
/// is rejected fail-closed. Returns `None` when no fee is due.
pub(crate) fn resolve_deploy_payer(
    signer: Option<&str>,
    deployer: Option<&str>,
    fee: u128,
) -> Result<Option<String>, String> {
    let signer = signer.map(|s| s.trim()).filter(|s| !s.is_empty());
    let deployer = deployer.map(|s| s.trim()).filter(|s| !s.is_empty());
    if let Some(deployer) = deployer {
        match signer {
            Some(signer) if signer == deployer => {}
            Some(signer) => {
                return Err(format!(
                    "deployer {deployer} does not match signer {signer}:                      deploy fee can only be charged to the signer"
                ));
            }
            None => {
                return Err(
                    "deployer named but no verified signer: deploy fee payer must sign".to_string(),
                );
            }
        }
    }
    if fee > 0 {
        match signer {
            Some(signer) => Ok(Some(signer.to_string())),
            None => Err("verified signer required when deploy fee > 0".to_string()),
        }
    } else {
        Ok(None)
    }
}

pub(crate) fn should_persist_module_states(
    method: &str,
    path: &str,
    internal_dispatch: bool,
    mining_mode: bool,
    response_status: u16,
) -> bool {
    if response_status >= 400 || method != "POST" {
        return false;
    }
    if internal_dispatch {
        return true;
    }
    if mining_mode && is_replicated_path(path) {
        return true;
    }
    // No local-only endpoint persists module state any more (the
    // legacy /privacy/* stub was the only one; removed batch 6).
    false
}

/// Caddy forwards the single JSON-RPC root path, so the node must enforce
/// method scope after typed deserialization (batch arrays are not supported).
/// Default deny for future methods; dev faucet and trusted unsigned submission
/// must never be reachable with a public-proxy credential.
fn public_json_rpc_method_allowed(method: &str) -> bool {
    matches!(
        method,
        "nusa_getBalance"
            | "nusa_getSequence"
            | "nusa_getMempoolSize"
            | "nusa_sendRawTx"
            | "nusa_getTx"
            | "nusa_getBlock"
            | "nusa_getLatestBlock"
            | "eth_chainId"
            | "net_version"
            | "web3_clientVersion"
            | "net_listening"
            | "eth_syncing"
            | "eth_accounts"
            | "eth_blockNumber"
            | "eth_gasPrice"
            | "eth_maxPriorityFeePerGas"
            | "eth_getBalance"
            | "eth_getTransactionCount"
            | "eth_estimateGas"
            | "eth_sendRawTransaction"
            | "eth_getTransactionByHash"
            | "eth_getTransactionReceipt"
            | "eth_getBlockByNumber"
            | "eth_getBlockByHash"
            | "eth_getCode"
            | "eth_getStorageAt"
            | "eth_call"
            | "eth_getLogs"
            | "eth_createAccessList"
    )
}

const TX_STATE_BUSY: &str = "state busy; retry against finalized state";
const TX_VERIFICATION_BUSY: &str = "transaction verification busy; retry";

fn tx_admission_error_code(message: &str) -> i64 {
    if message == TX_STATE_BUSY || message == TX_VERIFICATION_BUSY {
        -32005
    } else {
        -32000
    }
}

/// These three methods still require coherent committed state, but take the
/// guard *inside* admit_tx after the CPU-only verification stage.
fn json_rpc_is_tx_admission(method: &str) -> bool {
    matches!(
        method,
        "eth_sendRawTransaction" | "nusa_sendRawTx" | "nusa_sendTx"
    )
}

/// JSON-RPC queries and transaction admission need a coherent committed
/// view. The faucet already takes the non-reentrant mutation guard;
/// stateless metadata and mempool count need no chain-state reads.
fn json_rpc_needs_committed_guard(method: &str) -> bool {
    !matches!(
        method,
        "nusa_faucet"
            | "nusa_getMempoolSize"
            | "eth_chainId"
            | "net_version"
            | "web3_clientVersion"
            | "net_listening"
            | "eth_syncing"
            | "eth_accounts"
            | "eth_gasPrice"
            | "eth_maxPriorityFeePerGas"
    )
}

/// REST reads use a short committed-state guard. Snapshot export owns
/// its lock. Events/poll and metrics take short per-query guards and
/// events/ws uses the guarded watcher. Never lock internal loopback.
fn needs_rest_committed_guard(method: &str, path: &str, internal: bool) -> bool {
    if internal {
        return false;
    }
    let normalized = path.trim_matches('/');
    if method == "POST" {
        return normalized == "wasm/call";
    }
    if method != "GET" {
        return false;
    }
    !matches!(
        normalized,
        "health" | "metrics" | "events/poll" | "events/ws" | "state/snapshot/export" | ""
    )
}

/// True only for non-internal local-only state mutations that must serialize
/// against block execution via `local_mutation_guard`. Read/compute endpoints
/// (`/zkvm/prove`, `/zkvm/execute`, `/zkvm/verify`, `/zkvm/compress`,
/// `/zkvm/compress/verify`, `/v1/wasm/execute`, GETs)
/// do NOT hold `EXECUTION_LOCK`.
pub(crate) fn needs_local_mutation_guard(
    method: &str,
    path: &str,
    internal_dispatch: bool,
    mining_mode: bool,
) -> bool {
    if internal_dispatch || method != "POST" {
        return false;
    }
    if mining_mode && is_replicated_path(path) {
        return true;
    }
    let trimmed = path.trim_start_matches('/');
    // Batch 19: wasm/deploy + wasm/execute are replicated module
    // ops — in consensus mode admission must NOT hold the
    // execution lock while waiting for finalization (block
    // execution needs it); mining mode is covered by the
    // replicated-path branch above. v1/wasm stays local.
    // Snapshot import owns its lock(s) in the handler; taking this
    // non-reentrant mutex in the outer HTTP dispatcher deadlocks BFT.
    trimmed == "v1/wasm/deploy"
        // Batch 16: v1 executes commit per-contract host storage
        // to module_state, so they are local mutations, not
        // read/CPU-only. `wasm/call` stays read-only.
        || trimmed == "v1/wasm/execute"
        || trimmed.starts_with("v1/contract/")
}

/// Read an HTTP request body with a strict byte cap and timeout, failing with
/// `(413, ...)` on oversize bodies, `(408, ...)` on timeout, or `(400, ...)`
/// on stream read errors (never silently substituting an empty body).
pub(crate) async fn read_limited_body<B>(
    body: B,
    content_length_header: Option<&str>,
    max_bytes: usize,
    timeout: std::time::Duration,
) -> Result<bytes::Bytes, (u16, String)>
where
    B: hyper::body::Body + Send,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    use http_body_util::{BodyExt, Limited};
    if let Some(len_str) = content_length_header {
        if let Ok(len) = len_str.trim().parse::<usize>() {
            if len > max_body_bytes_cap(max_bytes) {
                return Err((
                    413,
                    format!(
                        "payload too large: {} bytes exceeds limit {}",
                        len, max_bytes
                    ),
                ));
            }
        }
    }
    let limited = Limited::new(body, max_bytes);
    match tokio::time::timeout(timeout, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) => {
            if err.is::<http_body_util::LengthLimitError>() {
                Err((
                    413,
                    format!("payload too large: exceeds {} byte limit", max_bytes),
                ))
            } else {
                Err((400, format!("invalid request body: {}", err)))
            }
        }
        Err(_) => Err((408, "request body read timed out".to_string())),
    }
}

fn max_body_bytes_cap(max_bytes: usize) -> usize {
    max_bytes
}

// GET handler for root path ("/") for web3 wallet handshake
async fn handle_get_root() -> Result<impl warp::Reply, warp::Rejection> {
    Ok(warp::reply::json(&serde_json::json!({
        "jsonrpc": "2.0",
        "result": "ZaraX JSON-RPC Server",
        "version": "1.0.0"
    })))
}

fn default_pq_scheme() -> String {
    // Only ML-DSA-44 is implemented; an env value naming anything
    // else must not make the API claim an unimplemented scheme.
    match std::env::var("NUSA_PQ_SCHEME") {
        Ok(v) if PQ_SCHEMES.contains(&v.trim()) => v.trim().to_string(),
        _ => "ML-DSA-44".to_string(),
    }
}

/// Body of `GET /v1/crypto/schemes`: only implemented schemes are
/// listed as supported; the rest are explicitly not_implemented.
/// Batch 46: explorer live updates via long-poll.
/// `GET /events/poll?since=<height>&timeout_ms=<ms>` returns
/// as soon as the tip moves past `since`, or after the
/// (clamped) timeout with `changed:false`. Waiters are capped
/// so pollers cannot exhaust the connection pool; excess
/// requests get 503 and clients fall back to the existing
/// periodic refresh. Batch 61 added true websocket streaming
/// at `GET /events/ws` (see `handle_ws_upgrade` and
/// `crate::rpc::websocket`); this long-poll remains the
/// fallback when the upgrade is unavailable or rejected.
pub const MAX_EVENT_POLL_WAITERS: usize = 64;
static EVENT_POLL_WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct EventPollGuard;
impl EventPollGuard {
    fn acquire() -> Option<Self> {
        let prev = EVENT_POLL_WAITERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if prev >= MAX_EVENT_POLL_WAITERS {
            EVENT_POLL_WAITERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            None
        } else {
            Some(Self)
        }
    }
}
impl Drop for EventPollGuard {
    fn drop(&mut self) {
        EVENT_POLL_WAITERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Batch 61: `GET /events/ws` websocket upgrade, handled in
/// the hyper layer before the body-collect path (which would
/// never flush a stream). Gates, in order: upgrade headers
/// present (else 426 pointing at the long-poll), handshake
/// valid (400), API key when `RPC_API_KEY` is configured
/// (401; header or `?api_key=` — stricter than the public
/// long-poll GET because the connection is long-lived),
/// browser origin allowlist when configured (403), session
/// cap (503), and a global connection permit held for the
/// session's lifetime (503) so websockets count against
/// `max_connections` like every other connection. Only then
/// is the socket handed to `run_ws_session`.
#[allow(clippy::too_many_arguments)]
async fn handle_ws_upgrade(
    mut req: warp::http::Request<hyper::body::Incoming>,
    api_keys: RpcApiKeys,
    req_origin: Option<&str>,
    cors_origins: &[String],
    limiter: &Arc<crate::rpc::websocket::WsConnectionLimiter>,
    conn_semaphore: &Arc<tokio::sync::Semaphore>,
    tip_rx: tokio::sync::watch::Receiver<Option<crate::rpc::websocket::TipEvent>>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> warp::http::Response<http_body_util::Full<bytes::Bytes>> {
    use crate::rpc::websocket as ws;
    let json_err = |status: u16, msg: &str| {
        let mut resp = warp::http::Response::builder()
            .status(warp::http::StatusCode::from_u16(status).unwrap())
            .header("content-type", "application/json")
            .body(http_body_util::Full::new(bytes::Bytes::from(
                serde_json::json!({ "error": msg }).to_string(),
            )))
            .unwrap();
        attach_cors_headers(&mut resp, req_origin, cors_origins);
        resp
    };
    let headers: std::collections::HashMap<String, String> = req
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_lowercase(), v.to_string()))
        })
        .collect();
    if !ws::is_upgrade_request(&headers) {
        return json_err(
            426,
            "websocket upgrade required: GET /events/ws with Upgrade: websocket, or use GET /events/poll",
        );
    }
    let accept = match ws::validate_handshake(req.method().as_str(), &headers) {
        Ok(a) => a,
        Err((status, msg)) => return json_err(status, &msg),
    };
    let query = req.uri().query().unwrap_or("").to_string();
    let ws_key_ok = !api_keys.is_configured()
        || api_keys
            .internal
            .iter()
            .map(|k| Some(k.as_str()))
            .chain(api_keys.public.as_deref().into_iter().map(Some))
            .any(|expected| {
                ws::ws_authorized(
                    expected,
                    headers.get("x-api-key").map(|s| s.as_str()),
                    &query,
                )
            });
    if !ws_key_ok {
        return json_err(
            401,
            "unauthorized: websocket requires RPC_API_KEY via x-api-key header or api_key query",
        );
    }
    if !ws::ws_origin_allowed(req_origin, cors_origins) {
        return json_err(403, "origin not allowed for websocket");
    }
    let Some(ws_guard) = limiter.try_acquire() else {
        return json_err(503, "too many websocket sessions; retry with /events/poll");
    };
    let Ok(conn_permit) = conn_semaphore.clone().try_acquire_owned() else {
        return json_err(503, "too many connections; retry shortly");
    };
    let since = ws::query_param(&query, "since").and_then(|v| v.trim().parse::<u128>().ok());
    let upgrade = hyper::upgrade::on(&mut req);
    tokio::spawn(async move {
        let _ws_guard = ws_guard;
        let _conn_permit = conn_permit;
        match tokio::time::timeout(std::time::Duration::from_secs(10), upgrade).await {
            Ok(Ok(upgraded)) => {
                let io = hyper_util::rt::TokioIo::new(upgraded);
                let end =
                    ws::run_ws_session(io, tip_rx, shutdown_rx, ws::WsConfig::default(), since)
                        .await;
                if end != ws::WsSessionEnd::ClientClose {
                    eprintln!("🔌 /events/ws session ended: {:?}", end);
                }
            }
            Ok(Err(e)) => eprintln!("⚠️ /events/ws upgrade failed: {}", e),
            Err(_) => eprintln!("⚠️ /events/ws upgrade timed out"),
        }
    });
    let mut resp = warp::http::Response::builder()
        .status(warp::http::StatusCode::SWITCHING_PROTOCOLS)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-accept", accept)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    attach_cors_headers(&mut resp, req_origin, cors_origins);
    resp
}

/// Clamp a requested long-poll wait to [0, 25_000] ms
/// (default 20_000); invalid values keep the default.
/// Batch 47: generic env caps for RPC resource bounds.
/// Same pattern as batches 42-43: a typo'd env must not
/// silently disable a DoS bound (body size, connections,
/// compute concurrency, read timeouts, module wait).
fn resolve_capped_u64(raw: Option<&str>, default: u64, min: u64, cap: u64) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v >= min)
        .map(|v| v.min(cap))
        .unwrap_or(default)
}

fn resolve_capped_usize_env(raw: Option<&str>, default: usize, min: usize, cap: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v >= min)
        .map(|v| v.min(cap))
        .unwrap_or(default)
}

fn resolve_poll_timeout_ms(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(25_000))
        .unwrap_or(20_000)
}

/// Whether the tip has moved past what the client last saw.
/// No `since` = report current tip immediately (changed).
fn tip_changed(since: Option<u128>, tip_height: Option<u128>) -> bool {
    match (since, tip_height) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(s), Some(h)) => h > s,
    }
}

fn pq_schemes_body() -> serde_json::Value {
    json!({
        "default": default_pq_scheme(),
        "schemes": PQ_SCHEMES,
        "not_implemented": PQ_SCHEMES_NOT_IMPLEMENTED,
    })
}

/// Fail-closed API-key check for sensitive control/state endpoints
/// (`POST /v1/control/produce_block`, `GET /state/snapshot/export`).
/// Unlike the general POST gate (active only when `RPC_API_KEY` is
/// set, for local-dev ergonomics), these endpoints reject everyone
/// when no key is configured: producing blocks and exporting full
/// state must never be unauthenticated by default.
fn api_key_authorized(expected: &[String], provided: Option<&str>) -> bool {
    match provided {
        Some(provided) => expected
            .iter()
            .any(|expected| ct_eq(provided, expected.as_str())),
        None => false,
    }
}

/// Warp filter extracting whether the request's `x-api-key` header
/// satisfies [`api_key_authorized`]. Handlers check the bool first
/// and return [`unauthorized_reply`] when it is false.
fn require_api_key(
    internal_keys: Vec<String>,
) -> impl Filter<Extract = (bool,), Error = warp::Rejection> + Clone {
    warp::header::optional::<String>("x-api-key").map(move |provided: Option<String>| {
        api_key_authorized(&internal_keys, provided.as_deref())
    })
}

/// Internal-key-only read route; never allowed by the public proxy or the
/// scoped watchdog credential. The outer hyper layer supplies the normal
/// committed-state read guard before dispatching this GET.
fn rollup_audit_route(
    server: RpcServer,
) -> impl Filter<Extract = (warp::reply::Response,), Error = warp::Rejection> + Clone {
    warp::path!("state" / "rollup-replay" / "page")
        .and(warp::get())
        .and(require_api_key(server.api_keys.internal.clone()))
        .and(warp::query::<crate::rpc::rollups::RollupAuditQuery>())
        .and_then(move |authorized: bool, query| {
            let server = server.clone();
            async move {
                fn reply_error(status: u16, error: &str) -> warp::reply::Response {
                    let mut reply = warp::reply::with_status(
                        warp::reply::json(&json!({"error": error})),
                        warp::http::StatusCode::from_u16(status)
                            .unwrap_or(warp::http::StatusCode::INTERNAL_SERVER_ERROR),
                    )
                    .into_response();
                    reply.headers_mut().insert(
                        warp::http::header::CACHE_CONTROL,
                        warp::http::HeaderValue::from_static("no-store"),
                    );
                    reply
                }
                if !authorized {
                    return Ok::<_, warp::Rejection>(reply_error(401, "internal RPC key required"));
                }
                let Ok(slot) = server.rollup_audit_slots.clone().try_acquire_owned() else {
                    return Ok(reply_error(429, "audit page busy; retry"));
                };
                let tip = match server.state.try_latest_block().await {
                    Ok(Some(tip)) => tip,
                    _ => return Ok(reply_error(503, "committed tip unavailable")),
                };
                match server
                    .rollups
                    .audit_replay_page(query, tip.height, &tip.hash)
                {
                    Ok((status, bytes)) => {
                        // Retain the separate budget until the HTTP body
                        // allocation is dropped, including Bytes clones.
                        let bytes =
                            bytes::Bytes::from_owner(SnapshotExportBody { bytes, _slot: slot });
                        let mut reply = warp::reply::Response::new(bytes.into());
                        *reply.status_mut() = warp::http::StatusCode::from_u16(status)
                            .unwrap_or(warp::http::StatusCode::INTERNAL_SERVER_ERROR);
                        reply.headers_mut().insert(
                            warp::http::header::CONTENT_TYPE,
                            warp::http::HeaderValue::from_static("application/json"),
                        );
                        reply.headers_mut().insert(
                            warp::http::header::CACHE_CONTROL,
                            warp::http::HeaderValue::from_static("no-store"),
                        );
                        Ok(reply)
                    }
                    Err((status, error)) => Ok(reply_error(status, error)),
                }
            }
        })
}

/// 401 reply for endpoints gated by [`require_api_key`].
fn unauthorized_reply() -> warp::reply::WithStatus<warp::reply::Json> {
    warp::reply::with_status(
        warp::reply::json(&json!({
            "error": "unauthorized: this endpoint requires RPC_API_KEY via x-api-key header"
        })),
        warp::http::StatusCode::UNAUTHORIZED,
    )
}

// Sidecar metrics are optional, non-authoritative observations. Never let
// the sidecar's network or response delay/drop the local chain metrics.
const GO_METRICS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const MAX_GO_METRICS_BYTES: usize = 64 * 1024;

fn go_metrics_client() -> Option<Client> {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(GO_METRICS_TIMEOUT)
        .timeout(GO_METRICS_TIMEOUT)
        .build()
        .ok()
}

async fn append_go_metrics(base: String, client: Option<&Client>, go_event_url: &str) -> String {
    let Some(client) = client else {
        return base;
    };
    let go_event_url = go_event_url.trim();
    if go_event_url.is_empty()
        || go_event_url.eq_ignore_ascii_case("off")
        || go_event_url.eq_ignore_ascii_case("none")
    {
        return base;
    }
    let url = format!("{}/metrics", go_event_url.trim_end_matches('/'));
    let Ok(mut resp) = client
        .get(url)
        .header("Accept-Encoding", "identity")
        .send()
        .await
    else {
        return base;
    };
    if resp.status() != reqwest::StatusCode::OK
        || resp
            .content_length()
            .is_some_and(|n| n > MAX_GO_METRICS_BYTES as u64)
    {
        return base;
    }
    let mut bytes = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= MAX_GO_METRICS_BYTES - bytes.len() => {
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            _ => return base,
        }
    }
    let Ok(body) = String::from_utf8(bytes) else {
        return base;
    };
    if body.trim().is_empty() {
        return base;
    }
    format!("{}\n{}", base.trim_end(), body)
}

#[cfg(test)]
mod observer_metrics_transport_review_tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const BASE: &str = "# HELP nusa_block_height Current block height\n# TYPE nusa_block_height gauge\nnusa_block_height 42\nnusa_tx_total 12\n";
    const GOOD: &str = "# HELP nusa_go_tx_total Total tx events received by Go core\n# TYPE nusa_go_tx_total counter\nnusa_go_tx_total 5\n";

    async fn fixture(response: Vec<u8>, delay: Option<Duration>) -> String {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while buf.len() < 8192 {
                    match stream.read(&mut chunk).await {
                        Ok(n) if n != 0 => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        _ => return,
                    }
                }
                if let Some(delay) = delay {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    tokio::time::sleep(delay).await;
                    let _ = stream.write_all(b"x").await;
                } else {
                    let _ = stream.write_all(&response).await;
                }
            }
        });
        format!("http://{addr}")
    }

    fn response(status: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[tokio::test]
    async fn observer_metrics_review_accepts_valid_and_preserves_local_on_failure() {
        let client = go_metrics_client().unwrap();
        let good = fixture(response("200 OK", GOOD), None).await;
        let result = append_go_metrics(BASE.into(), Some(&client), &good).await;
        assert_eq!(result, format!("{}\n{}", BASE.trim_end(), GOOD));

        for disabled in ["", "off", "NONE", "  off  "] {
            assert_eq!(
                append_go_metrics(BASE.into(), Some(&client), disabled).await,
                BASE
            );
        }
        assert_eq!(append_go_metrics(BASE.into(), None, &good).await, BASE);

        let err = fixture(
            response("503 Service Unavailable", "not valid prometheus"),
            None,
        )
        .await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &err).await,
            BASE
        );
        let empty = fixture(response("200 OK", ""), None).await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &empty).await,
            BASE
        );
        let invalid = fixture(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n\xff".to_vec(),
            None,
        )
        .await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &invalid).await,
            BASE
        );

        let dst = fixture(response("200 OK", GOOD), None).await;
        let redir = fixture(format!("HTTP/1.1 302 Found\r\nLocation: {dst}/metrics\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(), None).await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &redir).await,
            BASE
        );
    }

    #[tokio::test]
    async fn observer_metrics_review_rejects_both_known_and_chunked_oversize() {
        let client = go_metrics_client().unwrap();
        let large = "x".repeat(MAX_GO_METRICS_BYTES + 1);
        let addr = fixture(response("200 OK", &large), None).await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &addr).await,
            BASE
        );
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n", large.len(), large);
        let addr = fixture(chunked.into_bytes(), None).await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &addr).await,
            BASE
        );
        let boundary = format!("{}{}", GOOD, " ".repeat(MAX_GO_METRICS_BYTES - GOOD.len()));
        let addr = fixture(response("200 OK", &boundary), None).await;
        assert_eq!(
            append_go_metrics(BASE.into(), Some(&client), &addr).await,
            format!("{}\n{}", BASE.trim_end(), boundary)
        );
    }

    #[tokio::test]
    async fn observer_metrics_review_stalled_body_does_not_hold_local_metrics() {
        let client = go_metrics_client().unwrap();
        let stall = fixture(Vec::new(), Some(Duration::from_secs(5))).await;
        let result = tokio::time::timeout(
            Duration::from_secs(4),
            append_go_metrics(BASE.into(), Some(&client), &stall),
        )
        .await
        .expect("sidecar's body must not outlive bounded request timeout");
        assert_eq!(result, BASE);
    }
}

#[cfg(test)]
mod phase6_shielded_tests {
    use super::*;
    use crate::rpc::privacy;

    #[tokio::test]
    async fn shielded_deposit_withdraw_moves_escrow() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool, producer);
        server.shielded.lock().await.set_experimental_zk(true);
        let denomination = server.shielded.lock().await.denomination();
        let from = "nusa1depositor";
        state
            .create_account(from.to_string(), denomination * 2)
            .await;
        let secret = privacy::derive_secret(b"server-test-secret");
        let commitment = privacy::algebraic_leaf(secret);
        let deposit_body = json!({
            "from": from,
            "commitment": commitment.to_string(),
            "hash_commitment": hex::encode(privacy::hash_commitment(secret, denomination)),
            "auth_pubkey": hex::encode(privacy::auth_pubkey(secret, denomination)),
        });
        // Deposit: debit from -> escrow, leaf appended.
        let resp = server.shielded_deposit(deposit_body.clone()).await;
        assert_eq!(resp["success"], true, "{:?}", resp);
        assert_eq!(resp["leaf_index"], 0);
        assert_eq!(state.get_balance(from).await, Some(denomination));
        assert_eq!(
            state.get_balance(SHIELDED_ESCROW_ACCOUNT).await,
            Some(denomination)
        );
        // Duplicate commitment: rejected and refunded (no strand).
        let resp = server.shielded_deposit(deposit_body.clone()).await;
        assert_eq!(resp["success"], false, "{:?}", resp);
        assert_eq!(state.get_balance(from).await, Some(denomination));
        assert_eq!(
            state.get_balance(SHIELDED_ESCROW_ACCOUNT).await,
            Some(denomination)
        );
        // Root/path/stats shapes.
        let root = server.shielded_root().await;
        assert_eq!(root["leaf_count"], 1);
        assert_eq!(root["denomination"], denomination.to_string());
        let (status, path) = server.shielded_path("0").await;
        assert_eq!(status, 200);
        assert_eq!(path["siblings"].as_array().unwrap().len(), 10);
        assert_eq!(path["root"], root["root"]);
        let (status, _) = server.shielded_path("5").await;
        assert_eq!(status, 404);
        // Withdraw with a locally-proven proof to a fresh recipient.
        let merkle_path = server.shielded.lock().await.merkle_path(0).unwrap();
        let proof =
            privacy::prove_withdraw(secret, &merkle_path, "nusa1recipient", denomination).unwrap();
        let resp = server
            .shielded_withdraw(json!({
                "version": 2,
                "root": proof.root.to_string(),
                "nullifier": proof.nullifier.to_string(),
                "recipient": "nusa1recipient",
                "leaf_index": proof.leaf_index,
                "auth_signature": hex::encode(proof.auth_signature),
                "program_id": proof.program_id,
                "proof_hex": format!("0x{}", hex::encode(&proof.proof_bytes)),
            }))
            .await;
        assert_eq!(resp["success"], true, "{:?}", resp);
        assert_eq!(
            state.get_balance("nusa1recipient").await,
            Some(denomination)
        );
        assert_eq!(state.get_balance(SHIELDED_ESCROW_ACCOUNT).await, Some(0));
        // Double-spend rejected; snapshot persists + restores.
        let resp = server
            .shielded_withdraw(json!({
                "root": proof.root.to_string(),
                "nullifier": proof.nullifier.to_string(),
                "recipient": "nusa1recipient",
                "leaf_index": proof.leaf_index,
                "auth_signature": hex::encode(proof.auth_signature),
                "proof_hex": format!("0x{}", hex::encode(&proof.proof_bytes)),
            }))
            .await;
        assert_eq!(resp["success"], false, "{:?}", resp);
        server.persist_module_states_inner().await.unwrap();
        let snap = crate::core::module_rows::load_module_snapshot(&state, "shielded")
            .await
            .unwrap()
            .unwrap();
        let mut restored = ShieldedPool::new(1);
        restored.restore(snap).unwrap();
        assert_eq!(restored.leaf_count(), 1);
        assert!(restored.is_nullifier_used(proof.nullifier));
        let stats = server.shielded_stats().await;
        assert_eq!(stats["used_nullifiers"], 1);
        assert_eq!(stats["escrow_balance"], "0");
    }
}

#[cfg(test)]
mod wave1_p0_regression_tests {
    use super::*;
    use http_body_util::Full;

    fn test_server() -> (Arc<WorldState>, RpcServer) {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool, producer);
        (state, server)
    }

    #[tokio::test]
    async fn c4_1_persist_and_compute_isolation() {
        // Read-only GETs, 404/401, JSON-RPC, and non-internal compute paths must NEVER persist.
        assert!(!should_persist_module_states(
            "GET", "/health", false, false, 200
        ));
        assert!(!should_persist_module_states(
            "GET",
            "/module/state-hash",
            false,
            false,
            200
        ));
        assert!(!should_persist_module_states(
            "POST", "/", false, false, 200
        ));
        assert!(!should_persist_module_states(
            "POST",
            "/zkvm/prove",
            false,
            false,
            200
        ));
        assert!(!should_persist_module_states(
            "POST",
            "/v1/wasm/execute",
            false,
            false,
            200
        ));
        assert!(!should_persist_module_states(
            "POST",
            "/token/create",
            false,
            false,
            401
        ));
        assert!(!should_persist_module_states(
            "POST",
            "/token/create",
            true,
            false,
            500
        ));

        // Successful internal dispatch or mining-mode replicated op DOES persist.
        assert!(should_persist_module_states(
            "POST",
            "/token/create",
            true,
            false,
            200
        ));
        assert!(should_persist_module_states(
            "POST",
            "/token/create",
            false,
            true,
            200
        ));

        // Compute endpoints must NOT take EXECUTION_LOCK.
        assert!(!needs_local_mutation_guard(
            "POST",
            "/zkvm/prove",
            false,
            false
        ));
        assert!(!needs_local_mutation_guard(
            "POST",
            "/zkvm/execute",
            false,
            false
        ));
        // Batch 16: wasm executes persist host storage, so they
        // take the guard; the read-only call does not.
        assert!(needs_local_mutation_guard(
            "POST",
            "/v1/wasm/execute",
            false,
            false
        ));
        // Batch 19: replicated wasm ops must not hold the
        // execution lock during consensus admission; mining
        // (single-node) mode still guards them.
        assert!(!needs_local_mutation_guard(
            "POST",
            "/wasm/execute",
            false,
            false
        ));
        assert!(!needs_local_mutation_guard(
            "POST",
            "/wasm/deploy",
            false,
            false
        ));
        assert!(needs_local_mutation_guard(
            "POST",
            "/wasm/execute",
            false,
            true
        ));
        assert!(needs_local_mutation_guard(
            "POST",
            "/wasm/deploy",
            false,
            true
        ));
        assert!(!needs_local_mutation_guard(
            "POST",
            "/wasm/call",
            false,
            false
        ));
        assert!(needs_local_mutation_guard(
            "POST",
            "/v1/wasm/deploy",
            false,
            false
        ));

        // Prove compute_semaphore + spawn_blocking can execute while execution_guard is held.
        let (_state, server) = test_server();
        let _exec_guard = crate::core::module_log::execution_guard().await;
        let _permit = server
            .compute_semaphore
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let err = tokio::task::spawn_blocking(move || {
            WasmVM::execute_code(&wasmtime::Engine::default(), "missing", b"", "run", vec![])
        })
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.contains("wasm"));
    }

    /// Batch 23: a deploy fee can only ever be charged to the
    /// verified signer — naming a victim as `deployer` (the old
    /// /v1/wasm/deploy drain) is rejected, as is a fee with no
    /// signer at all.
    #[test]
    fn local_contract_routes_fail_closed_by_default() {
        // Batch 29: only explicit opt-in values enable the
        // legacy local-only mutating routes.
        assert!(!local_contract_routes_allowed(None));
        assert!(!local_contract_routes_allowed(Some("")));
        assert!(!local_contract_routes_allowed(Some("0")));
        assert!(!local_contract_routes_allowed(Some("false")));
        assert!(!local_contract_routes_allowed(Some("anything")));
        assert!(local_contract_routes_allowed(Some("1")));
        assert!(local_contract_routes_allowed(Some("true")));
    }

    #[tokio::test]
    async fn chain_identity_read_scoped_and_matches_stored_genesis() {
        use http_body_util::BodyExt;
        use warp::Reply;
        let (state, mut server) = test_server();
        state.ensure_genesis_block().await.unwrap();
        server.api_keys =
            RpcApiKeys::from_parts(Some("fixture-internal"), None, Some("fixture-public"))
                .with_watchdog(Some("fixture-watchdog"));
        for key in [None, Some("fixture-public"), Some("wrong")] {
            assert_eq!(
                server
                    .chain_identity_reply(key)
                    .await
                    .into_response()
                    .status(),
                warp::http::StatusCode::UNAUTHORIZED
            );
        }
        for key in [Some("fixture-internal"), Some("fixture-watchdog")] {
            let reply = server.chain_identity_reply(key).await.into_response();
            assert_eq!(reply.status(), warp::http::StatusCode::OK);
            let data = reply.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(body["chain_id"], server.chain_id);
            assert_eq!(body["height"], 0);
            assert_eq!(
                body["genesis_hash"],
                state.try_get_block(0).await.unwrap().unwrap().hash
            );
        }
    }

    #[test]
    fn local_contract_route_gate_keeps_protected_modes_closed() {
        use warp::Reply;
        assert!(!has_configured_validators(None));
        assert!(!has_configured_validators(Some(" , , ")));
        assert!(has_configured_validators(Some(" , fixture , ")));
        for value in ["1", "true", "TRUE", "yes"] {
            assert!(local_contract_route_gate_with(Some(value), false, false, false).is_none());
            for (production, configured, active) in [
                (true, false, false),
                (false, true, false),
                (false, false, true),
                (true, true, true),
            ] {
                let reply =
                    local_contract_route_gate_with(Some(value), production, configured, active)
                        .unwrap();
                assert_eq!(reply.into_response().status(), warp::http::StatusCode::GONE);
            }
        }
    }

    #[test]
    fn batch23_deploy_payer_is_signer_victim_cannot_be_charged() {
        // Victim named, attacker signs: rejected.
        assert!(resolve_deploy_payer(Some("nusa1attacker"), Some("nusa1victim"), 100).is_err());
        // Victim named, nobody signs: rejected.
        assert!(resolve_deploy_payer(None, Some("nusa1victim"), 100).is_err());
        // Fee with no signer/deployer: rejected fail-closed.
        assert!(resolve_deploy_payer(None, None, 100).is_err());
        // Signer pays when deployer absent or equal to signer.
        assert_eq!(
            resolve_deploy_payer(Some("nusa1alice"), None, 100).unwrap(),
            Some("nusa1alice".to_string())
        );
        assert_eq!(
            resolve_deploy_payer(Some("nusa1alice"), Some("nusa1alice"), 100).unwrap(),
            Some("nusa1alice".to_string())
        );
        // No fee: no payer, but a mismatched deployer still fails.
        assert_eq!(
            resolve_deploy_payer(Some("nusa1alice"), None, 0).unwrap(),
            None
        );
        assert!(resolve_deploy_payer(Some("nusa1alice"), Some("nusa1victim"), 0).is_err());
    }

    #[tokio::test]
    async fn c4_2_limited_body_rejects_oversize_and_errors() {
        let timeout = std::time::Duration::from_secs(2);
        // Within limit -> Ok.
        let ok_body = Full::new(bytes::Bytes::from_static(b"{\"hello\":1}"));
        let bytes = read_limited_body(ok_body, Some("11"), 64, timeout)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), b"{\"hello\":1}");

        // Oversize Content-Length -> 413.
        let big_hdr = Full::new(bytes::Bytes::from_static(b"tiny"));
        let (code, _) = read_limited_body(big_hdr, Some("1000"), 64, timeout)
            .await
            .unwrap_err();
        assert_eq!(code, 413);

        // Oversize streaming body without Content-Length -> 413.
        let big_stream = Full::new(bytes::Bytes::from(vec![b'a'; 128]));
        let (code, _) = read_limited_body(big_stream, None, 64, timeout)
            .await
            .unwrap_err();
        assert_eq!(code, 413);
    }

    #[tokio::test]
    async fn c4_4_restore_from_snapshots_wipes_dirty_state_without_db_write() {
        let (state, server) = test_server();
        // Clean baseline persisted at boot.
        server.init_module_states_at_boot().await.unwrap();
        let baseline_token = crate::core::module_rows::load_module_snapshot(&state, "token")
            .await
            .unwrap()
            .unwrap();
        let baseline_lending = crate::core::module_rows::load_module_snapshot(&state, "lending")
            .await
            .unwrap()
            .unwrap();

        // Simulate dirty speculative in-memory mutations.
        server
            .token_registry
            .create_token(CreateTokenRequest {
                creator: Some("nusa1dirty".to_string()),
                name: "Dirty".to_string(),
                symbol: "DRT".to_string(),
                total_supply: 1_000,
                token_type: "ERC20".to_string(),
                decimals: None,
            })
            .await
            .unwrap();
        let k11 = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let op11 = crate::core::NusaTxV1::address_from_pubkey(&k11.verifying_key().to_bytes());
        let k12 = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
        let op12 = crate::core::NusaTxV1::address_from_pubkey(&k12.verifying_key().to_bytes());
        std::env::set_var("OPERATOR_ADDRESSES", format!("{},{}", op11, op12));
        server
            .lending
            .create_pool(LendingCreatePoolRequest {
                asset: "ZRAX".to_string(),
                collateral_factor: 0.75,
                operator: Some(op11),
            })
            .await
            .unwrap();

        // Rollback hook restores from pre-tx snapshots and must NOT write dirty state to DB.
        let pre_snapshots = vec![
            ("token".to_string(), baseline_token.clone()),
            ("lending".to_string(), baseline_lending.clone()),
        ];
        server
            .restore_module_states_from_snapshots(pre_snapshots)
            .await
            .unwrap();

        assert_eq!(server.token_registry.snapshot().await, baseline_token);
        assert_eq!(server.lending.snapshot().await, baseline_lending);
        assert_eq!(
            crate::core::module_rows::load_module_snapshot(&state, "token")
                .await
                .unwrap()
                .unwrap(),
            baseline_token
        );
        assert_eq!(
            crate::core::module_rows::load_module_snapshot(&state, "lending")
                .await
                .unwrap()
                .unwrap(),
            baseline_lending
        );

        // Corrupt snapshot must propagate Err (never silently swallowed).
        assert!(server
            .restore_module_states_from_snapshots(vec![("token".to_string(), json!({"v": 999}),)])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn empty_dex_pool_rejection_preserves_rows_and_boot_restore() {
        let (state, server) = test_server();
        server.init_module_states_at_boot().await.unwrap();
        let before = crate::core::module_rows::load_module_snapshot(&state, "dex")
            .await
            .unwrap()
            .unwrap();
        for (a, b) in [("", "UNKNOWN"), ("ZRAX", "0xTOKEN_")] {
            let error = server
                .dex
                .create_pool(CreatePoolRequest {
                    token_a: a.into(),
                    token_b: b.into(),
                })
                .await
                .unwrap_err();
            assert!(error.contains("Pool token must not be empty"), "{error}");
            assert_eq!(server.dex.snapshot().await, before);
            // Even a scheduled dirty-module persistence cannot install
            // the refused input into the stored module snapshot.
            server.mark_path_dirty("/dex/pool/create");
            server.persist_module_states_inner().await.unwrap();
            assert_eq!(
                crate::core::module_rows::load_module_snapshot(&state, "dex")
                    .await
                    .unwrap()
                    .unwrap(),
                before
            );
        }
        server
            .token_registry
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("fixture".into()),
                name: "Demo".into(),
                symbol: "DEMO".into(),
                total_supply: 1000,
                token_type: "ERC20".into(),
                decimals: None,
            })
            .await
            .unwrap();
        let valid = server
            .dex
            .create_pool(CreatePoolRequest {
                token_a: "ZRAX".into(),
                token_b: "DEMO".into(),
            })
            .await
            .unwrap();
        assert_eq!(valid["pool_id"], "ZRAX-DEMO");
        server.mark_path_dirty("/dex/pool/create");
        server.mark_module_dirty("token");
        server.persist_module_states_inner().await.unwrap();
        let expected = crate::core::module_rows::load_module_snapshot(&state, "dex")
            .await
            .unwrap()
            .unwrap();
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".into(),
            500,
            false,
        ));
        let restored = RpcServer::new_with_state(state.clone(), mempool, producer);
        restored.init_module_states_at_boot().await.unwrap();
        assert_eq!(restored.dex.snapshot().await, expected);
        assert_eq!(
            crate::core::module_rows::load_module_snapshot(&state, "dex")
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn dirty_module_tracking_persists_only_mutated_modules() {
        let (state, server) = test_server();
        assert_eq!(
            server.dirty_modules_snapshot().len(),
            ALL_PERSISTED_MODULES.len()
        );

        // Clear dirty flags and verify persist writes nothing.
        server.clear_dirty_modules();
        assert!(server.dirty_modules_snapshot().is_empty());
        server.persist_module_states_inner().await.unwrap();
        for m in ALL_PERSISTED_MODULES {
            assert!(
                crate::core::module_rows::load_module_snapshot(&state, m)
                    .await
                    .unwrap()
                    .is_none(),
                "clean module {} must not be persisted",
                m
            );
        }

        // Mutating /oracle/price marks and persists ONLY "oracle".
        server.mark_path_dirty("/oracle/price");
        assert_eq!(server.dirty_modules_snapshot(), vec!["oracle".to_string()]);
        server.persist_module_states_inner().await.unwrap();
        assert!(
            crate::core::module_rows::load_module_snapshot(&state, "oracle")
                .await
                .unwrap()
                .is_some()
        );
        for m in ALL_PERSISTED_MODULES.iter().filter(|&&m| m != "oracle") {
            assert!(
                crate::core::module_rows::load_module_snapshot(&state, m)
                    .await
                    .unwrap()
                    .is_none(),
                "unmutated module {} must not be persisted",
                m
            );
        }
        assert!(server.dirty_modules_snapshot().is_empty());

        // Mutating /dex/swap marks ONLY "dex" and "token".
        server.mark_path_dirty("/dex/swap");
        assert_eq!(
            server.dirty_modules_snapshot(),
            vec!["dex".to_string(), "token".to_string()]
        );
        server.persist_module_states_inner().await.unwrap();
        assert!(
            crate::core::module_rows::load_module_snapshot(&state, "dex")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            crate::core::module_rows::load_module_snapshot(&state, "token")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            crate::core::module_rows::load_module_snapshot(&state, "lending")
                .await
                .unwrap()
                .is_none()
        );
        assert!(server.dirty_modules_snapshot().is_empty());
    }

    #[test]
    fn committed_read_guard_exemptions_are_narrow() {
        assert!(json_rpc_needs_committed_guard("eth_getBalance"));
        assert!(json_rpc_needs_committed_guard("eth_sendRawTransaction"));
        assert!(json_rpc_needs_committed_guard("nusa_getTx"));
        for method in ["eth_sendRawTransaction", "nusa_sendRawTx", "nusa_sendTx"] {
            assert!(json_rpc_needs_committed_guard(method));
            assert!(json_rpc_is_tx_admission(method));
        }
        assert!(!json_rpc_is_tx_admission("eth_getBalance"));
        assert!(!json_rpc_is_tx_admission("eth_call"));
        assert!(!json_rpc_needs_committed_guard("nusa_faucet"));
        assert!(!json_rpc_needs_committed_guard("eth_chainId"));
        for path in [
            "/supply",
            "/explorer/address/a/history",
            "/module/op/x",
            "/v1/state/proof",
            "/state/rollup-replay/page",
        ] {
            assert!(needs_rest_committed_guard("GET", path, false), "{path}");
        }
        for path in [
            "/health",
            "/metrics",
            "/events/poll",
            "/events/ws",
            "/state/snapshot/export",
        ] {
            assert!(!needs_rest_committed_guard("GET", path, false), "{path}");
        }
        assert!(needs_rest_committed_guard("POST", "/wasm/call", false));
        assert!(!needs_rest_committed_guard("POST", "/token/create", true));
        assert!(!needs_rest_committed_guard("POST", "/token/create", false));
    }

    #[tokio::test]
    async fn json_rpc_reads_only_after_speculative_rollback() {
        let (state, server) = test_server();
        let address = NusaTxV1::address_from_pubkey(&[7u8; 32]);
        state.create_account(address.clone(), 100).await;
        let exec = local_mutation_guard().await;
        let tx = state.begin_ambient_tx_guard().await.unwrap();
        state.set_balance(&address, 999).await;
        let pending = server.handle_request(
            JsonRpcRequest {
                jsonrpc: "2.0".to_string(),
                method: "nusa_getBalance".to_string(),
                params: json!([address]),
                id: 1,
            },
            state.clone(),
        );
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), &mut pending)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        drop(exec);
        let response = tokio::time::timeout(std::time::Duration::from_secs(8), &mut pending)
            .await
            .unwrap();
        assert!(response.error.is_none());
        assert_eq!(response.result, json!("100"));
    }

    #[tokio::test]
    async fn snapshot_http_responses_retain_export_slots_through_body_collection() {
        use http_body_util::BodyExt;

        let (state, server) = test_server();
        state.create_account("0xSnapBudget".to_string(), 123).await;
        let first = server.export_state_snapshot_http_reply().await.unwrap();
        let second = server.export_state_snapshot_http_reply().await.unwrap();
        assert_eq!(server.local_snapshot_export_slots.available_permits(), 0);

        let err = server.export_state_snapshot_http_reply().await.unwrap_err();
        assert_eq!(err.0, warp::http::StatusCode::TOO_MANY_REQUESTS);

        // Mirror the real Hyper adapter's single-frame body collection.
        let body_bytes = first.into_body().collect().await.unwrap().to_bytes();
        let saved = Full::new(body_bytes);
        assert_eq!(server.local_snapshot_export_slots.available_permits(), 0);
        let bytes = saved.collect().await.unwrap().to_bytes();
        let snap: crate::core::state::ExportedStateSnapshot =
            serde_json::from_slice(&bytes).unwrap();
        assert!(snap.accounts.iter().any(|a| a.address == "0xSnapBudget"));
        let retained = bytes.clone();
        drop(bytes);
        assert_eq!(server.local_snapshot_export_slots.available_permits(), 0);
        drop(retained);
        assert_eq!(server.local_snapshot_export_slots.available_permits(), 1);

        let third = server.export_state_snapshot_http_reply().await.unwrap();
        drop((second, third));
        assert_eq!(
            server.local_snapshot_export_slots.available_permits(),
            crate::consensus::p2p::MAX_OUTBOUND_SNAPSHOT_TRANSFERS
        );
    }

    #[tokio::test]
    async fn state_snapshot_export_import_and_guard_regression() {
        assert!(!needs_local_mutation_guard(
            "POST",
            "/state/snapshot/import",
            false,
            false
        ));
        assert!(!needs_local_mutation_guard(
            "GET",
            "/state/snapshot/export",
            false,
            false
        ));

        let (src_state, src_server) = test_server();
        src_state
            .create_account("0xSnapUser".to_string(), 77_000)
            .await;
        src_server
            .token_registry
            .create_token(crate::rpc::token::CreateTokenRequest {
                creator: Some("0xSnapUser".to_string()),
                name: "Snap".to_string(),
                symbol: "SNP".to_string(),
                total_supply: 1_000_000,
                token_type: "ERC20".to_string(),
                decimals: Some(6),
            })
            .await
            .unwrap();
        src_server.mark_all_modules_dirty();
        src_server.persist_module_states_inner().await.unwrap();

        // Export must wait until the speculative state has rolled back,
        // rather than reporting an uncommitted value as a valid snapshot.
        let exec = local_mutation_guard().await;
        let tx = src_state.begin_ambient_tx_guard().await.unwrap();
        src_state.set_balance("0xSnapUser", 999_999).await;
        let exporting = src_server.export_state_snapshot_reply();
        tokio::pin!(exporting);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut exporting)
                .await
                .is_err()
        );
        tx.rollback().await.unwrap();
        drop(exec);
        let snap = tokio::time::timeout(std::time::Duration::from_secs(10), &mut exporting)
            .await
            .expect("snapshot export must resume after rollback")
            .unwrap();
        assert_eq!(
            snap.accounts
                .iter()
                .find(|a| a.address == "0xSnapUser")
                .map(|a| a.balance.as_str()),
            Some("77000")
        );

        let (dst_state, dst_server) = test_server();
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            dst_server.import_state_snapshot_reply(&snap),
        )
        .await
        .expect("local snapshot import must not deadlock")
        .unwrap();
        assert_eq!(reply["status"], "imported");
        assert_eq!(dst_state.get_balance("0xSnapUser").await, Some(77_000));
        assert!(dst_server
            .token_registry
            .snapshot()
            .await
            .to_string()
            .contains("\"SNP\""));

        // Tampered snapshot fails with BAD_REQUEST without mutating state.
        let mut tampered = snap.clone();
        tampered.module_state_hash_post = "0xbad".to_string();
        let err = dst_server
            .import_state_snapshot_reply(&tampered)
            .await
            .unwrap_err();
        assert_eq!(err.0, warp::http::StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
mod eth_wallet_tests {
    use super::*;
    use crate::core::nusa_tx::{VERSION_SECP256K1, WALLET_FIXED_FEE_NATIVE, WALLET_GAS_PRICE_WEI};
    use crate::core::TransactionExecutor;

    fn signed_raw(tx_type: u8, sequence: u64, amount_native: u128) -> (NusaTxV1, String) {
        let mut key = [0u8; 32];
        key[31] = 1;
        let signing_key = k256::ecdsa::SigningKey::from_slice(&key).unwrap();
        let mut tx = NusaTxV1 {
            version: VERSION_SECP256K1,
            from: String::new(),
            to: NusaTxV1::eth_address_to_bech32("0x3535353535353535353535353535353535353535")
                .unwrap(),
            amount: amount_native,
            fee: WALLET_FIXED_FEE_NATIVE,
            sequence,
            memo: Vec::new(),
            chain_id: MAINNET_CHAIN_ID,
            pubkey: [0u8; 32],
            signature: [0u8; 64],
            pq_pubkey: None,
            pq_signature: None,
            eth_tx_type: Some(tx_type),
            eth_gas_limit: Some(21_000),
            eth_gas_price: if tx_type == 0 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            eth_max_priority_fee_per_gas: if tx_type == 2 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            eth_max_fee_per_gas: if tx_type == 2 {
                Some(WALLET_GAS_PRICE_WEI)
            } else {
                None
            },
            secp256k1_signature: None,
            eth_data: Vec::new(),
            eth_create: false,
            eth_access_list: Vec::new(),
            hash: String::new(),
        };
        let signing_hash = tx.eth_signing_hash().unwrap();
        let (sig, recovery_id) = signing_key.sign_prehash_recoverable(&signing_hash);
        let mut signature = [0u8; 65];
        signature[..64].copy_from_slice(&sig.to_bytes());
        signature[64] = recovery_id.to_byte();
        tx.secp256k1_signature = Some(signature);
        tx.from = tx.expected_from().unwrap();
        tx.hash = tx.calculate_hash();
        let raw = format!("0x{}", hex::encode(tx.eth_signed_payload().unwrap()));
        (tx, raw)
    }

    async fn rpc(
        server: &RpcServer,
        state: &Arc<WorldState>,
        method: &str,
        params: serde_json::Value,
    ) -> JsonRpcResponse {
        server
            .handle_request(
                JsonRpcRequest {
                    jsonrpc: "2.0".to_string(),
                    method: method.to_string(),
                    params,
                    id: 1,
                },
                state.clone(),
            )
            .await
    }

    #[tokio::test]
    async fn rpc_pq_verification_precedes_guard_but_admission_uses_committed_nonce() {
        use crate::core::nusa_tx::sign_nusa_tx_pq;
        use std::time::Duration;

        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool.clone(), producer);
        let (pk, sk) = zrax_pq_signatures::ml_dsa_44::keypair().unwrap();
        let tx = sign_nusa_tx_pq(
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
            &pk,
            &sk,
            NusaTxV1::address_from_pubkey(&[8; 32]),
            10,
            1,
            0,
            Vec::new(),
            MAINNET_CHAIN_ID,
        )
        .unwrap();
        state.create_account(tx.from.clone(), 100).await;
        let raw = format!("0x{}", hex::encode(tx.encode_signed()));
        let mut changed = tx.clone();
        changed.pq_signature.as_mut().unwrap()[0] ^= 1;
        let bad_raw = format!("0x{}", hex::encode(changed.encode_signed()));

        // Simulate the guard being held by block execution. An invalid
        // signature should be rejected without waiting for chain state.
        let guard = local_mutation_guard().await;
        let invalid = tokio::time::timeout(
            Duration::from_secs(10),
            rpc(&server, &state, "nusa_sendRawTx", json!([bad_raw])),
        )
        .await
        .unwrap();
        assert_eq!(
            invalid.error.unwrap()["message"],
            json!("Invalid PQ signature")
        );

        // A cryptographically valid request must wait for the state guard.
        // Advance the nonce under the guard to model a committed block before
        // allowing admission; the verified token must not bypass nonce checks.
        let pending = rpc(&server, &state, "nusa_sendRawTx", json!([raw.clone()]));
        tokio::pin!(pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut pending)
                .await
                .is_err()
        );
        assert_eq!(mempool.size().await, 0);
        state.set_sequence(&tx.from, 1).await;
        drop(guard);
        let rejected = tokio::time::timeout(Duration::from_secs(10), &mut pending)
            .await
            .unwrap();
        assert_eq!(
            rejected.error.unwrap()["message"],
            json!("Invalid sequence: expected 1, got 0")
        );
        assert_eq!(mempool.size().await, 0);

        // Successful admission and duplicate race still use the exact
        // signed object and the same write-side deduplication.
        {
            let _guard = local_mutation_guard().await;
            state.set_sequence(&tx.from, 0).await;
        }
        let (a, b) = tokio::join!(
            rpc(&server, &state, "nusa_sendRawTx", json!([raw.clone()])),
            rpc(&server, &state, "nusa_sendRawTx", json!([raw])),
        );
        let responses = [a, b];
        assert_eq!(responses.iter().filter(|r| r.error.is_none()).count(), 1);
        assert_eq!(responses.iter().filter(|r| r.error.is_some()).count(), 1);
        assert_eq!(mempool.size().await, 1);
        let admitted = mempool.get_transactions(1).await.pop().unwrap();
        assert_eq!(admitted.encode_signed(), tx.encode_signed());
        assert_eq!(admitted.hash, tx.hash);
    }

    #[tokio::test]
    async fn trusted_structured_native_v4_matches_raw_and_rejects_downgrades() {
        use crate::core::nusa_tx::sign_nusa_tx_pq;
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let mut server = RpcServer::new_with_state(state.clone(), mempool.clone(), producer);
        let pq = zrax_pq_signatures::ml_dsa_44::SecretKey::from_bytes(&[37; 32]).unwrap();
        let tx = sign_nusa_tx_pq(
            &ed25519_dalek::SigningKey::from_bytes(&[13; 32]),
            &pq.public_key(),
            &pq,
            NusaTxV1::address_from_pubkey(&[14; 32]),
            10,
            1,
            0,
            b"hybrid".to_vec(),
            MAINNET_CHAIN_ID,
        )
        .unwrap();
        state.create_account(tx.from.clone(), 100).await;
        let params = json!({
            "from": tx.from,
            "to": tx.to,
            "version": VERSION_PQ,
            "amount": tx.amount.to_string(),
            "fee": tx.fee.to_string(),
            "sequence": tx.sequence.to_string(),
            "chain_id": tx.chain_id.to_string(),
            "memo": hex::encode(&tx.memo),
            "pubkey": hex::encode(tx.pubkey),
            "signature": hex::encode(tx.signature),
            "pq_pubkey": hex::encode(tx.pq_pubkey.as_ref().unwrap()),
            "pq_signature": hex::encode(tx.pq_signature.as_ref().unwrap()),
        });
        server.trusted_rpc = false;
        let denied = rpc(&server, &state, "nusa_sendTx", json!([params.clone()])).await;
        assert!(denied.error.unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("disabled"));
        server.trusted_rpc = true;

        let mut invalid = Vec::new();
        for (field, replacement) in [
            ("version", json!(1)),
            ("version", json!(2)),
            ("version", json!(null)),
            ("chain_id", json!(MAINNET_CHAIN_ID + 1)),
            ("pq_pubkey", json!("00")),
            ("pq_signature", json!("00")),
            ("memo", json!(hex::encode(vec![0u8; u16::MAX as usize + 1]))),
            ("to", json!(tx.to.to_uppercase())),
        ] {
            let mut bad = params.clone();
            bad[field] = replacement;
            invalid.push(bad);
        }
        let mut missing = params.clone();
        missing.as_object_mut().unwrap().remove("pq_signature");
        invalid.push(missing);
        let mut changed = tx.pq_signature.clone().unwrap();
        changed[0] ^= 1;
        let mut tampered = params.clone();
        tampered["pq_signature"] = json!(hex::encode(changed));
        invalid.push(tampered);
        for bad in invalid {
            let rejected = rpc(&server, &state, "nusa_sendTx", json!([bad])).await;
            assert!(rejected.error.is_some(), "bad structured payload admitted");
            assert_eq!(mempool.size().await, 0);
        }

        let structured = rpc(&server, &state, "nusa_sendTx", json!([params.clone()])).await;
        assert!(structured.error.is_none(), "{:?}", structured.error);
        assert_eq!(structured.result, json!(tx.hash));
        let duplicate = rpc(&server, &state, "nusa_sendTx", json!([params])).await;
        assert!(duplicate.error.is_some());
        let admitted = mempool.get_transactions(1).await.pop().unwrap();
        assert_eq!(admitted.encode_signed(), tx.encode_signed());
        let raw = format!("0x{}", hex::encode(tx.encode_signed()));
        let raw_response = rpc(&server, &state, "nusa_sendRawTx", json!([raw])).await;
        assert!(raw_response.error.is_none(), "{:?}", raw_response.error);
        assert_eq!(raw_response.result, structured.result);
        assert_eq!(
            mempool.get_transactions(1).await[0].encode_signed(),
            tx.encode_signed()
        );
    }

    /// Batch 73: full wallet flow — deploy via
    /// eth_sendRawTransaction, execute, eth_getCode /
    /// eth_call / eth_estimateGas / receipt with
    /// contractAddress + logs / eth_getLogs.
    #[tokio::test]
    async fn batch73_eth_deploy_call_end_to_end() {
        use crate::core::evm_state::{deploy_initcode, signed_evm_tx};
        use crate::vm::evm::U256;
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool.clone(), producer);
        let sender_eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let sender = NusaTxV1::eth_address_to_bech32(sender_eth).unwrap();
        state
            .create_account(sender.clone(), 5_000_000_000_000)
            .await;

        // Runtime: store calldata at slot 0, LOG1, return it.
        let runtime = [
            0x60, 0, 0x35, 0x60, 0, 0x55, 0x60, 0, 0x54, 0x60, 0, 0x52, 0x60, 0xaa, 0x60, 32, 0x60,
            0, 0xa1, 0x60, 32, 0x60, 0, 0xf3,
        ];
        let initcode = deploy_initcode(&runtime);
        // Estimate deployment gas first (no `to`).
        let resp = rpc(
            &server,
            &state,
            "eth_estimateGas",
            json!([{"from": sender_eth, "data": format!("0x{}", hex::encode(&initcode))}]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);

        let deploy = signed_evm_tx(0, true, [0u8; 20], 0, initcode);
        let raw = format!("0x{}", hex::encode(deploy.eth_signed_payload().unwrap()));
        let resp = rpc(&server, &state, "eth_sendRawTransaction", json!([raw])).await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, json!(deploy.hash));

        let pending = mempool.get_transactions(10).await;
        assert_eq!(pending.len(), 1);
        let executor = crate::core::TransactionExecutor::new(state.clone());
        let receipt = executor.execute(&pending[0], 1).await;
        assert!(receipt.status, "{:?}", receipt.error);
        let genesis = state.latest_block().await.unwrap();
        state
            .insert_block(1, "0xblock1", &genesis.hash, 1_700_000_000, 1)
            .await
            .unwrap();
        state
            .insert_transactions(1, &pending, &[receipt])
            .await
            .unwrap();

        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([deploy.hash.clone()]),
        )
        .await;
        assert_eq!(resp.result["status"], json!("0x1"));
        assert_eq!(resp.result["to"], serde_json::Value::Null);
        let contract = resp.result["contractAddress"].as_str().unwrap().to_string();
        assert!(contract.starts_with("0x") && contract.len() == 42);

        let resp = rpc(&server, &state, "eth_getCode", json!([contract, "latest"])).await;
        assert_eq!(resp.result, json!(format!("0x{}", hex::encode(runtime))));

        // Call storing 42, then read back via eth_call + storage.
        let contract_bytes = NusaTxV1::eth_address_to_account_bytes(&contract).unwrap();
        let call = signed_evm_tx(
            1,
            false,
            contract_bytes,
            0,
            U256::from_u64(42).to_be_bytes().to_vec(),
        );
        let raw = format!("0x{}", hex::encode(call.eth_signed_payload().unwrap()));
        let resp = rpc(&server, &state, "eth_sendRawTransaction", json!([raw])).await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        let pending = mempool.get_transactions(10).await;
        let receipt = executor
            .execute_at_timestamp(&pending[0], 2, 1_700_000_012)
            .await;
        assert!(receipt.status, "{:?}", receipt.error);
        state
            .insert_block(2, "0xblock2", "0xblock1", 1_700_000_012, 1)
            .await
            .unwrap();
        state
            .insert_transactions(2, &pending, &[receipt])
            .await
            .unwrap();

        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([call.hash.clone()]),
        )
        .await;
        assert_eq!(resp.result["status"], json!("0x1"));
        assert_eq!(resp.result["logs"].as_array().unwrap().len(), 1);
        assert_eq!(resp.result["logs"][0]["address"], json!(contract));

        let resp = rpc(
            &server,
            &state,
            "eth_getStorageAt",
            json!([contract, "0x0", "latest"]),
        )
        .await;
        assert_eq!(
            resp.result,
            json!(format!(
                "0x{}",
                hex::encode(U256::from_u64(42).to_be_bytes())
            ))
        );

        let resp = rpc(
            &server,
            &state,
            "eth_call",
            json!([{"to": contract, "data": format!("0x{}", hex::encode(U256::from_u64(7).to_be_bytes()))}, "latest"]),
        )
        .await;
        assert_eq!(
            resp.result,
            json!(format!(
                "0x{}",
                hex::encode(U256::from_u64(7).to_be_bytes())
            ))
        );

        // Batch 77: eth_createAccessList traces the same call.
        let resp = rpc(
            &server,
            &state,
            "eth_createAccessList",
            json!([{"from": sender_eth, "to": contract, "data": format!("0x{}", hex::encode(U256::from_u64(7).to_be_bytes()))}, "latest"]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(
            resp.result["accessList"],
            json!([{
                "address": contract,
                "storageKeys": [format!("0x{}", "00".repeat(32))],
            }])
        );
        assert!(resp.result["gasUsed"].as_str().unwrap().starts_with("0x"));
        assert!(resp.result.get("error").is_none());

        let resp = rpc(
            &server,
            &state,
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": "latest", "address": contract}]),
        )
        .await;
        assert_eq!(resp.result.as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn eth_block_reports_actual_cumulative_gas_in_payload_order() {
        use crate::core::evm_state::{deploy_initcode, signed_evm_tx};
        use crate::core::{sign_nusa_tx, TransactionExecutor};
        use crate::vm::evm::create_address;
        use ed25519_dalek::SigningKey;

        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool, producer);
        let deploy = signed_evm_tx(
            0,
            true,
            [0; 20],
            0,
            deploy_initcode(&[0x60, 0, 0x60, 0, 0xfd]),
        );
        let sender = NusaTxV1::address_to_bytes(&deploy.from).unwrap();
        let call = signed_evm_tx(1, false, create_address(&sender, 0), 0, vec![1]);
        let native_key = SigningKey::from_bytes(&[17; 32]);
        let native = sign_nusa_tx(
            &native_key,
            NusaTxV1::address_from_account_bytes(&[19; 20]),
            1,
            1,
            0,
            Vec::new(),
            MAINNET_CHAIN_ID,
        );
        state.create_account(deploy.from.clone(), 10_000_000).await;
        state.create_account(native.from.clone(), 10_000).await;
        let txs = vec![deploy.clone(), native.clone(), call.clone()];
        let executor = TransactionExecutor::new(state.clone());
        let mut receipts = Vec::new();
        for tx in &txs {
            receipts.push(executor.execute_at_timestamp(tx, 1, 1_700_000_000).await);
        }
        assert!(receipts[0].status && receipts[1].status && !receipts[2].status);
        let genesis = state.latest_block().await.unwrap();
        state
            .insert_block(1, "0xgasblock", &genesis.hash, 1_700_000_000, 3)
            .await
            .unwrap();
        state.insert_transactions(1, &txs, &receipts).await.unwrap();
        let payload = crate::consensus::BlockPayload {
            height: 1,
            hash: "0xgasblock".to_string(),
            prev_hash: genesis.hash,
            timestamp: 1_700_000_000,
            proposer: "test".to_string(),
            block_proposer: None,
            round: 0,
            txs: txs
                .iter()
                .map(|tx| format!("0x{}", hex::encode(tx.encode_signed())))
                .collect(),
            precommits: Vec::new(),
            module_ops: Vec::new(),
            module_state_hash_prev: String::new(),
            module_state_hash: String::new(),
            module_state_hash_post: String::new(),
            last_commit_signers: Vec::new(),
            last_commit_votes: Vec::new(),
        };
        state
            .save_block_payload(1, &serde_json::to_value(payload).unwrap())
            .await
            .unwrap();
        let deploy_gas = crate::core::evm_state::evm_get_receipt(&state, &deploy.hash)
            .await
            .unwrap()
            .unwrap()
            .gas_used as u128;
        let call_gas = crate::core::evm_state::evm_get_receipt(&state, &call.hash)
            .await
            .unwrap()
            .unwrap()
            .gas_used as u128;
        let block = rpc(
            &server,
            &state,
            "eth_getBlockByNumber",
            json!(["0x1", false]),
        )
        .await;
        assert!(block.error.is_none(), "{:?}", block.error);
        assert_eq!(
            block.result["transactions"],
            json!([deploy.hash, native.hash, call.hash])
        );
        assert_eq!(
            block.result["gasUsed"],
            json!(hex_quantity(deploy_gas + call_gas))
        );
        let native_receipt = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([native.hash]),
        )
        .await;
        assert_eq!(native_receipt.result["gasUsed"], json!("0x0"));
        assert_eq!(
            native_receipt.result["cumulativeGasUsed"],
            json!(hex_quantity(deploy_gas))
        );
        let reverted = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([call.hash]),
        )
        .await;
        assert_eq!(reverted.result["status"], json!("0x0"));
        assert_eq!(reverted.result["transactionIndex"], json!("0x2"));
        assert_eq!(
            reverted.result["cumulativeGasUsed"],
            json!(hex_quantity(deploy_gas + call_gas))
        );

        // Simulate normal pruning of the first EVM receipt: no fabricated
        // gas for the block or later cumulative values.
        use crate::core::evm_state::{evm_receipt_row_key, EVM_RECEIPT_ORDER_KEY};
        state
            .apply_module_state_delta(
                &[(
                    EVM_RECEIPT_ORDER_KEY.into(),
                    json!({"version": 3, "order": [call.hash]}),
                )],
                &[evm_receipt_row_key(&deploy.hash)],
            )
            .await
            .unwrap();
        let block = rpc(
            &server,
            &state,
            "eth_getBlockByNumber",
            json!(["0x1", false]),
        )
        .await;
        assert!(block.error.is_none(), "{:?}", block.error);
        assert!(block.result["gasUsed"].is_null());
        let reverted = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([call.hash]),
        )
        .await;
        assert_eq!(reverted.result["gasUsed"], json!(hex_quantity(call_gas)));
        assert!(reverted.result["cumulativeGasUsed"].is_null());
    }

    #[tokio::test]
    async fn eth_adapter_end_to_end_local() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool.clone(), producer);
        let sender_eth = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let sender = NusaTxV1::eth_address_to_bech32(sender_eth).unwrap();
        // 2 ZRAX in native base units.
        state
            .create_account(sender.clone(), 2_000_000_000_000)
            .await;

        let resp = rpc(&server, &state, "eth_chainId", json!([])).await;
        assert_eq!(resp.result, json!("0x4e488a84"));
        let resp = rpc(&server, &state, "net_version", json!([])).await;
        assert_eq!(resp.result, json!("1313376900"));
        // Balance displays as 2 * 10^18 wei.
        let resp = rpc(
            &server,
            &state,
            "eth_getBalance",
            json!([sender_eth, "latest"]),
        )
        .await;
        assert_eq!(
            resp.result,
            json!(format!("0x{:x}", 2_000_000_000_000_000_000u128))
        );
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionCount",
            json!([sender_eth, "latest"]),
        )
        .await;
        assert_eq!(resp.result, json!("0x0"));
        let resp = rpc(&server, &state, "eth_gasPrice", json!([])).await;
        assert_eq!(resp.result, json!(format!("0x{:x}", WALLET_GAS_PRICE_WEI)));
        let resp = rpc(
            &server,
            &state,
            "eth_estimateGas",
            json!([{"to": sender_eth, "value": "0x0"}]),
        )
        .await;
        assert_eq!(resp.result, json!("0x5208"));
        // eth_call to an EOA succeeds with empty returndata.
        let resp = rpc(
            &server,
            &state,
            "eth_call",
            json!([{"to": sender_eth, "data": "0x1234"}, "latest"]),
        )
        .await;
        assert_eq!(resp.result, json!("0x"));

        // Send 0.5 ZRAX via EIP-1559 raw tx.
        let (tx, raw) = signed_raw(2, 0, 500_000_000_000);
        let resp = rpc(
            &server,
            &state,
            "eth_sendRawTransaction",
            json!([raw.clone()]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, json!(tx.hash));
        // Replay of the same raw tx is rejected (mempool dedupe).
        let resp = rpc(&server, &state, "eth_sendRawTransaction", json!([raw])).await;
        assert!(resp.error.is_some());
        // Pending nonce and pending tx lookup.
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionCount",
            json!([sender_eth, "pending"]),
        )
        .await;
        assert_eq!(resp.result, json!("0x1"));
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionByHash",
            json!([tx.hash.clone()]),
        )
        .await;
        assert_eq!(resp.result["from"], json!(sender_eth));
        assert_eq!(resp.result["blockNumber"], serde_json::Value::Null);
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([tx.hash.clone()]),
        )
        .await;
        assert_eq!(resp.result, serde_json::Value::Null);

        // Execute through the existing executor and record the block.
        let pending = mempool.get_transactions(10).await;
        assert_eq!(pending.len(), 1);
        let executor = TransactionExecutor::new(state.clone());
        let receipt = executor.execute(&pending[0], 1).await;
        assert!(receipt.status, "{:?}", receipt.error);
        let genesis = state.latest_block().await.unwrap();
        state
            .insert_block(1, "0xblock1", &genesis.hash, 1_700_000_000, 1)
            .await
            .unwrap();
        state
            .insert_transactions(1, &pending, &[receipt])
            .await
            .unwrap();

        // Balances moved by amount + fixed fee; recipient credited.
        assert_eq!(
            state.get_balance(&sender).await,
            Some(2_000_000_000_000 - 500_000_000_000 - WALLET_FIXED_FEE_NATIVE)
        );
        assert_eq!(state.get_balance(&tx.to).await, Some(500_000_000_000));
        assert_eq!(state.get_sequence(&sender).await, Some(1));

        // Receipt and block lookups now resolve.
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionReceipt",
            json!([tx.hash.clone()]),
        )
        .await;
        assert_eq!(resp.result["status"], json!("0x1"));
        assert_eq!(resp.result["blockNumber"], json!("0x1"));
        assert_eq!(resp.result["blockHash"], json!("0xblock1"));
        let resp = rpc(
            &server,
            &state,
            "eth_getBlockByNumber",
            json!(["0x1", false]),
        )
        .await;
        assert_eq!(resp.result["transactions"], json!([tx.hash.clone()]));
        let resp = rpc(
            &server,
            &state,
            "eth_getBlockByHash",
            json!(["0xblock1", true]),
        )
        .await;
        assert_eq!(
            resp.result["transactions"][0]["hash"],
            json!(tx.hash.clone())
        );
        let resp = rpc(&server, &state, "eth_blockNumber", json!([])).await;
        assert_eq!(resp.result, json!("0x1"));

        // Sequence replay after execution is rejected.
        let (_tx2, raw2) = signed_raw(0, 0, 1_000_000);
        let resp = rpc(&server, &state, "eth_sendRawTransaction", json!([raw2])).await;
        assert!(resp.error.unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("Invalid sequence"));
    }
}

#[cfg(test)]
mod wave1_surface_tests {
    use super::*;

    #[tokio::test]
    async fn rollup_audit_route_requires_internal_key_and_caps_inflight_pages() {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let mut server = RpcServer::new_with_state(state, mempool, producer);
        let rid = server
            .rollups
            .deploy_rollup(
                "fixture".into(),
                crate::rpc::rollups::RollupType::Optimistic,
                "seq".into(),
            )
            .unwrap();
        let path = format!("/state/rollup-replay/page?rollup_id={rid}&batch_id=1");
        server.api_keys = RpcApiKeys::default();
        let unset = rollup_audit_route(server.clone());
        let response = warp::test::request()
            .method("GET")
            .path(&path)
            .header("x-api-key", "internal")
            .reply(&unset)
            .await;
        assert_eq!(response.status().as_u16(), 401);

        server.api_keys = RpcApiKeys::from_parts(Some("internal"), None, Some("public"))
            .with_watchdog(Some("watchdog"));
        let route = rollup_audit_route(server.clone());
        for key in ["public", "watchdog", "wrong"] {
            let response = warp::test::request()
                .method("GET")
                .path(&path)
                .header("x-api-key", key)
                .reply(&route)
                .await;
            assert_eq!(response.status().as_u16(), 401);
        }
        let response = warp::test::request()
            .method("GET")
            .path(&path)
            .reply(&route)
            .await;
        assert_eq!(response.status().as_u16(), 401);
        let response = warp::test::request()
            .method("GET")
            .path(&path)
            .header("x-api-key", "internal")
            .reply(&route)
            .await;
        assert_eq!(response.status().as_u16(), 404);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["coverage"], "not_retained");
        drop(response);
        let _slots = server
            .rollup_audit_slots
            .clone()
            .try_acquire_many_owned(2)
            .unwrap();
        let response = warp::test::request()
            .method("GET")
            .path(&path)
            .header("x-api-key", "internal")
            .reply(&route)
            .await;
        assert_eq!(response.status().as_u16(), 429);
    }

    /// Fail-closed API-key gate used by POST /v1/control/produce_block
    /// and GET /state/snapshot/export: no configured key rejects
    /// everyone (even with a header), wrong/missing key rejects, only
    /// the exact configured key passes.
    #[test]
    fn api_key_gate_is_fail_closed() {
        let keys = vec!["s3cret".to_string(), "explorer-key".to_string()];
        assert!(!api_key_authorized(&[], None));
        assert!(!api_key_authorized(&[], Some("anything")));
        assert!(!api_key_authorized(&keys, None));
        assert!(!api_key_authorized(&keys, Some("wrong")));
        assert!(!api_key_authorized(&keys, Some("s3cret2")));
        assert!(api_key_authorized(&keys, Some("s3cret")));
        assert!(api_key_authorized(&keys, Some("explorer-key")));
    }

    /// Batch 85: per-service internal keys all pass the general
    /// gate; the distinct public-proxy key passes general POSTs
    /// but never the internal/operator scope, and a public key
    /// duplicating an internal key is dropped.
    #[test]
    fn rpc_api_keys_scopes_are_separate() {
        let keys = RpcApiKeys::from_parts(
            Some("operator-key"),
            Some("explorer-key, l3-key,,explorer-key"),
            Some("public-key"),
        );
        assert_eq!(keys.internal.len(), 3);
        assert!(keys.accepts_general(Some("explorer-key")));
        assert!(keys.accepts_general(Some("l3-key")));
        assert!(keys.accepts_general(Some("public-key")));
        assert!(keys.accepts_internal(Some("operator-key")));
        assert!(!keys.accepts_internal(Some("public-key")));
        assert!(!keys.accepts_general(Some("wrong")));
        let dup = RpcApiKeys::from_parts(Some("same"), None, Some("same"));
        assert!(dup.public.is_none());
        assert!(dup.accepts_internal(Some("same")));
    }

    #[test]
    fn watchdog_rpc_key_has_narrow_post_scope_even_if_duplicated() {
        let keys = RpcApiKeys::from_parts(
            Some("operator-key"),
            Some("explorer-key,watchdog-key"),
            Some("public-key"),
        )
        .with_watchdog(Some("watchdog-key"));
        assert!(keys.is_configured());
        assert!(keys.is_watchdog(Some("watchdog-key")));
        assert!(!keys.accepts_internal(Some("watchdog-key")));
        assert!(!keys.accepts_general(Some("watchdog-key")));
        assert!(keys.accepts_post("/rollups/proof/fraud", Some("watchdog-key")));
        for path in [
            "/",
            "/upgrade/execute",
            "/state/snapshot/import",
            "/v1/control/produce_block",
            "/token/transfer",
            "/rollups/proof/fraud/extra",
        ] {
            assert!(!keys.accepts_post(path, Some("watchdog-key")));
        }
        assert!(keys.accepts_post("/v1/control/produce_block", Some("operator-key")));
        assert!(keys.accepts_general(Some("public-key")));
        assert!(RpcApiKeys::watchdog_route_allowed("GET", "/rollups"));
        assert!(RpcApiKeys::watchdog_route_allowed(
            "GET",
            "/v1/chain/identity"
        ));
        assert!(!RpcApiKeys::watchdog_route_allowed(
            "POST",
            "/v1/chain/identity"
        ));
        assert!(RpcApiKeys::watchdog_route_allowed(
            "GET",
            "/rollups/rollup_1/batch/1"
        ));
        assert!(RpcApiKeys::watchdog_route_allowed(
            "GET",
            "/module/op/example"
        ));
        assert!(!RpcApiKeys::watchdog_route_allowed(
            "GET",
            "/state/snapshot/export"
        ));
        assert!(!RpcApiKeys::watchdog_route_allowed("GET", "/events/ws"));
        assert!(!RpcApiKeys::watchdog_route_allowed(
            "GET",
            "/state/rollup-replay/page"
        ));
        let duplicated =
            RpcApiKeys::from_parts(Some("same"), None, Some("same")).with_watchdog(Some("same"));
        assert!(!duplicated.accepts_internal(Some("same")));
        assert!(!duplicated.accepts_general(Some("same")));
        assert!(duplicated.accepts_post("/rollups/proof/fraud", Some("same")));
    }

    #[test]
    fn public_json_rpc_scope_is_explicit() {
        for method in [
            "nusa_getBalance",
            "nusa_sendRawTx",
            "eth_chainId",
            "eth_sendRawTransaction",
            "eth_getTransactionReceipt",
            "eth_createAccessList",
        ] {
            assert!(public_json_rpc_method_allowed(method), "{method}");
        }
        for method in [
            "nusa_faucet",
            "nusa_sendTx",
            "admin_setConfig",
            "eth_sendTransaction",
            "eth_futureMethod",
        ] {
            assert!(!public_json_rpc_method_allowed(method), "{method}");
        }
    }

    /// Route-shape test of the gate filter exactly as wired into the
    /// produce_block (POST), snapshot-export (GET), and snapshot-import
    /// (POST) routes: unauthenticated -> 401, authenticated -> handler runs.
    #[tokio::test]
    async fn api_key_filter_rejects_unauthenticated_accepts_authenticated() {
        fn gated(
            api_key: Vec<String>,
        ) -> impl Filter<Extract = impl Reply, Error = warp::Rejection> + Clone {
            warp::path!("v1" / "control" / "produce_block")
                .and(warp::post())
                .and(require_api_key(api_key.clone()))
                .map(|authorized: bool| {
                    if authorized {
                        warp::reply::with_status(
                            warp::reply::json(&json!({"ok": true})),
                            warp::http::StatusCode::OK,
                        )
                    } else {
                        unauthorized_reply()
                    }
                })
                .or(warp::path!("state" / "snapshot" / "export")
                    .and(warp::get())
                    .and(require_api_key(api_key.clone()))
                    .map(|authorized: bool| {
                        if authorized {
                            warp::reply::with_status(
                                warp::reply::json(&json!({"ok": true})),
                                warp::http::StatusCode::OK,
                            )
                        } else {
                            unauthorized_reply()
                        }
                    }))
                .or(warp::path!("state" / "snapshot" / "import")
                    .and(warp::post())
                    .and(require_api_key(api_key))
                    .map(|authorized: bool| {
                        if authorized {
                            warp::reply::with_status(
                                warp::reply::json(&json!({"ok": true})),
                                warp::http::StatusCode::OK,
                            )
                        } else {
                            unauthorized_reply()
                        }
                    }))
        }

        // Key configured: missing/wrong/public header -> 401 on all routes,
        // correct header -> 200.
        let routes = gated(vec!["s3cret".to_string()]);
        for (method, path) in [
            ("POST", "/v1/control/produce_block"),
            ("GET", "/state/snapshot/export"),
            ("POST", "/state/snapshot/import"),
        ] {
            let resp = warp::test::request()
                .method(method)
                .path(path)
                .reply(&routes)
                .await;
            assert_eq!(resp.status(), 401, "{method} {path} without key");
            let resp = warp::test::request()
                .method(method)
                .path(path)
                .header("x-api-key", "wrong")
                .reply(&routes)
                .await;
            assert_eq!(resp.status(), 401, "{method} {path} wrong key");
            let resp = warp::test::request()
                .method(method)
                .path(path)
                .header("x-api-key", "public-key")
                .reply(&routes)
                .await;
            assert_eq!(resp.status(), 401, "{method} {path} public key");
            let resp = warp::test::request()
                .method(method)
                .path(path)
                .header("x-api-key", "s3cret")
                .reply(&routes)
                .await;
            assert_eq!(resp.status(), 200, "{method} {path} correct key");
        }

        // No key configured: fail closed even with a header present.
        let routes = gated(Vec::new());
        let resp = warp::test::request()
            .method("POST")
            .path("/v1/control/produce_block")
            .header("x-api-key", "s3cret")
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 401);
        let resp = warp::test::request()
            .method("GET")
            .path("/state/snapshot/export")
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 401);
        let resp = warp::test::request()
            .method("POST")
            .path("/state/snapshot/import")
            .header("x-api-key", "s3cret")
            .reply(&routes)
            .await;
        assert_eq!(resp.status(), 401);
    }

    /// GET /v1/crypto/schemes honesty: only ML-DSA-44 is claimed as
    /// implemented/default; the other 14 are not_implemented.
    #[test]
    fn pq_schemes_only_claims_ml_dsa_44() {
        let body = pq_schemes_body();
        assert_eq!(body["schemes"], json!(["ML-DSA-44"]));
        assert_eq!(body["default"], json!("ML-DSA-44"));
        let not_impl = body["not_implemented"].as_array().unwrap();
        assert_eq!(not_impl.len(), 14);
        assert!(not_impl.iter().any(|v| v == "Dilithium3"));
        assert!(not_impl.iter().any(|v| v == "SPHINCS+-SHA2-256s-simple"));
        assert!(not_impl.iter().any(|v| v == "Dilithium2"));
        assert!(!not_impl.iter().any(|v| v == "ML-DSA-44"));
    }
}

#[cfg(test)]
mod batch36_proof_tests {
    use super::*;

    fn test_server() -> (Arc<WorldState>, RpcServer) {
        let state = Arc::new(WorldState::new_in_memory());
        let mempool = Arc::new(Mempool::new(100));
        let producer = Arc::new(BlockProducer::new(
            mempool.clone(),
            state.clone(),
            "0xValidator".to_string(),
            500,
            false,
        ));
        let server = RpcServer::new_with_state(state.clone(), mempool, producer);
        (state, server)
    }

    /// Commit current state as tip height 1, the way producer /
    /// consensus apply store the payload.
    async fn commit_tip(state: &WorldState) -> String {
        let root = state.module_state_hash().await.unwrap();
        let prev = state
            .latest_block()
            .await
            .map(|t| t.hash)
            .unwrap_or_else(|| "0xgenesis".to_string());
        state
            .insert_block(1, "0xtip1", &prev, 1_700_000_000, 0)
            .await
            .unwrap();
        state
            .save_block_payload(
                1,
                &json!({"height": 1, "hash": "0xtip1", "module_state_hash": root}),
            )
            .await
            .unwrap();
        root
    }

    #[tokio::test]
    async fn state_proof_served_only_against_committed_root() {
        let (state, server) = test_server();
        state.create_account("nusa1alice".to_string(), 12_345).await;

        // No committed tip yet: fail-closed 409, no proof.
        let (status, _) = server
            .state_proof_reply("account/nusa1alice")
            .await
            .unwrap_err();
        assert_eq!(status, warp::http::StatusCode::CONFLICT);

        let root = commit_tip(&state).await;
        let body = server
            .state_proof_reply("account/nusa1alice")
            .await
            .unwrap();
        assert_eq!(body["root"], root);
        assert_eq!(body["committed_root"], root);
        assert_eq!(body["height"], 1);
        assert_eq!(body["value_utf8"], "12345|0|0");
        // Light-client check: value + proof verify against root.
        let proof: crate::core::merkle::InclusionProof =
            serde_json::from_value(body["proof"].clone()).unwrap();
        let value =
            hex::decode(body["value_hex"].as_str().unwrap().trim_start_matches("0x")).unwrap();
        let root_bytes: [u8; 32] = hex::decode(root.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        assert!(crate::core::merkle::verify_proof(
            &root_bytes,
            "account/nusa1alice",
            &value,
            &proof
        ));

        // Absent key at the committed root: 404.
        let (status, _) = server
            .state_proof_reply("account/nusa1nobody")
            .await
            .unwrap_err();
        assert_eq!(status, warp::http::StatusCode::NOT_FOUND);

        // Batch 37: state moves past the tip (local
        // execution), but the committed tree is cached — the
        // proof is still served, anchored to the committed
        // root with the committed value, never the new one.
        state.set_balance("nusa1alice", 999).await;
        let body = server
            .state_proof_reply("account/nusa1alice")
            .await
            .unwrap();
        assert_eq!(body["root"], root);
        assert_eq!(body["value_utf8"], "12345|0|0");

        // Once the committed tree is evicted from the bounded
        // cache and state is past the tip: fail-closed 409
        // again, never a proof against an uncommitted root.
        for i in 0..8u128 {
            state.set_balance("nusa1alice", 2_000 + i).await;
            state.module_state_hash().await.unwrap();
        }
        let (status, msg) = server
            .state_proof_reply("account/nusa1alice")
            .await
            .unwrap_err();
        assert_eq!(status, warp::http::StatusCode::CONFLICT);
        assert!(msg.contains("committed tip root"), "{}", msg);
    }

    #[tokio::test]
    async fn state_proof_key_value_and_concurrency_bounds() {
        let (state, server) = test_server();
        state.create_account("nusa1alice".to_string(), 100).await;
        // Whole-module value over the 64KiB cap.
        state
            .save_module_state("token", &json!({"blob": "x".repeat(70_000)}))
            .await
            .unwrap();
        commit_tip(&state).await;

        for bad in ["", "pending_ops/x", "account", "module", "governance/vote"] {
            let (status, _) = server.state_proof_reply(bad).await.unwrap_err();
            assert_eq!(status, warp::http::StatusCode::BAD_REQUEST, "key {:?}", bad);
        }
        let long = format!("account/{}", "a".repeat(300));
        let (status, _) = server.state_proof_reply(&long).await.unwrap_err();
        assert_eq!(status, warp::http::StatusCode::BAD_REQUEST);

        let (status, _) = server.state_proof_reply("module/token").await.unwrap_err();
        assert_eq!(status, warp::http::StatusCode::PAYLOAD_TOO_LARGE);

        // Concurrency bound: with every proof permit held, the
        // endpoint fails fast 429 instead of queueing O(state)
        // tree builds.
        let mut held = Vec::new();
        while let Ok(p) = server.proof_semaphore.clone().try_acquire_owned() {
            held.push(p);
        }
        assert!(!held.is_empty());
        let (status, _) = server
            .state_proof_reply("account/nusa1alice")
            .await
            .unwrap_err();
        assert_eq!(status, warp::http::StatusCode::TOO_MANY_REQUESTS);
        drop(held);
        assert!(server.state_proof_reply("account/nusa1alice").await.is_ok());
    }

    /// Batch 41: absent-vs-corrupt migration must preserve
    /// absent semantics exactly — explorer unknown block
    /// 404 (not 500), unknown address 200/0/empty, nusa
    /// unknown tx/block/latest null with no error, eth
    /// fresh address balance/nonce 0, unknown eth
    /// block/tx null. (Corrupt-row 500/-32603 paths need a
    /// Postgres row to corrupt; conversion-level corrupt
    /// rejection is unit-tested in state.rs since batch
    /// 40, and no PG server exists in this harness.)
    #[tokio::test]
    async fn batch58_explorer_history_pagination_and_deep_scan() {
        let (state, server) = test_server();
        // Module ops above height 1000 (old KV scan stopped
        // at 1000 and silently dropped these).
        let mut prev = state.latest_block().await.unwrap().hash;
        for h in 1..=1502u128 {
            let hash = format!("0x{h:064x}");
            state
                .insert_block(h, &hash, &prev, 1_700_000_000 + h as i64, 0)
                .await
                .unwrap();
            prev = hash;
        }
        for h in [1500u128, 1501, 1502] {
            state
                .save_block_payload(
                    h,
                    &json!({"module_ops": [{"path": "token/transfer", "signer": "nusa1alice"}]}),
                )
                .await
                .unwrap();
        }
        let (status, body) = server
            .explorer_address_history("nusa1alice", Some("2"), Some("0"))
            .await;
        assert_eq!(status, 200, "{}", body);
        assert_eq!(body["history"].as_array().unwrap().len(), 2);
        assert_eq!(body["history"][0]["height"], json!(1502));
        assert_eq!(body["truncated"], json!(true));
        let (status, body) = server
            .explorer_address_history("nusa1alice", Some("2"), Some("2"))
            .await;
        assert_eq!(status, 200, "{}", body);
        assert_eq!(body["history"].as_array().unwrap().len(), 1);
        assert_eq!(body["history"][0]["height"], json!(1500));
        assert_eq!(body["truncated"], json!(false));
        // Invalid pagination is 400, never silently clamped.
        for (l, o) in [
            (Some("0"), None),
            (Some("201"), None),
            (Some("x"), None),
            (None, Some("-1")),
        ] {
            let (status, _) = server.explorer_address_history("nusa1alice", l, o).await;
            assert_eq!(status, 400, "limit={l:?} offset={o:?}");
        }
    }

    #[tokio::test]
    async fn batch41_absent_semantics_preserved() {
        let (state, server) = test_server();
        async fn rpc(
            server: &RpcServer,
            state: &Arc<WorldState>,
            method: &str,
            params: serde_json::Value,
        ) -> JsonRpcResponse {
            server
                .handle_request(
                    JsonRpcRequest {
                        jsonrpc: "2.0".to_string(),
                        method: method.to_string(),
                        params,
                        id: 1,
                    },
                    state.clone(),
                )
                .await
        }

        let (status, body) = server.explorer_block("999").await;
        assert_eq!(status, 404, "{}", body);
        let (status, _) = server.explorer_block("not-a-height").await;
        assert_eq!(status, 400);
        let (status, body) = server
            .explorer_address_history("nusa1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq", None, None)
            .await;
        assert_eq!(status, 200, "{}", body);
        assert_eq!(body["balance"], json!("0"));
        assert_eq!(body["history"], json!([]));

        let resp = rpc(&server, &state, "nusa_getTx", json!(["0xdeadbeef"])).await;
        assert!(resp.error.is_none());
        assert_eq!(resp.result, serde_json::Value::Null);
        let resp = rpc(&server, &state, "nusa_getBlock", json!(["999"])).await;
        assert!(resp.error.is_none());
        assert_eq!(resp.result, serde_json::Value::Null);
        // In-memory state auto-creates genesis height 0.
        let resp = rpc(&server, &state, "nusa_getLatestBlock", json!([])).await;
        assert!(resp.error.is_none());
        assert_eq!(resp.result["height"], json!(0));
        let resp = rpc(&server, &state, "eth_blockNumber", json!([])).await;
        assert!(resp.error.is_none());
        assert_eq!(resp.result, json!("0x0"));

        let fresh_eth = "0x000000000000000000000000000000000000dEaD";
        let resp = rpc(
            &server,
            &state,
            "eth_getBalance",
            json!([fresh_eth, "latest"]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, json!("0x0"));
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionCount",
            json!([fresh_eth, "latest"]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, json!("0x0"));
        let resp = rpc(
            &server,
            &state,
            "eth_getBlockByNumber",
            json!(["0x3e7", false]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, serde_json::Value::Null);
        let resp = rpc(
            &server,
            &state,
            "eth_getTransactionByHash",
            json!(["0xdeadbeef"]),
        )
        .await;
        assert!(resp.error.is_none(), "{:?}", resp.error);
        assert_eq!(resp.result, serde_json::Value::Null);
    }

    #[test]
    fn batch46_event_poll_helpers() {
        assert_eq!(resolve_poll_timeout_ms(None), 20_000);
        assert_eq!(resolve_poll_timeout_ms(Some("999999")), 25_000);
        assert_eq!(resolve_poll_timeout_ms(Some("0")), 0);
        assert_eq!(resolve_poll_timeout_ms(Some("junk")), 20_000);
        assert!(tip_changed(None, None));
        assert!(tip_changed(None, Some(5)));
        assert!(!tip_changed(Some(5), None));
        assert!(!tip_changed(Some(5), Some(5)));
        assert!(tip_changed(Some(5), Some(6)));
        // Waiter cap: fill, next acquire fails, drop frees.
        let mut guards = Vec::new();
        while let Some(g) = EventPollGuard::acquire() {
            guards.push(g);
            assert!(guards.len() <= MAX_EVENT_POLL_WAITERS);
        }
        assert_eq!(guards.len(), MAX_EVENT_POLL_WAITERS);
        drop(guards.pop());
        assert!(EventPollGuard::acquire().is_some());
        // Batch 47 RPC env caps.
        assert_eq!(resolve_capped_u64(Some("999999"), 20, 1, 120), 120);
        assert_eq!(resolve_capped_u64(Some("0"), 20, 1, 120), 20);
        assert_eq!(
            resolve_capped_usize_env(Some("999999999"), 256, 1, 4_096),
            4_096
        );
        assert_eq!(resolve_capped_usize_env(None, 256, 1, 4_096), 256);
    }
}

#[cfg(test)]
mod batch61_ws_http_tests {
    use super::*;
    use crate::rpc::websocket as ws;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serve ONLY the /events/ws upgrade path through the same
    /// hyper stack + handle_ws_upgrade the real listener uses,
    /// on an ephemeral port. Returns the bound address.
    async fn spawn_ws_server(
        api_key: RpcApiKeys,
        tip: Option<ws::TipEvent>,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tip_tx, tip_rx) = tokio::sync::watch::channel(tip);
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let limiter = ws::WsConnectionLimiter::new(4);
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(8));
        tokio::spawn(async move {
            // Keep senders alive for the test's lifetime.
            let _keep = (tip_tx, sd_tx);
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let tip_rx = tip_rx.clone();
                let sd_rx = sd_rx.clone();
                let limiter = limiter.clone();
                let conn_semaphore = conn_semaphore.clone();
                let api_key = api_key.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(
                        move |req: warp::http::Request<hyper::body::Incoming>| {
                            let tip_rx = tip_rx.clone();
                            let sd_rx = sd_rx.clone();
                            let limiter = limiter.clone();
                            let conn_semaphore = conn_semaphore.clone();
                            let api_key = api_key.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    handle_ws_upgrade(
                                        req,
                                        api_key,
                                        None,
                                        &[],
                                        &limiter,
                                        &conn_semaphore,
                                        tip_rx,
                                        sd_rx,
                                    )
                                    .await,
                                )
                            }
                        },
                    );
                    let mut builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    builder
                        .http1()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(std::time::Duration::from_secs(10));
                    let _ = builder.serve_connection_with_upgrades(io, svc).await;
                });
            }
        });
        addr
    }

    async fn raw_request(addr: std::net::SocketAddr, request: &str) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    }

    /// Read until the HTTP header block ends; returns
    /// (headers, leftover bytes already read past them).
    async fn read_http_headers(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buf[..pos]).into_owned();
                return (headers, buf[pos + 4..].to_vec());
            }
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 0, "connection closed before headers: {:?}", buf);
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn masked_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [1u8, 2, 3, 4];
        let mut out = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        out
    }

    /// Read one unmasked server frame, consuming `leftover`
    /// first. Returns (opcode, payload).
    async fn fill_at_least(
        stream: &mut tokio::net::TcpStream,
        leftover: &mut Vec<u8>,
        need: usize,
    ) {
        while leftover.len() < need {
            let mut chunk = [0u8; 1024];
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 0, "connection closed mid-frame");
            leftover.extend_from_slice(&chunk[..n]);
        }
    }

    async fn read_server_frame(
        stream: &mut tokio::net::TcpStream,
        leftover: &mut Vec<u8>,
    ) -> (u8, Vec<u8>) {
        fill_at_least(stream, leftover, 2).await;
        let opcode = leftover[0] & 0x0F;
        assert_eq!(leftover[1] & 0x80, 0, "server frame must be unmasked");
        let len = match leftover[1] & 0x7F {
            126 => {
                fill_at_least(stream, leftover, 4).await;
                u16::from_be_bytes([leftover[2], leftover[3]]) as usize
            }
            n => n as usize,
        };
        let header = if leftover[1] & 0x7F == 126 { 4 } else { 2 };
        fill_at_least(stream, leftover, header + len).await;
        let payload = leftover[header..header + len].to_vec();
        leftover.drain(..header + len);
        (opcode, payload)
    }

    const UPGRADE_REQ: &str = "GET /events/ws?since=41 HTTP/1.1\r\n\
        Host: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
        Sec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

    #[tokio::test]
    async fn batch61_ws_upgrade_over_real_hyper() {
        let addr = spawn_ws_server(
            RpcApiKeys::default(),
            Some(ws::TipEvent {
                height: Some(42),
                hash: Some("hash42".to_string()),
            }),
        )
        .await;

        // Plain GET (no upgrade) -> 426 pointing at long-poll.
        let mut s = raw_request(
            addr,
            "GET /events/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (headers, _) = read_http_headers(&mut s).await;
        assert!(headers.contains("426"), "headers: {headers}");

        // Real upgrade -> 101 + RFC 6455 accept value, then the
        // initial tip frame, ping->pong, clean close echo.
        let mut s = raw_request(addr, &format!("{UPGRADE_REQ}\r\n")).await;
        let (headers, mut leftover) = read_http_headers(&mut s).await;
        assert!(headers.contains("101"), "headers: {headers}");
        assert!(
            headers
                .to_lowercase()
                .contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
            "headers: {headers}"
        );
        let (op, payload) = read_server_frame(&mut s, &mut leftover).await;
        assert_eq!(op, ws::OP_TEXT);
        let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["height"], "42");
        assert_eq!(v["hash"], "hash42");
        assert_eq!(v["changed"], true); // since=41 < 42

        s.write_all(&masked_client_frame(ws::OP_PING, b"zz"))
            .await
            .unwrap();
        let (op, payload) = read_server_frame(&mut s, &mut leftover).await;
        assert_eq!(op, ws::OP_PONG);
        assert_eq!(payload, b"zz");

        s.write_all(&masked_client_frame(
            ws::OP_CLOSE,
            &ws::CLOSE_NORMAL.to_be_bytes(),
        ))
        .await
        .unwrap();
        let (op, payload) = read_server_frame(&mut s, &mut leftover).await;
        assert_eq!(op, ws::OP_CLOSE);
        assert_eq!(
            u16::from_be_bytes([payload[0], payload[1]]),
            ws::CLOSE_NORMAL
        );
    }

    #[tokio::test]
    async fn batch61_ws_upgrade_auth_rejected_when_key_configured() {
        let addr = spawn_ws_server(RpcApiKeys::from_parts(Some("s3cret"), None, None), None).await;

        // No key -> 401, no upgrade.
        let mut s = raw_request(addr, &format!("{UPGRADE_REQ}\r\n")).await;
        let (headers, _) = read_http_headers(&mut s).await;
        assert!(headers.contains("401"), "headers: {headers}");

        // Wrong key -> 401.
        let mut s = raw_request(addr, &format!("{UPGRADE_REQ}x-api-key: wrong\r\n\r\n")).await;
        let (headers, _) = read_http_headers(&mut s).await;
        assert!(headers.contains("401"), "headers: {headers}");

        // Correct header key -> 101.
        let mut s = raw_request(addr, &format!("{UPGRADE_REQ}x-api-key: s3cret\r\n\r\n")).await;
        let (headers, _) = read_http_headers(&mut s).await;
        assert!(headers.contains("101"), "headers: {headers}");
    }
}
