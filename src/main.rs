#![recursion_limit = "256"]

mod consensus;
mod core;
mod crypto;
mod rpc;
mod vm;

use consensus::{BlockProducer, ConsensusConfig, P2pNode};
use core::{Mempool, WorldState};
use dotenvy::dotenv;
use std::sync::Arc;

fn main() {
    // Phase 4: the warp route tree + module-log admission layer is
    // deep enough to overflow the default 2MB tokio worker stack;
    // run with 16MB worker stacks.
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(16 * 1024 * 1024)
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async_main());
}

// Reject malformed security policy inputs before any state, signer or
// listener can be initialized. Keep the existing effective policy for
// every valid configuration; this guard does not enable PQ or ZK.
fn validate_boot_security_settings(
    get: &impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let network = get("NUSA_NETWORK")?;
    let production = get("NUSA_PRODUCTION")?;
    let pq = get("NUSA_REQUIRE_PQ")?;
    let experimental = get("NUSA_ENABLE_EXPERIMENTAL_ZK")?;
    let genesis_hash = get("NUSA_GENESIS_HASH")?;
    let local_contracts = get("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES")?;
    let validators = get("VALIDATORS")?;

    fn check(
        name: &str,
        raw: Option<&str>,
        allowed: &[&str],
        expected: &str,
    ) -> Result<(), String> {
        if let Some(raw) = raw {
            if !allowed.iter().any(|v| raw.trim().eq_ignore_ascii_case(v)) {
                return Err(format!("{name} must be {expected} when set"));
            }
        }
        Ok(())
    }

    // Unset remains the legacy isolated dev default. Compose already
    // supplies an explicit network, and empty/unknown names are ambiguous.
    check(
        "NUSA_NETWORK",
        network.as_deref(),
        &["dev", "testnet", "mainnet"],
        "dev, testnet or mainnet",
    )?;
    // Both Compose stacks deliberately pass an empty production marker.
    check(
        "NUSA_PRODUCTION",
        production.as_deref(),
        &["", "false", "0", "true", "1"],
        "empty, false, 0, true or 1",
    )?;
    // Match the existing Rust resolver and strict wallet/KMS clients.
    // In particular "1" or a typo must not quietly disable PQ policy.
    check(
        "NUSA_REQUIRE_PQ",
        pq.as_deref(),
        &["false", "true"],
        "false or true",
    )?;
    // Preserve recognized local aliases; reject unknown inputs.
    check(
        "NUSA_ENABLE_EXPERIMENTAL_ZK",
        experimental.as_deref(),
        &["", "false", "0", "no", "true", "1", "yes"],
        "empty, false, 0, no, true, 1 or yes",
    )?;

    // A nonempty override must be the exact canonical 32-byte identifier.
    // Compose intentionally defaults mainnet/dev to an empty override.
    // The independent testnet kit already requires explicit agreed hash.
    let genesis = genesis_hash.as_deref().unwrap_or("").trim();
    if !genesis.is_empty()
        && (genesis.len() != 66
            || !genesis.starts_with("0x")
            || !genesis.as_bytes()[2..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)))
    {
        return Err(
            "NUSA_GENESIS_HASH must be 0x followed by 64 lowercase hexadecimal digits".into(),
        );
    }
    if network
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("testnet"))
        && genesis.is_empty()
    {
        return Err("NUSA_GENESIS_HASH must be explicitly agreed for testnet".into());
    }

    let is_production = consensus::p2p::production_network(&|name| match name {
        "NUSA_NETWORK" => network.clone(),
        "NUSA_PRODUCTION" => production.clone(),
        _ => None,
    });
    if is_production && rpc::privacy::resolve_experimental_zk(experimental.as_deref()) {
        return Err("NUSA_ENABLE_EXPERIMENTAL_ZK is local-development-only; production/testnet boot refused".into());
    }
    // Local-only contract mutations can charge the canonical ledger outside
    // replicated execution. Never permit that opt-in on production or BFT.
    if rpc::server::local_contract_routes_allowed(local_contracts.as_deref())
        && (is_production || rpc::server::has_configured_validators(validators.as_deref()))
    {
        return Err("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES is single-node-dev-only; production or validator network boot refused".into());
    }
    Ok(())
}

fn read_boot_env(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // Never echo malformed environment bytes or secret values.
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode")),
    }
}

fn validate_boot_network_settings() -> Result<(), String> {
    validate_boot_security_settings(&read_boot_env)?;
    core::nusa_tx::validate_network_chain_id(
        read_boot_env("NUSA_NETWORK")?.as_deref(),
        read_boot_env("NUSA_CHAIN_ID")?.as_deref(),
    )?;
    // Reject misconfigured trust anchors/policies before opening any state.
    rpc::bridge::ExternalCheckpoint::from_env().map(|_| ())
}

#[cfg(test)]
mod boot_security_policy_tests {
    use super::*;

    fn validate(settings: &[(&str, &str)]) -> Result<(), String> {
        validate_boot_security_settings(&|key| {
            Ok(settings
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| value.to_string()))
        })
    }

    #[test]
    fn valid_security_configuration_preserves_existing_policy() {
        assert!(validate(&[]).is_ok());
        for network in ["dev", " mainnet ", "TESTNET"] {
            for marker in ["", "false", "0", "true", "1"] {
                for pq in ["false", " TRUE "] {
                    for zk in ["", "false", "0", "no"] {
                        assert!(validate(&[
                            ("NUSA_NETWORK", network),
                            ("NUSA_PRODUCTION", marker),
                            ("NUSA_REQUIRE_PQ", pq),
                            ("NUSA_ENABLE_EXPERIMENTAL_ZK", zk),
                            ("NUSA_GENESIS_HASH", "0x7777777777777777777777777777777777777777777777777777777777777777")
                        ])
                        .is_ok());
                    }
                }
            }
        }
        for local_alias in ["true", "1", " YES "] {
            assert!(validate(&[
                ("NUSA_NETWORK", "dev"),
                ("NUSA_PRODUCTION", "false"),
                ("NUSA_ENABLE_EXPERIMENTAL_ZK", local_alias)
            ])
            .is_ok());
        }
    }

    #[test]
    fn local_contract_opt_in_is_refused_on_protected_networks() {
        let genesis = "0x7777777777777777777777777777777777777777777777777777777777777777";
        for opt_in in ["1", "true", "TRUE", "yes"] {
            assert!(validate(&[
                ("NUSA_NETWORK", "dev"),
                ("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES", opt_in),
                ("VALIDATORS", " , ")
            ])
            .is_ok());
            for (network, marker, validators) in [
                ("mainnet", "", ""),
                ("testnet", "", ""),
                ("dev", "true", ""),
                ("dev", "1", ""),
                ("dev", "", "fixture-validator"),
            ] {
                let err = validate(&[
                    ("NUSA_NETWORK", network),
                    ("NUSA_PRODUCTION", marker),
                    ("VALIDATORS", validators),
                    ("NUSA_GENESIS_HASH", genesis),
                    ("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES", opt_in),
                ])
                .unwrap_err();
                assert!(err.contains("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES"));
            }
        }
        assert!(validate(&[
            ("NUSA_NETWORK", "mainnet"),
            ("NUSA_ALLOW_LOCAL_CONTRACT_ROUTES", "false")
        ])
        .is_ok());
    }

    #[test]
    fn malformed_security_configuration_is_refused_not_reinterpreted() {
        for (name, values) in [
            ("NUSA_NETWORK", &["", "mainnett", "production", "local"][..]),
            ("NUSA_PRODUCTION", &["treu", "yes", "2"][..]),
            ("NUSA_REQUIRE_PQ", &["", "1", "yes", "ture", "0"][..]),
            ("NUSA_ENABLE_EXPERIMENTAL_ZK", &["ture", "2", "on"][..]),
        ] {
            for value in values {
                assert!(validate(&[(name, value)]).unwrap_err().contains(name));
            }
        }
        let err =
            validate_boot_security_settings(&|name| Err(format!("{name} is not valid Unicode")))
                .unwrap_err();
        assert!(err.contains("NUSA_NETWORK"));
    }

    #[test]
    fn genesis_override_is_canonical_and_explicit_on_testnet() {
        let fixture = "0x7777777777777777777777777777777777777777777777777777777777777777";
        assert!(validate(&[("NUSA_NETWORK", "dev"), ("NUSA_GENESIS_HASH", "")]).is_ok());
        assert!(validate(&[("NUSA_NETWORK", "mainnet")]).is_ok());
        assert!(validate(&[("NUSA_NETWORK", "testnet")])
            .unwrap_err()
            .contains("NUSA_GENESIS_HASH"));
        assert!(validate(&[("NUSA_NETWORK", "testnet"), ("NUSA_GENESIS_HASH", fixture)]).is_ok());
        for malformed in [
            "abc",
            "0x0",
            "0X7777777777777777777777777777777777777777777777777777777777777777",
            "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "0xgggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        ] {
            assert!(validate(&[("NUSA_GENESIS_HASH", malformed)])
                .unwrap_err()
                .contains("NUSA_GENESIS_HASH"));
        }
    }

    #[test]
    fn production_or_testnet_refuses_experimental_zk_aliases() {
        for enabled in ["true", "1", " YES "] {
            for network in ["mainnet", "testnet"] {
                assert!(validate(&[
                    ("NUSA_NETWORK", network),
                    (
                        "NUSA_GENESIS_HASH",
                        "0x7777777777777777777777777777777777777777777777777777777777777777"
                    ),
                    ("NUSA_ENABLE_EXPERIMENTAL_ZK", enabled)
                ])
                .unwrap_err()
                .contains("local-development-only"));
            }
            for production in ["true", "1"] {
                assert!(validate(&[
                    ("NUSA_NETWORK", "dev"),
                    ("NUSA_PRODUCTION", production),
                    ("NUSA_ENABLE_EXPERIMENTAL_ZK", enabled)
                ])
                .unwrap_err()
                .contains("local-development-only"));
            }
        }
    }
}

async fn async_main() {
    // ✅ LOAD .env PERTAMA
    dotenv().ok();

    // Refuse malformed security settings and crossed network/chain
    // IDs before even attempting state or consensus initialization.
    if let Err(e) = validate_boot_network_settings() {
        eprintln!("❌ Network config refused: {e}");
        std::process::exit(1);
    }

    // Production cannot fall back to the local single-node producer.
    // Check before opening state or applying any genesis allocations.
    let consensus_config = match ConsensusConfig::from_env() {
        Ok(config) => config,
        Err(e) => {
            eprintln!("❌ P2P endpoint config refused: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = consensus_config.validate_production_boot(core::auth::production_env()) {
        eprintln!("❌ Consensus config refused: {e}");
        std::process::exit(1);
    }

    // Batch 66: genesis allocation locked (19M = dev 2M +
    // Founder 1M + public emission 14M). In production the
    // vesting multisig must be fully configured before boot
    // (signers/threshold/Founder address from env, never
    // invented in code) and extra GENESIS_ALLOCATIONS are
    // refused — there is no fourth bucket; they would silently
    // eat public emission. Dev chains may run unconfigured
    // (releases then fail closed) and use genesis allocations
    // for local accounts.
    {
        // Batch 71: PoW miner disabled fail-closed (Founder
        // decision, BFT only). MINING_MODE /
        // MINING_POOL_ENABLED refuse startup in every
        // environment, before any state is opened.
        if let Err(e) = consensus::miner::reject_mining_env(&|k| std::env::var(k).ok()) {
            eprintln!("❌ {e}");
            std::process::exit(1);
        }
        let production = core::auth::production_env();
        if let Err(e) =
            core::auth::validate_vesting_multisig_config(&|k| std::env::var(k).ok(), production)
        {
            eprintln!("❌ Vesting multisig config refused: {e}");
            std::process::exit(1);
        }
        if production {
            if let Ok(spec) = std::env::var("GENESIS_ALLOCATIONS") {
                if !spec.trim().is_empty() {
                    eprintln!("❌ GENESIS_ALLOCATIONS refused in production: allocation is locked (dev 2M + Founder 1M + community airdrop 2M + public emission 14M = 19M cap); extra genesis mints would eat public emission");
                    std::process::exit(1);
                }
            }
        }
    }

    // Upgrade startup guard (batch 8): resolve admin pubkey / node
    // version / state schema from env and check the persisted
    // upgrade state before anything else starts. Production
    // (mainnet, VALIDATORS set, or NUSA_PRODUCTION=true) fails
    // closed without NUSA_UPGRADE_ADMIN_PUBKEY; a persisted
    // version/schema newer than this binary refuses to start
    // (downgrade protection). Dev without a pubkey runs with
    // upgrades explicitly disabled. The startup outcome (and its
    // UpgradeManager) is retained for the node's lifetime and
    // installed into the RPC server below, serving the
    // admin-signed proposal endpoints (GET /upgrade/status,
    // POST /upgrade/propose, POST /upgrade/execute).
    let upgrade_startup = match core::upgrade::UpgradeConfig::from_env()
        .and_then(|config| core::upgrade::run_startup_guard(&config))
    {
        Ok(startup) => startup,
        Err(e) => {
            eprintln!("❌ Upgrade startup guard refused to start: {e}");
            std::process::exit(1);
        }
    };

    println!("╔═══════════════════════════════════════════════════════════╗");
    println!("║                                                           ║");
    println!("║       🌌 ZRAX CHAIN - PRE-MAINNET NODE 🌌             ║");
    println!("║                                                           ║");
    println!("╚═══════════════════════════════════════════════════════════╝");
    println!();

    // inisialisasi world state
    let state = Arc::new(WorldState::new().await);
    if let Err(error) = state.verify_or_initialize_nonce_schema().await {
        eprintln!("❌ Auth nonce schema refused: {error}");
        std::process::exit(1);
    }
    println!("🗄️  Storage backend: {}", state.storage_backend_name());
    match state.try_latest_block().await {
        Ok(Some(tip)) => println!("⛓️  Chain tip: block #{} {}", tip.height, tip.hash),
        Ok(None) => {
            eprintln!("⛔ Genesis block missing; refusing startup");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("⛔ Chain tip unreadable: {}", e);
            std::process::exit(1);
        }
    }
    if let Err(e) = state.initialize_genesis_system_accounts().await {
        eprintln!("❌ Genesis system accounts refused: {e}");
        std::process::exit(1);
    }

    // Genesis allocations for real (bech32) accounts, configured via env:
    //   GENESIS_ALLOCATIONS="nusa1...=1000000000000000,nusa1...=500000000000000"
    // Amounts are in base units (1 ZRAX = 1_000_000_000_000 units).
    // Applied via apply_genesis_allocation: counted in total_minted
    // under MAX_SUPPLY exactly once (restart = no-op, never re-mint
    // or reset an existing balance; over-cap spec refuses startup). For local dev without a genesis account,
    // use the dev faucet instead (FAUCET_ENABLED=true, nusa_faucet RPC).
    // (The old hardcoded 0x... genesis accounts could never be used via
    // RPC, which requires bech32 nusa1... addresses.)
    match std::env::var("GENESIS_ALLOCATIONS") {
        Ok(spec) if !spec.trim().is_empty() => {
            println!("🔐 Applying genesis allocations...");
            for entry in spec.split(',') {
                let entry = entry.trim();
                if entry.is_empty() { continue; }
                match entry.split_once('=') {
                    Some((addr, amount)) => {
                        let addr = addr.trim();
                        match (core::NusaTxV1::address_to_bytes(addr), amount.trim().parse::<u128>()) {
                            (Ok(_), Ok(amount)) => {
                                // Gate 4: counted in total_minted under the
                                // 19M cap, exactly once across restarts
                                // (marker in tokenomics state). Over-cap or
                                // changed spec fails closed: refuse to start
                                // rather than run with unaccounted supply.
                                match state.apply_genesis_allocation(addr, amount).await {
                                    Ok(outcome) => println!("   🌱 {} {} units (genesis, {})", addr, amount, outcome),
                                    Err(e) => {
                                        eprintln!("❌ Genesis allocation refused: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                            _ => eprintln!("   ⚠️ Skipping invalid genesis allocation: {}", entry),
                        }
                    }
                    None => eprintln!("   ⚠️ Skipping invalid genesis allocation: {}", entry),
                }
            }
        }
        _ => println!("🔐 No GENESIS_ALLOCATIONS set (use FAUCET_ENABLED=true + nusa_faucet for local dev funds)"),
    }

    // 💼 Genesis buckets (batch 66, locked allocation):
    // dev fund 2,000,000 + Founder 1,000,000, both inside the
    // 19M cap and already counted in total_minted via
    // TokenomicsState::default (GENESIS_ALLOCATION_TOTAL) — do
    // NOT also genesis-allocate them. Both vest: 6-month cliff
    // + 24 monthly releases, releasable only via multisig
    // `POST /vesting/release` module ops. No personal address
    // is hardcoded; Founder payout goes only to
    // NUSA_FOUNDER_ADDRESS once configured.
    println!("✅ Genesis vesting accounts initialized or verified");
    println!("   💰 Dev Fund: 2,000,000 ZRAX (multisig + vesting)");
    println!("   👤 Founder: 1,000,000 ZRAX (multisig + vesting)");
    println!("   🎁 Community airdrop: 2,000,000 ZRAX (multisig + vesting)");
    println!("   🌐 Public emission: 14,000,000 ZRAX via BFT validator block rewards (5 ZRAX, halving every 1,400,000 blocks, 12s; cap 19,000,000; PoW mining disabled)");

    // UBI Pool account (starts at 0, funded by 2% of BFT block reward + 30% tx fees).
    println!("✅ Sustainable UBI Pool initialized or verified");
    println!("   🌱 Funding: 2% of BFT block rewards + 30% of transaction fees");
    println!(
        "   👤 Distribution: operator-verified eligibility, dynamic daily amount; not guaranteed"
    );

    let mempool = Arc::new(Mempool::new(10_000));
    println!("✅ Mempool initialized (max: 10,000 txs, 64 MiB admission budget)");

    println!("✅ WASM VM ready");
    println!("✅ Crypto module: AES-256-GCM (scrypt KDF in password mode)");
    println!("✅ Contract call executes deployed WASM in the sandboxed VM (registry persisted if NUSA_CONTRACT_REGISTRY_PATH set, typed ABI)");
    println!("✅ Governance module ready (1-account-1-vote; sybil resistance pending)");
    println!("{}", upgrade_startup.status_line());
    println!("✅ Experimental token/NFT modules ready");

    // 🌍 UBI System Integration
    println!("🌍 UBI: served by this node (no separate Go UBI service)");
    println!("   Claim: POST /ubi/claim");
    println!("   Verify: POST /ubi/verify");
    println!("   Status: GET /ubi/status/{{address}}");

    // Batch 71: no mining mode. BFT consensus (when
    // configured) is the block producer; otherwise the
    // local development-only producer runs. Production BFT and
    // MINING_MODE were checked before opening state.
    let consensus_mode = consensus_config.enabled();
    if consensus_mode {
        println!(
            "🌐 Consensus mode: {} validators, this node validator={:?}",
            consensus_config.validators.len(),
            consensus_config.my_address()
        );
        println!(
            "🗳️ Phase 5: epoch_blocks={} min_validator_stake={} post-state-hash voting ON{}",
            consensus_config.epoch_blocks,
            consensus_config.min_validator_stake,
            if consensus_config.tamper_post_state_hash {
                " ⚠️ NUSA_TAMPER_POST_STATE_HASH test hook ON"
            } else {
                ""
            }
        );
    } else {
        println!();
        println!("🏭 Local development mode (single-node; not for public networks)");
        println!("   PoW mining disabled (batch 71): MINING_MODE is refused at startup");
    }
    let producer = Arc::new(BlockProducer::new(
        mempool.clone(),
        state.clone(),
        "0xValidator".to_string(),
        500,
        !consensus_mode,
    ));

    let server =
        rpc::server::RpcServer::new_with_state(state.clone(), mempool.clone(), producer.clone());
    // Hand the upgrade manager to the RPC layer (status line was
    // already printed above; disabled dev mode stays fail-closed).
    server.set_upgrade_startup(upgrade_startup);

    if let Err(e) = server.init_module_states_at_boot().await {
        eprintln!("❌ Failed to initialize module states at boot: {}", e);
        std::process::exit(1);
    }

    // Phase 5/6: in-memory module-state restore hook for speculative
    // execution / atomic-apply rollback. Restores directly from the
    // pre-execution snapshots without writing to the DB.
    let restore_hook: core::module_log::ModuleRestoreHook = {
        let server = server.clone();
        Arc::new(move |snapshots| {
            let server = server.clone();
            Box::pin(async move { server.restore_module_states_from_snapshots(snapshots).await })
        })
    };
    producer.set_module_state_restore_hook(restore_hook.clone());

    // Fail closed (batch 16): serving executes with contracts /
    // host storage missing would let the next storage write
    // overwrite the persisted snapshot with near-empty state.
    match server.load_wasm_from_db().await {
        Ok(count) => println!("✅ Loaded {} WASM contract(s) from DB", count),
        Err(err) => {
            eprintln!("❌ Failed to load WASM contracts/storage: {}", err);
            std::process::exit(1);
        }
    }

    if consensus_mode {
        let p2p = Arc::new(P2pNode::new(
            consensus_config,
            state.clone(),
            mempool.clone(),
        ));
        server.set_p2p(p2p.clone()).await;
        p2p.set_module_state_restore_hook(restore_hook);
        if let Err(e) = p2p.start().await {
            eprintln!("❌ P2P/consensus startup refused: {}", e);
            std::process::exit(1);
        }
    }

    // Start execution/network tasks only after all persisted module and
    // WASM state has loaded and rollback hooks are installed.
    println!("⚡ Block producer service starting...");
    let producer_clone = producer.clone();
    tokio::spawn(async move {
        producer_clone.start().await;
    });

    println!("🚀 ZaraX RPC Server starting...");
    println!("📡 JSON-RPC: http://127.0.0.1:8545 (default; RPC_BIND/RPC_PORT to override)");
    println!("🏥 Health: http://127.0.0.1:8545/health");
    println!("📊 Metrics: http://0.0.0.0:8545/metrics");
    println!("✅ ZRAX node ready (pre-mainnet; not production-certified)");
    println!();

    server.run().await;
}
