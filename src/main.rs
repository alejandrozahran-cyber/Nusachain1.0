#![recursion_limit = "256"]

mod rpc;
mod core;
mod consensus;
mod vm;
mod crypto;


use std::sync::Arc;
use core::{WorldState, Mempool};
use consensus::{BlockProducer, ConsensusConfig, Miner, P2pNode};
use dotenvy::dotenv;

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

async fn async_main() {
    // ✅ LOAD .env PERTAMA
    dotenv().ok();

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
    println!("║       🌌 NUSA CHAIN - PRODUCTION BLOCKCHAIN 🌌             ║");
    println!("║                                                           ║");
    println!("╚═══════════════════════════════════════════════════════════╝");
    println!();

    // inisialisasi world state
    let state = Arc::new(WorldState::new().await);
    println!("🗄️  Storage backend: {}", state.storage_backend_name());


    // Genesis allocations for real (bech32) accounts, configured via env:
    //   GENESIS_ALLOCATIONS="nusa1...=1000000000000000,nusa1...=500000000000000"
    // Amounts are in base units (1 NUSA = 1_000_000_000_000 units).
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

    match state.try_latest_block().await {
        Ok(Some(tip)) => {
            println!("⛓️  Chain tip: block #{} {}", tip.height, tip.hash)
        }
        Ok(None) => println!("⛓️  Chain tip: none yet (empty chain)"),
        Err(e) => eprintln!("⛔ Chain tip unreadable: {}", e),
    }

    // 💼 Initialize Development Fund (5% of max supply = 950K NUSA)
    println!("💼 Creating Development Fund account...");
    
    // Development Fund account (950K NUSA = 5% of 19M max supply)
    // Used for: development, marketing, partnerships, exchange listings
    // Already counted in total_minted via TokenomicsState::default
    // (DEV_FUND_GENESIS_ALLOCATION) — do NOT also genesis-allocate it.
    state
        .create_account(
            "system:dev-fund".to_string(),
            950_000_000_000_000_000, // 950K NUSA (5% of max supply)
        )
        .await;
    
    println!("✅ Development Fund created");
    println!("   💰 Dev Fund: 950,000 NUSA (5% of max supply)");
    println!("   📝 Allocation: Development, marketing, partnerships");

    // 🌍 Initialize Sustainable UBI Pool (no pre-allocation, funded by mining tax)
    println!("🌍 Creating Sustainable UBI Pool account...");
    
    // UBI Pool account (starts at 0, funded by 2% mining tax + 30% tx fees)
    state
        .create_account(
            "system:ubi-pool".to_string(),
            0, // No pre-allocation! Funded sustainably
        )
        .await;
    
    println!("✅ Sustainable UBI Pool created");
    println!("   🌱 Funding: 2% of mining rewards + 30% of transaction fees");
    println!("   👤 Distribution: 5 NUSA/verified person/day");
    println!("   ♻️  Model: Self-sustaining, no pre-mine needed");

    let mempool = Arc::new(Mempool::new(10_000));
    println!("✅ Mempool initialized (max: 10,000 txs)");

    println!("✅ WASM VM ready");
    println!("✅ Crypto module: AES-256-GCM (scrypt KDF in password mode)");
    println!("✅ Contract call executes deployed WASM in the sandboxed VM (registry persisted if NUSA_CONTRACT_REGISTRY_PATH set, typed ABI)");
    println!("✅ Governance module ready (1-account-1-vote, quorum 1 — hardening pending)");
    println!("{}", upgrade_startup.status_line());
    println!("✅ Token/NFT modules ready (no ERC-20 allowance semantics yet)");

    // 🌍 UBI System Integration
    println!("🌍 UBI: served by this node (no separate Go UBI service)");
    println!("   Claim: POST /ubi/claim");
    println!("   Verify: POST /ubi/verify");
    println!("   Status: GET /ubi/status/{{address}}");

    // ⛏️ Check if mining mode is enabled
    let consensus_config = ConsensusConfig::from_env();
    let consensus_mode = consensus_config.enabled();
    if consensus_mode {
        println!("🌐 Consensus mode: {} validators, this node validator={:?}",
            consensus_config.validators.len(), consensus_config.my_address());
        println!("🗳️ Phase 5: epoch_blocks={} min_validator_stake={} post-state-hash voting ON{}",
            consensus_config.epoch_blocks,
            consensus_config.min_validator_stake,
            if consensus_config.tamper_post_state_hash {
                " ⚠️ NUSA_TAMPER_POST_STATE_HASH test hook ON"
            } else { "" });
    }
    let mining_mode = !consensus_mode && std::env::var("MINING_MODE")
        .unwrap_or_else(|_| "false".to_string())
        .to_lowercase() == "true";

    if mining_mode {
        println!();
        println!("⛏️  MINING MODE ENABLED!");
        
        let miner_address = std::env::var("MINER_ADDRESS")
            .unwrap_or_else(|_| {
                println!("⚠️  MINER_ADDRESS not set, using default");
                "0xMinerDefault".to_string()
            });
        
        println!("💰 Mining rewards will be sent to: {}", miner_address);
        
        let miner = Arc::new(Miner::new(
            miner_address,
            mempool.clone(),
            state.clone(),
        ));
        
        // Start mining in background
        let miner_clone = miner.clone();
        tokio::spawn(async move {
            miner_clone.start_mining().await;
        });
        
        println!("⚡ Miner started successfully!");
    } else {
        println!();
        println!("🏭 Validator mode (non-mining)");
        println!("   To enable mining: MINING_MODE=true");
    }

    // In mining mode the miner is the single block producer; the validator
    // producer stays disabled so heights never race.
    let producer = Arc::new(BlockProducer::new(
        mempool.clone(),
        state.clone(),
        "0xValidator".to_string(),
        500,
        !mining_mode && !consensus_mode,
    ));

    println!("⚡ Block producer starting (0.5s block time)...");

    let producer_clone = producer.clone();
    tokio::spawn(async move {
        producer_clone.start().await;
    });

    let server = rpc::server::RpcServer::new_with_state(
        state.clone(),
        mempool.clone(),
        producer.clone(),
    );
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
            Box::pin(async move {
                server.restore_module_states_from_snapshots(snapshots).await
            })
        })
    };
    producer.set_module_state_restore_hook(restore_hook.clone());

    if consensus_mode {
        let p2p = Arc::new(P2pNode::new(
            consensus_config,
            state.clone(),
            mempool.clone(),
        ));
        server.set_p2p(p2p.clone()).await;
        p2p.set_module_state_restore_hook(restore_hook);
        p2p.start().await;
    }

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

    println!("🚀 NUSA Chain RPC Server starting...");
    println!("📡 JSON-RPC: http://127.0.0.1:8545 (default; RPC_BIND/RPC_PORT to override)");
    println!("🏥 Health: http://127.0.0.1:8545/health");
    println!("📊 Metrics: http://0.0.0.0:8545/metrics");
    println!("✅ NUSA Node Ready - Production Mode!");
    println!();

    server.run().await;
}
