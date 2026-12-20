pub mod auth;
pub mod block;
pub mod executor;
pub mod mempool;
pub mod module_log;
pub mod eth_tx;
pub mod nusa_tx;
pub mod state;
pub mod block_stm;
pub mod block_stm_optimized;
pub mod state_cache;
pub mod ultra_cache;

// Quarantined 2026-12-20 (Wave 1): benchmark, executor_batched,
// executor_mega, executor_fast, executor_extreme, state_batched,
// redis_state and gpu_verify moved to archive/rust-core/ — fake
// optimistic-receipt executors / simulated state / theoretical
// benchmark, never wired into the production execution path
// (executor::TransactionExecutor above is the real one).
// See archive/README.md. Do not re-add without a real implementation.

#[cfg(test)]
mod parallel_tests;

pub use auth::{
    actor_for_path, canonical_payload, is_protected_path, sign_request, verify_signed_request,
    AuthError, VerifiedSigner,
};
pub use block::Block;
pub use executor::TransactionExecutor;
pub use mempool::Mempool;
pub use eth_tx::decode_eth_transfer;
pub use nusa_tx::{sign_nusa_tx, NusaTxReceipt, NusaTxV1};
pub use state::{StateSnapshot, UnbondingEntry, ValidatorStake, WorldState};
pub mod token;
pub mod governance;
pub mod contract;
pub mod upgrade;
