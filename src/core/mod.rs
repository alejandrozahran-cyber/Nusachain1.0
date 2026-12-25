pub mod auth;
pub mod block;
pub mod block_stm;
pub mod block_stm_optimized;
pub mod eth_tx;
pub mod evm_state;
pub mod executor;
pub mod kv_store;
pub mod mempool;
pub mod merkle;
pub mod module_log;
pub mod module_rows;
pub mod nusa_tx;
pub mod state;
pub mod state_cache;
pub mod ultra_cache;

// De-quarantined 2026-12-20 (batch 2) with real implementations:
// batched/fast/mega/extreme executors apply real state with
// sequential-equivalent receipts (tested), state_batched loads and
// persists real accounts, redis_state is an honestly-named in-memory
// cache, gpu_verify is parallel CPU verification, benchmark only
// reports measured in-memory execution.
pub mod benchmark;
pub mod executor_batched;
pub mod executor_extreme;
pub mod executor_fast;
pub mod executor_mega;
pub mod gpu_verify;
pub mod redis_state;
pub mod state_batched;

#[cfg(test)]
mod parallel_tests;

pub use auth::{
    actor_for_path, canonical_payload, is_protected_path, sign_request, verify_signed_request,
    AuthError, VerifiedSigner,
};
pub use block::Block;
pub use eth_tx::decode_eth_transfer;
pub use executor::{ExecutorMode, TransactionExecutor};
pub use mempool::Mempool;
pub use nusa_tx::{sign_nusa_tx, NusaTxReceipt, NusaTxV1};
pub use state::{
    resolve_storage_selection, StateSnapshot, StorageSelection, UnbondingEntry, ValidatorStake,
    WorldState,
};
pub mod abi;
pub mod contract;
pub mod governance;
pub mod token;
pub mod upgrade;
