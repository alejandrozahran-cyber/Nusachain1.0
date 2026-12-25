//! Batched vs sequential equivalence demo on a real in-memory state:
//! same tx set, same receipts, same final balances/sequences.
//!
//! Run: cargo run --example test_batched_simple

use ed25519_dalek::SigningKey;
use nusa_chain::core::executor::TransactionExecutor;
use nusa_chain::core::executor_batched::BatchedExecutor;
use nusa_chain::core::state::WorldState;
use nusa_chain::core::{sign_nusa_tx, NusaTxV1};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let alice_key = SigningKey::from_bytes(&[51u8; 32]);
    let bob_key = SigningKey::from_bytes(&[52u8; 32]);
    let alice = NusaTxV1::address_from_pubkey(&alice_key.verifying_key().to_bytes());
    let bob = NusaTxV1::address_from_pubkey(&bob_key.verifying_key().to_bytes());
    let txs: Vec<NusaTxV1> = (0..100u64)
        .map(|seq| sign_nusa_tx(&alice_key, bob.clone(), 10, 1, seq, vec![], 1_313_376_900))
        .collect();

    let seq_state = Arc::new(WorldState::new_in_memory());
    seq_state.create_account(alice.clone(), 100_000).await;
    let seq = TransactionExecutor::new(Arc::clone(&seq_state))
        .execute_batch(txs.clone(), 1)
        .await;

    let bat_state = Arc::new(WorldState::new_in_memory());
    bat_state.create_account(alice.clone(), 100_000).await;
    let bat = BatchedExecutor::new(Arc::clone(&bat_state))
        .execute_batched(txs, 1)
        .await;

    assert_eq!(
        seq.iter().map(|r| r.status).collect::<Vec<_>>(),
        bat.iter().map(|r| r.status).collect::<Vec<_>>()
    );
    assert_eq!(
        seq_state.get_balance(&alice).await,
        bat_state.get_balance(&alice).await
    );
    assert_eq!(
        seq_state.get_balance(&bob).await,
        bat_state.get_balance(&bob).await
    );
    assert_eq!(
        seq_state.get_sequence(&alice).await,
        bat_state.get_sequence(&alice).await
    );
    println!(
        "OK: {} txs, sequential == batched (receipts, balances, sequences)",
        seq.len()
    );
}
