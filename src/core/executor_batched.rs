//! Batched executor: load touched accounts once, execute in memory
//! with sequential semantics, persist modified accounts once.
//!
//! Revived from quarantine 2026-12-20 (de-quarantine batch 2). The old
//! version returned optimistic success receipts without applying
//! anything. This version's receipts come from real execution against
//! [`BatchedStateManager`], whose semantics mirror
//! `WorldState::apply_nusa_tx` exactly; equivalence with the
//! sequential [`TransactionExecutor`] is tested below on the same tx
//! set, including failing transactions.
//!
//! Like `TransactionExecutor::execute`, this does not verify
//! signatures; verification happens upstream (admission/mempool) or
//! via `ExtremeExecutor`'s parallel verification phase.
//!
//! [`TransactionExecutor`]: super::executor::TransactionExecutor

use super::nusa_tx::{NusaTxReceipt, NusaTxV1};
use super::state::WorldState;
use super::state_batched::BatchedStateManager;
use chrono::Utc;
use std::collections::HashSet;
use std::sync::Arc;

pub struct BatchedExecutor {
    state: Arc<WorldState>,
}

impl BatchedExecutor {
    pub fn new(state: Arc<WorldState>) -> Self {
        Self { state }
    }

    pub async fn execute_batched(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
    ) -> Vec<NusaTxReceipt> {
        self.execute_batched_at(transactions, block_number, Utc::now().timestamp())
            .await
    }

    pub async fn execute_batched_at(
        &self,
        transactions: Vec<NusaTxV1>,
        block_number: u64,
        block_ts: i64,
    ) -> Vec<NusaTxReceipt> {
        // Batch 73: optimistic/batched models only know native
        // transfers; a batch touching the EVM executes
        // sequentially so every mode matches sequential results.
        if crate::core::evm_state::batch_may_touch_evm(&self.state, &transactions).await {
            return crate::core::evm_state::execute_batch_sequential(
                &self.state,
                &transactions,
                block_number,
                block_ts,
            )
            .await;
        }
        let addrs: Vec<String> = transactions
            .iter()
            .flat_map(|tx| [tx.from.clone(), tx.to.clone()])
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut manager = BatchedStateManager::new(Arc::clone(&self.state));
        manager.batch_load(addrs).await;

        // Deterministic sequential order — same order the sequential
        // executor would apply, so outcomes are identical.
        let receipts = transactions
            .iter()
            .map(|tx| match manager.apply_tx(tx) {
                Ok(()) => NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: true,
                    error: None,
                    ts: block_ts,
                    fee_charged: true,
                },
                Err(e) => NusaTxReceipt {
                    tx_hash: tx.hash.clone(),
                    height: block_number as u128,
                    status: false,
                    error: Some(format!("Execution failed: {e}")),
                    ts: block_ts,
                    fee_charged: false,
                },
            })
            .collect();
        manager.batch_commit().await;
        receipts
    }
}

#[cfg(test)]
pub(crate) mod equivalence {
    use super::*;
    use crate::core::executor::TransactionExecutor;
    use crate::core::sign_nusa_tx;
    use ed25519_dalek::SigningKey;

    pub struct Fixture {
        pub alice: String,
        pub bob: String,
        pub carol: String,
        pub txs: Vec<NusaTxV1>,
    }

    /// Mixed tx set: valid transfers, a wrong-sequence failure, an
    /// insufficient-balance failure, a self-transfer, and a transfer
    /// to a brand-new account.
    pub fn fixture() -> Fixture {
        let alice_key = SigningKey::from_bytes(&[21u8; 32]);
        let bob_key = SigningKey::from_bytes(&[22u8; 32]);
        let carol_key = SigningKey::from_bytes(&[23u8; 32]);
        let alice = NusaTxV1::address_from_pubkey(&alice_key.verifying_key().to_bytes());
        let bob = NusaTxV1::address_from_pubkey(&bob_key.verifying_key().to_bytes());
        let carol = NusaTxV1::address_from_pubkey(&carol_key.verifying_key().to_bytes());
        let chain = 1_313_376_900;
        let txs = vec![
            sign_nusa_tx(&alice_key, bob.clone(), 100, 2, 0, vec![], chain),
            sign_nusa_tx(&bob_key, carol.clone(), 30, 1, 0, vec![], chain),
            // Wrong sequence for alice (expected 1): must fail.
            sign_nusa_tx(&alice_key, carol.clone(), 10, 1, 7, vec![], chain),
            sign_nusa_tx(&alice_key, alice.clone(), 50, 3, 1, vec![], chain), // self
            // Carol cannot afford this: must fail.
            sign_nusa_tx(&carol_key, alice.clone(), 10_000, 1, 0, vec![], chain),
            sign_nusa_tx(
                &carol_key,
                "brand-new-account".to_string(),
                5,
                1,
                0,
                vec![],
                chain,
            ),
        ];
        Fixture {
            alice,
            bob,
            carol,
            txs,
        }
    }

    pub async fn seeded_state(f: &Fixture) -> Arc<WorldState> {
        let state = Arc::new(WorldState::new_in_memory());
        state.create_account(f.alice.clone(), 1_000).await;
        state.create_account(f.bob.clone(), 500).await;
        state.create_account(f.carol.clone(), 100).await;
        state
    }

    pub async fn snapshot(
        state: &WorldState,
        f: &Fixture,
    ) -> Vec<(String, Option<u128>, Option<u64>)> {
        let mut out = Vec::new();
        for addr in [&f.alice, &f.bob, &f.carol, &"brand-new-account".to_string()] {
            out.push((
                addr.clone(),
                state.get_balance(addr).await,
                state.get_sequence(addr).await,
            ));
        }
        out
    }

    pub fn statuses(receipts: &[NusaTxReceipt]) -> Vec<bool> {
        receipts.iter().map(|r| r.status).collect()
    }

    #[tokio::test]
    async fn batched_matches_sequential_exactly() {
        let f = fixture();
        let seq_state = seeded_state(&f).await;
        let seq_receipts = TransactionExecutor::new(Arc::clone(&seq_state))
            .execute_batch(f.txs.clone(), 1)
            .await;

        let bat_state = seeded_state(&f).await;
        let bat_receipts = BatchedExecutor::new(Arc::clone(&bat_state))
            .execute_batched_at(f.txs.clone(), 1, 0)
            .await;

        assert_eq!(statuses(&bat_receipts), statuses(&seq_receipts));
        assert_eq!(
            statuses(&bat_receipts),
            vec![true, true, false, true, false, true]
        );
        assert_eq!(
            snapshot(&bat_state, &f).await,
            snapshot(&seq_state, &f).await
        );
    }
}
