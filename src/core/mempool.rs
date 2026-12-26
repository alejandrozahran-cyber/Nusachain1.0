#![allow(dead_code)]

use super::nusa_tx::{require_pq, NusaTxV1, VERSION_ED25519};
use std::collections::{HashSet, VecDeque};
use tokio::sync::RwLock;

/// Local admission policy, not a consensus/block validity rule.
const MAX_PENDING_BYTES: usize = 64 * 1024 * 1024;

/// Owned proof of local cryptographic verification, not a proof of state-dependent
/// admission. Only this module can construct it; callers get a shared reference
/// to the exact transaction verified. No hash-keyed signature cache or unchecked
/// constructor: a changed payload, signature, or chain must verify again.
pub(crate) struct VerifiedAdmission(NusaTxV1);

impl VerifiedAdmission {
    pub(crate) fn verify(tx: NusaTxV1) -> Result<Self, String> {
        tx.validate_chain_id()?;
        tx.verify_signature()?;
        Ok(Self(tx))
    }

    pub(crate) fn transaction(&self) -> &NusaTxV1 {
        &self.0
    }
}

struct QueuedTx {
    tx: NusaTxV1,
    charge: usize,
}

#[derive(Default)]
struct Pending {
    queue: VecDeque<QueuedTx>,
    hashes: HashSet<String>,
    bytes: usize,
}

pub struct Mempool {
    pending: RwLock<Pending>,
    max_size: usize,
    max_bytes: usize,
}

/// Account for the variable-sized buffers retained by a queued transaction,
/// its hash index, and fixed per-entry storage. This is an admission budget,
/// not an exact allocator/RSS or CPU limit.
fn retained_charge(tx: &NusaTxV1) -> usize {
    let mut bytes = std::mem::size_of::<QueuedTx>()
        .saturating_add(128)
        .saturating_add(tx.from.capacity())
        .saturating_add(tx.to.capacity())
        .saturating_add(tx.hash.capacity().saturating_mul(2))
        .saturating_add(tx.memo.capacity())
        .saturating_add(tx.eth_data.capacity())
        .saturating_add(tx.pq_pubkey.as_ref().map_or(0, Vec::capacity))
        .saturating_add(tx.pq_signature.as_ref().map_or(0, Vec::capacity))
        .saturating_add(
            tx.eth_access_list
                .capacity()
                .saturating_mul(std::mem::size_of::<([u8; 20], Vec<[u8; 32]>)>()),
        );
    for (_, keys) in &tx.eth_access_list {
        bytes = bytes.saturating_add(keys.capacity().saturating_mul(32));
    }
    bytes
}

impl Mempool {
    pub fn new(max_size: usize) -> Self {
        Self::with_limits(max_size, MAX_PENDING_BYTES)
    }

    fn with_limits(max_size: usize, max_bytes: usize) -> Self {
        Self {
            pending: RwLock::new(Pending::default()),
            max_size,
            max_bytes,
        }
    }

    pub async fn add_transaction(&self, tx: NusaTxV1) -> Result<(), String> {
        let charge = retained_charge(&tx);
        if charge > self.max_bytes {
            return Err("Transaction exceeds mempool byte budget".to_string());
        }
        tx.validate_chain_id()?;
        let verified =
            VerifiedAdmission::verify(tx).map_err(|_| "Invalid signature".to_string())?;
        self.add_verified_transaction(verified).await
    }

    /// Consumes proof of verification for this exact, owned transaction.
    /// Admission limits and duplicate checks still run here, not at verification
    /// time. RPC must check committed sender state while holding its guard.
    pub(crate) async fn add_verified_transaction(
        &self,
        verified: VerifiedAdmission,
    ) -> Result<(), String> {
        let tx = verified.0;
        let charge = retained_charge(&tx);
        if charge > self.max_bytes {
            return Err("Transaction exceeds mempool byte budget".to_string());
        }
        // Re-check the current chain/policy after any admission wait, even
        // though process configuration normally remains fixed after startup.
        tx.validate_chain_id()?;
        if require_pq() && tx.version == VERSION_ED25519 {
            return Err("Invalid signature".to_string());
        }

        let mut pending = self.pending.write().await;
        if pending.hashes.contains(&tx.hash) {
            return Err("Transaction already exists".to_string());
        }
        if pending.queue.len() >= self.max_size {
            return Err("Mempool full".to_string());
        }
        let bytes = pending
            .bytes
            .checked_add(charge)
            .filter(|total| *total <= self.max_bytes)
            .ok_or("Mempool byte budget full")?;

        pending.hashes.insert(tx.hash.clone());
        pending.queue.push_back(QueuedTx { tx, charge });
        pending.bytes = bytes;
        Ok(())
    }

    pub async fn get_transactions(&self, count: usize) -> Vec<NusaTxV1> {
        let mut pending = self.pending.write().await;
        let mut result = Vec::new();
        for _ in 0..count.min(pending.queue.len()) {
            if let Some(entry) = pending.queue.pop_front() {
                pending.hashes.remove(&entry.tx.hash);
                pending.bytes -= entry.charge;
                result.push(entry.tx);
            }
        }
        result
    }

    /// Clone up to count pending transactions without removing them.
    pub async fn peek_transactions(&self, count: usize) -> Vec<NusaTxV1> {
        let pending = self.pending.read().await;
        pending
            .queue
            .iter()
            .take(count)
            .map(|entry| entry.tx.clone())
            .collect()
    }

    /// Remove finalized transactions from queue, index and budget together.
    pub async fn remove_transactions(&self, hashes: &[String]) {
        let set: HashSet<&String> = hashes.iter().collect();
        let mut pending = self.pending.write().await;
        let mut released = 0;
        pending.queue.retain(|entry| {
            if set.contains(&entry.tx.hash) {
                released += entry.charge;
                false
            } else {
                true
            }
        });
        for hash in hashes {
            pending.hashes.remove(hash);
        }
        pending.bytes -= released;
    }

    /// Local pending duplicate hint only. The write-side check remains
    /// authoritative; an existing hash does not authenticate another payload.
    pub async fn contains_pending_hash(&self, hash: &str) -> bool {
        self.pending.read().await.hashes.contains(hash)
    }

    /// A pending RPC lookup must not clone the entire queue.
    pub async fn find_transaction(&self, hash: &str) -> Option<NusaTxV1> {
        let pending = self.pending.read().await;
        pending
            .queue
            .iter()
            .find(|entry| entry.tx.hash == hash)
            .map(|entry| entry.tx.clone())
    }

    pub async fn pending_sender_count(&self, sender: &str, sequence: u64) -> u64 {
        let pending = self.pending.read().await;
        pending
            .queue
            .iter()
            .filter(|entry| entry.tx.from == sender && entry.tx.sequence >= sequence)
            .count() as u64
    }

    pub async fn size(&self) -> usize {
        self.pending.read().await.queue.len()
    }

    pub async fn remove_transaction(&self, hash: &str) {
        self.remove_transactions(&[hash.to_string()]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::nusa_tx::{sign_nusa_tx, NUSA_CHAIN_ID};
    use ed25519_dalek::SigningKey;

    fn signed_tx(chain_id: u32) -> NusaTxV1 {
        let sender = SigningKey::from_bytes(&[1; 32]);
        let recipient = SigningKey::from_bytes(&[2; 32]);
        let to = NusaTxV1::address_from_pubkey(&recipient.verifying_key().to_bytes());
        sign_nusa_tx(&sender, to, 1, 1, 0, Vec::new(), chain_id)
    }

    #[tokio::test]
    async fn rejects_transaction_from_another_chain() {
        let mempool = Mempool::new(10);
        let err = mempool
            .add_transaction(signed_tx(NUSA_CHAIN_ID + 1))
            .await
            .unwrap_err();

        assert!(err.contains("Invalid chain_id"));
        assert_eq!(mempool.size().await, 0);
    }

    #[tokio::test]
    async fn mempool_byte_budget_releases_on_every_removal_path() {
        let sender = SigningKey::from_bytes(&[1; 32]);
        let to = NusaTxV1::address_from_pubkey(&[2; 32]);
        let tx1 = sign_nusa_tx(&sender, to.clone(), 1, 1, 0, vec![1; 1024], NUSA_CHAIN_ID);
        let tx2 = sign_nusa_tx(&sender, to, 1, 1, 1, vec![2; 1024], NUSA_CHAIN_ID);
        let max = retained_charge(&tx1).max(retained_charge(&tx2));
        let pool = Mempool::with_limits(10, max);
        pool.add_transaction(tx1.clone()).await.unwrap();
        assert!(pool.add_transaction(tx1.clone()).await.is_err());
        assert!(pool.add_transaction(tx2.clone()).await.is_err());
        assert_eq!(pool.size().await, 1);
        pool.remove_transaction(&tx1.hash).await;
        assert_eq!(pool.size().await, 0);
        pool.add_transaction(tx2.clone()).await.unwrap();
        assert_eq!(pool.get_transactions(1).await[0].hash, tx2.hash);
        pool.add_transaction(tx1.clone()).await.unwrap();
        pool.remove_transactions(&[tx1.hash.clone()]).await;
        assert_eq!(pool.pending.read().await.bytes, 0);
        pool.add_transaction(tx2).await.unwrap();
    }

    #[tokio::test]
    async fn verified_admission_binds_payload_and_rechecks_queue_limits() {
        let tx = signed_tx(NUSA_CHAIN_ID);
        let mut changed = tx.clone();
        changed.amount += 1;
        // Identical claimed hash is not authority to skip signature verification.
        assert_eq!(changed.hash, tx.hash);
        assert!(VerifiedAdmission::verify(changed).is_err());

        let mut changed = tx.clone();
        changed.signature[0] ^= 1;
        assert!(VerifiedAdmission::verify(changed).is_err());
        assert!(VerifiedAdmission::verify(signed_tx(NUSA_CHAIN_ID + 1)).is_err());

        let pool = Mempool::with_limits(1, retained_charge(&tx));
        let proof1 = VerifiedAdmission::verify(tx.clone()).unwrap();
        let proof2 = VerifiedAdmission::verify(tx.clone()).unwrap();
        assert!(!pool.contains_pending_hash(&tx.hash).await);
        pool.add_verified_transaction(proof1).await.unwrap();
        assert!(pool.contains_pending_hash(&tx.hash).await);
        // Both proofs are genuine; only one may be admitted.
        assert_eq!(
            pool.add_verified_transaction(proof2).await.unwrap_err(),
            "Transaction already exists"
        );
        assert_eq!(pool.get_transactions(1).await[0].hash, tx.hash);
        assert!(!pool.contains_pending_hash(&tx.hash).await);
        pool.add_verified_transaction(VerifiedAdmission::verify(tx.clone()).unwrap())
            .await
            .unwrap();
        pool.remove_transactions(&[tx.hash.clone()]).await;
        assert!(!pool.contains_pending_hash(&tx.hash).await);
        assert_eq!(pool.pending.read().await.bytes, 0);
    }

    #[tokio::test]
    async fn verified_pq_admission_still_rejects_corrupted_pq_signature() {
        use crate::core::nusa_tx::sign_nusa_tx_pq;
        let sender = SigningKey::from_bytes(&[5; 32]);
        let (pk, sk) = zrax_pq_signatures::ml_dsa_44::keypair().unwrap();
        let tx = sign_nusa_tx_pq(
            &sender,
            &pk,
            &sk,
            NusaTxV1::address_from_pubkey(&[6; 32]),
            1,
            1,
            0,
            Vec::new(),
            NUSA_CHAIN_ID,
        )
        .unwrap();
        let mut changed = tx.clone();
        changed.pq_signature.as_mut().unwrap()[0] ^= 1;
        assert_eq!(changed.hash, tx.hash);
        assert!(VerifiedAdmission::verify(changed).is_err());
        let pool = Mempool::new(1);
        pool.add_verified_transaction(VerifiedAdmission::verify(tx).unwrap())
            .await
            .unwrap();
        assert_eq!(pool.size().await, 1);
    }

    #[tokio::test]
    async fn accepts_transaction_for_nusa_chain() {
        let mempool = Mempool::new(10);
        mempool
            .add_transaction(signed_tx(NUSA_CHAIN_ID))
            .await
            .unwrap();

        assert_eq!(mempool.size().await, 1);
    }
}
