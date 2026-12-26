//! Internal read-only rollup audit pagination. This is a node-local
//! observation, NOT a data-availability proof or a consensus commitment.
use super::*;
use serde_json::{json, Value};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::atomic::Ordering;

const MAX_CURSOR_BYTES: usize = 1_024;
const MAX_ROOT_BYTES: usize = 256;
const MAX_ROWS: usize = 16;
const MAX_TX_SCAN: usize = 256;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
const ROW_BUDGET: usize = MAX_PAGE_BYTES - 16 * 1024;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Section {
    #[default]
    Manifest,
    Transactions,
    PrestateBalances,
    PrestateStorage,
}

/// All IDs/cursors are strings on the wire to avoid lossy u128 JSON decoding.
/// Snapshot tokens are opaque consistency markers, not authentication.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollupAuditQuery {
    rollup_id: String,
    batch_id: String,
    #[serde(default)]
    section: Section,
    #[serde(default)]
    snapshot: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
}

type PageError = (u16, &'static str);

impl RollupService {
    /// Saturation disables pagination permanently for this process rather
    /// than wrapping a cursor. It never interrupts a consensus mutation.
    pub(super) fn invalidate_audit_pages(&self) {
        // Preserve the older stable atomic API for compatible toolchains.
        #[allow(deprecated)]
        let _ =
            self.audit_revision
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |revision| {
                    revision.checked_add(1)
                });
    }

    /// Called by an internal-key GET handler while the outer committed
    /// read guard is held. Also acquire the service mutation gate without
    /// waiting, so direct local mutation or async escrow work cannot mix
    /// states. No snapshot clone/cache, proof or committed state change.
    pub fn audit_replay_page(
        &self,
        query: RollupAuditQuery,
        tip_height: u128,
        tip_hash: &str,
    ) -> Result<(u16, Vec<u8>), PageError> {
        if query.rollup_id.is_empty()
            || query.rollup_id.len() > 256
            || query.batch_id.is_empty()
            || query.batch_id.len() > 39
            || !query.batch_id.bytes().all(|b| b.is_ascii_digit())
            || query.snapshot.as_ref().is_some_and(|s| s.len() > 320)
            || query
                .cursor
                .as_ref()
                .is_some_and(|s| s.len() > MAX_CURSOR_BYTES)
            || (query.cursor.is_some() && query.snapshot.is_none())
            || (query.section == Section::Manifest && query.cursor.is_some())
        {
            return Err((400, "invalid audit page parameters"));
        }
        let batch_id: u128 = query
            .batch_id
            .parse()
            .map_err(|_| (400, "invalid batch id"))?;
        if batch_id == 0 {
            return Err((400, "invalid batch id"));
        }
        if tip_hash.is_empty() || tip_hash.len() > 128 {
            return Err((503, "committed tip unavailable"));
        }
        // Do not use try_mutation_guard: a reader must not change revision.
        let _guard = self
            .mutation_lock
            .try_lock()
            .map_err(|_| (503, "rollup state busy; retry"))?;
        let revision = self.audit_revision.load(Ordering::Relaxed);
        if revision == u64::MAX {
            return Err((503, "audit cursor epoch exhausted"));
        }
        let snapshot = format!(
            "{:032x}:{:016x}:{}:{}",
            self.audit_instance, revision, tip_height, tip_hash
        );
        if query.snapshot.as_ref().is_some_and(|old| old != &snapshot) {
            return Err((409, "audit snapshot stale; restart all sections"));
        }
        let rollups = self
            .rollups
            .lock()
            .map_err(|_| (503, "rollup state unavailable"))?;
        let rollup = rollups
            .get(&query.rollup_id)
            .ok_or((404, "rollup not found"))?;
        let mut result = json!({
            "version": 1,
            "snapshot": snapshot,
            "tip_height": tip_height.to_string(),
            "tip_hash": tip_hash,
            "rollup_id": query.rollup_id,
            "batch_id": batch_id.to_string(),
            "section": query.section,
            "retention": {
                "enabled": self.history_retention.enabled(),
                "retention_secs": self.history_retention.retention_secs,
                "max_retained_batches": self.history_retention.max_retained_batches,
                "pruned_through_batch_id": rollup.pruned_through_batch_id.to_string(),
                "next_batch_id": rollup.next_batch_id.to_string(),
                "retained_batches": rollup.batches.len(),
            },
            "scope": "node_local_retained_data_not_cryptographic_availability",
            "coverage": "not_retained",
            "batch": null,
            "rows": [],
            "next_cursor": null,
            "section_exhausted": false,
        });
        // Restore checks strict order; live create/prune preserve it.
        let batch = match rollup
            .batches
            .binary_search_by_key(&batch_id, |b| b.batch_id)
        {
            Ok(i) => &rollup.batches[i],
            Err(_) if batch_id <= rollup.pruned_through_batch_id => {
                result["coverage"] = json!("pruned");
                return encode_response(410, result);
            }
            Err(_) => return encode_response(404, result),
        };
        let prestate = batch.pre_batch_state.as_ref();
        result["coverage"] = json!(if batch.reverted {
            "reverted_inputs_not_guaranteed"
        } else {
            "retained_unverified"
        });
        result["batch"] = json!({
            "tx_count": batch.tx_count,
            "rollup_type": rollup.rollup_type,
            "timestamp": batch.timestamp.to_string(),
            "challenge_period_end": batch.challenge_period_end.to_string(),
            "finalized": batch.finalized,
            "reverted": batch.reverted,
            "previous_root": bounded_root(&batch.prev_state_root),
            "claimed_root": bounded_root(&batch.state_root),
            "prestate_present": prestate.is_some(),
            "prestate_balance_count": prestate.map(|s| s.balances.len()),
            "prestate_storage_count": prestate.map(|s| s.storage.len()),
            "transaction_vector_length": rollup.transactions.len(),
        });
        if query.section == Section::Manifest {
            result["section_exhausted"] = json!(true);
            return encode_response(200, result);
        }
        // Fraud rollback can reassign inputs to pending/new batches;
        // never describe that history as a complete replay input.
        if batch.reverted {
            return encode_response(409, result);
        }
        if batch.tx_count == 0 || batch.tx_count > MAX_BATCH_TXS {
            result["coverage"] = json!("invalid_retained_batch_count");
            return encode_response(422, result);
        }
        let page = match query.section {
            Section::Transactions => transaction_page(rollup, batch_id, query.cursor.as_deref())?,
            Section::PrestateBalances | Section::PrestateStorage => {
                let Some(prestate) = prestate else {
                    result["coverage"] = json!("prestate_unavailable");
                    return encode_response(409, result);
                };
                let map = if query.section == Section::PrestateBalances {
                    &prestate.balances
                } else {
                    &prestate.storage
                };
                map_page(map, query.cursor.as_deref())?
            }
            Section::Manifest => unreachable!("already returned"),
        };
        result["rows"] = json!(page.rows);
        result["section_exhausted"] = json!(page.next_cursor.is_none());
        result["next_cursor"] = json!(page.next_cursor);
        // Exhaustion is only the end of THIS retained section. Clients
        // must compare tx/prestate counts and independently replay roots.
        encode_response(200, result)
    }
}

fn bounded_root(root: &str) -> Value {
    json!({
        "value": (root.len() <= MAX_ROOT_BYTES).then_some(root),
        "byte_length": root.len(),
        "redacted": root.len() > MAX_ROOT_BYTES,
    })
}

struct Page {
    rows: Vec<Value>,
    next_cursor: Option<String>,
}

/// Track actual serialized bytes, retaining margin for bounded metadata.
fn push_row(rows: &mut Vec<Value>, used: &mut usize, row: Value) -> Result<bool, PageError> {
    let bytes = serde_json::to_vec(&row).map_err(|_| (500, "audit row encode failed"))?;
    let Some(new_used) = used.checked_add(bytes.len() + 1) else {
        return Err((422, "audit row too large"));
    };
    if new_used > ROW_BUDGET {
        if rows.is_empty() {
            return Err((422, "audit row exceeds page budget"));
        }
        return Ok(false);
    }
    *used = new_used;
    rows.push(row);
    Ok(true)
}

fn transaction_page(
    rollup: &Rollup,
    batch_id: u128,
    cursor: Option<&str>,
) -> Result<Page, PageError> {
    let len = rollup.transactions.len();
    let mut index = match cursor {
        Some(raw) if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => raw
            .parse::<usize>()
            .map_err(|_| (400, "invalid transaction cursor"))?,
        Some(_) => return Err((400, "invalid transaction cursor")),
        None => 0,
    };
    if index > len {
        return Err((400, "invalid transaction cursor"));
    }
    let end = index.saturating_add(MAX_TX_SCAN).min(len);
    let mut rows = Vec::new();
    let mut used = 0usize;
    while index < end && rows.len() < MAX_ROWS {
        let tx = &rollup.transactions[index];
        if tx.batch_id == batch_id {
            if tx.tx_hash.len() > 256
                || tx.from.len() > MAX_L2_ADDRESS_LEN
                || tx.to.len() > MAX_L2_ADDRESS_LEN
                || tx.data.len() > MAX_TX_DATA_BYTES
                || tx.reverted_pending
            {
                return Err((422, "retained transaction unavailable or oversized"));
            }
            // Include exact ordered replay inputs only; do not include
            // claimed execution outputs as evidence for a verifier.
            let row = json!({
                "source_index": index,
                "tx_hash": tx.tx_hash,
                "from": tx.from,
                "to": tx.to,
                "value": tx.value.to_string(),
                "data_hex": hex::encode(&tx.data),
            });
            if !push_row(&mut rows, &mut used, row)? {
                break;
            }
        }
        index += 1;
    }
    Ok(Page {
        rows,
        next_cursor: (index < len).then(|| index.to_string()),
    })
}

fn map_page(map: &BTreeMap<String, String>, cursor: Option<&str>) -> Result<Page, PageError> {
    let lower = match cursor {
        Some(key) if map.contains_key(key) => Excluded(key.to_owned()),
        Some(_) => return Err((400, "invalid prestate cursor")),
        None => Unbounded,
    };
    let mut iter = map.range((lower, Unbounded)).peekable();
    let mut rows = Vec::new();
    let mut used = 0usize;
    let mut last: Option<String> = None;
    while rows.len() < MAX_ROWS {
        let Some((key, value)) = iter.peek().copied() else {
            break;
        };
        // Legacy snapshot entries may exceed normal VM output limits.
        // Refuse incomplete coverage instead of truncating or skipping.
        if key.len() > MAX_CURSOR_BYTES || value.len() > nusa_vm::MAX_L2_OUTPUT_BYTES {
            return Err((422, "prestate entry unavailable or oversized"));
        }
        if !push_row(&mut rows, &mut used, json!({"key": key, "value": value}))? {
            break;
        }
        last = Some(key.clone());
        iter.next();
    }
    Ok(Page {
        rows,
        next_cursor: if iter.peek().is_some() { last } else { None },
    })
}

fn encode_response(status: u16, value: Value) -> Result<(u16, Vec<u8>), PageError> {
    let bytes = serde_json::to_vec(&value).map_err(|_| (500, "audit page encode failed"))?;
    if bytes.len() > MAX_PAGE_BYTES {
        return Err((422, "audit page exceeds response budget"));
    }
    Ok((status, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_rollup() -> RollupService {
        let svc = RollupService::new(Arc::new(WorldState::new_in_memory()));
        // Isolated fixture: intentionally includes unrelated transactions
        // before retained input; no execution or value movement.
        let mut rollup = Rollup {
            rollup_id: "r".into(),
            rollup_type: RollupType::Optimistic,
            name: "fixture".into(),
            operator: "seq".into(),
            state_root: "root".into(),
            transactions: Vec::new(),
            batches: vec![RollupBatch {
                batch_id: 2,
                tx_count: 20,
                prev_state_root: "previous".into(),
                state_root: "claimed".into(),
                proof: None,
                timestamp: 0,
                finalized: false,
                challenge_period_end: CHALLENGE_PERIOD_SECS,
                pre_batch_state: Some(L2StateSnapshot {
                    balances: (0..20)
                        .map(|i| (format!("address-{i:02}"), (u128::MAX - i).to_string()))
                        .collect(),
                    storage: (0..20)
                        .map(|i| (format!("key-{i:02}"), format!("data-{i}")))
                        .collect(),
                }),
                reverted: false,
            }],
            active: true,
            deposit_log: vec![],
            withdraw_log: vec![],
            next_batch_id: 3,
            pruned_through_batch_id: 1,
        };
        for i in 0..(MAX_TX_SCAN + 20) {
            rollup.transactions.push(RollupTransaction {
                tx_hash: format!("tx-{i}"),
                from: "alice".into(),
                to: "bob".into(),
                value: u128::MAX,
                data: vec![0, 255],
                batch_id: if i < MAX_TX_SCAN { 0 } else { 2 },
                execution_output: Some("not evidence".into()),
                fuel_consumed: 0,
                reverted_pending: false,
            });
        }
        svc.rollups.lock().unwrap().insert("r".into(), rollup);
        svc
    }

    fn query(
        section: Section,
        snapshot: Option<String>,
        cursor: Option<String>,
    ) -> RollupAuditQuery {
        RollupAuditQuery {
            rollup_id: "r".into(),
            batch_id: "2".into(),
            section,
            snapshot,
            cursor,
        }
    }

    fn page(svc: &RollupService, query: RollupAuditQuery) -> (u16, Value) {
        let (status, bytes) = svc.audit_replay_page(query, 42, "tip").unwrap();
        assert!(bytes.len() <= MAX_PAGE_BYTES);
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[test]
    fn bounded_sparse_transaction_pages_and_keyset_prestate_are_exact() {
        let svc = test_rollup();
        let before = svc.snapshot();
        let (status, manifest) = page(&svc, query(Section::Manifest, None, None));
        assert_eq!(status, 200);
        let token = manifest["snapshot"].as_str().unwrap().to_owned();
        assert_eq!(manifest["batch"]["tx_count"], 20);
        assert_eq!(manifest["batch"]["prestate_balance_count"], 20);
        let (_, empty) = page(
            &svc,
            query(Section::Transactions, Some(token.clone()), None),
        );
        assert!(empty["rows"].as_array().unwrap().is_empty());
        assert_eq!(empty["next_cursor"], MAX_TX_SCAN.to_string());
        assert_eq!(empty["section_exhausted"], false);
        let (_, first) = page(
            &svc.clone(),
            query(
                Section::Transactions,
                Some(token.clone()),
                Some(MAX_TX_SCAN.to_string()),
            ),
        );
        let rows = first["rows"].as_array().unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(rows[0]["source_index"], MAX_TX_SCAN);
        assert_eq!(rows[0]["value"], u128::MAX.to_string());
        assert_eq!(rows[0]["data_hex"], "00ff");
        assert!(rows[0].get("execution_output").is_none());
        let (_, last) = page(
            &svc,
            query(
                Section::Transactions,
                Some(token.clone()),
                Some(first["next_cursor"].as_str().unwrap().to_owned()),
            ),
        );
        assert_eq!(last["rows"].as_array().unwrap().len(), 4);
        assert_eq!(last["section_exhausted"], true);
        for section in [Section::PrestateBalances, Section::PrestateStorage] {
            let (_, first) = page(&svc, query(section, Some(token.clone()), None));
            assert_eq!(first["rows"].as_array().unwrap().len(), MAX_ROWS);
            let (_, last) = page(
                &svc,
                query(
                    section,
                    Some(token.clone()),
                    Some(first["next_cursor"].as_str().unwrap().to_owned()),
                ),
            );
            assert_eq!(last["rows"].as_array().unwrap().len(), 4);
            assert!(last["next_cursor"].is_null());
        }
        assert_eq!(
            svc.snapshot(),
            before,
            "audit read must not change consensus snapshot"
        );
    }

    #[test]
    fn cursor_fails_closed_after_mutation_restore_tip_change_or_wrong_generation() {
        let svc = test_rollup();
        let (_, manifest) = page(&svc, query(Section::Manifest, None, None));
        let token = manifest["snapshot"].as_str().unwrap().to_owned();
        assert_eq!(
            svc.audit_replay_page(
                query(Section::Transactions, Some(token.clone()), None),
                43,
                "tip2"
            )
            .unwrap_err()
            .0,
            409
        );
        assert_eq!(
            svc.audit_replay_page(
                query(Section::Transactions, None, Some("1".into())),
                42,
                "tip"
            )
            .unwrap_err()
            .0,
            400
        );
        assert_eq!(
            svc.audit_replay_page(
                query(
                    Section::Transactions,
                    Some(token.clone()),
                    Some("999999".into())
                ),
                42,
                "tip"
            )
            .unwrap_err()
            .0,
            400
        );
        // Even a failed acquired mutation invalidates cursors; no
        // observer can continue through a partially observed attempt.
        assert!(svc
            .create_batch("missing".into(), 1, String::new(), Some("seq"))
            .is_err());
        assert_eq!(
            svc.audit_replay_page(query(Section::Transactions, Some(token), None), 42, "tip")
                .unwrap_err()
                .0,
            409
        );
        let other = test_rollup();
        let (_, manifest) = page(&svc, query(Section::Manifest, None, None));
        let token = manifest["snapshot"].as_str().unwrap().to_owned();
        assert_eq!(
            other
                .audit_replay_page(query(Section::Transactions, Some(token), None), 42, "tip")
                .unwrap_err()
                .0,
            409
        );
        let _busy = svc.mutation_lock.try_lock().unwrap();
        assert_eq!(
            svc.audit_replay_page(query(Section::Manifest, None, None), 42, "tip")
                .unwrap_err()
                .0,
            503
        );
    }

    #[test]
    fn retention_and_missing_prestate_or_reverted_inputs_are_not_empty_success() {
        let svc = test_rollup();
        let mut pruned = query(Section::Manifest, None, None);
        pruned.batch_id = "1".into();
        let (status, body) = page(&svc, pruned);
        assert_eq!(status, 410);
        assert_eq!(body["coverage"], "pruned");
        assert_eq!(body["retention"]["pruned_through_batch_id"], "1");
        let mut unknown = query(Section::Manifest, None, None);
        unknown.batch_id = "3".into();
        let (status, body) = page(&svc, unknown);
        assert_eq!(status, 404);
        assert_eq!(body["coverage"], "not_retained");
        // Fixture-only modifications; production mutations invalidate
        // through their shared service gate.
        {
            let mut rollups = svc.rollups.lock().unwrap();
            rollups.get_mut("r").unwrap().batches[0].pre_batch_state = None;
        }
        let (status, body) = page(&svc, query(Section::PrestateStorage, None, None));
        assert_eq!(status, 409);
        assert_eq!(body["coverage"], "prestate_unavailable");
        {
            let mut rollups = svc.rollups.lock().unwrap();
            let batch = &mut rollups.get_mut("r").unwrap().batches[0];
            batch.reverted = true;
            batch.state_root = "r".repeat(MAX_ROOT_BYTES + 1);
        }
        let (status, body) = page(&svc, query(Section::Transactions, None, None));
        assert_eq!(status, 409);
        assert_eq!(body["coverage"], "reverted_inputs_not_guaranteed");
        assert_eq!(body["batch"]["claimed_root"]["redacted"], true);
        assert!(body["batch"]["claimed_root"]["value"].is_null());
    }

    #[test]
    fn response_budget_never_truncates_a_replay_input() {
        let svc = test_rollup();
        {
            let mut rollups = svc.rollups.lock().unwrap();
            let rollup = rollups.get_mut("r").unwrap();
            for tx in &mut rollup.transactions[MAX_TX_SCAN..] {
                tx.data = vec![255; MAX_TX_DATA_BYTES];
            }
        }
        let (_, manifest) = page(&svc, query(Section::Manifest, None, None));
        let token = manifest["snapshot"].as_str().unwrap().to_owned();
        let (_, body) = page(
            &svc,
            query(
                Section::Transactions,
                Some(token.clone()),
                Some(MAX_TX_SCAN.to_string()),
            ),
        );
        let rows = body["rows"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < MAX_ROWS);
        assert_eq!(
            rows[0]["data_hex"].as_str().unwrap().len(),
            MAX_TX_DATA_BYTES * 2
        );
        assert_eq!(body["next_cursor"], (MAX_TX_SCAN + rows.len()).to_string());
        {
            let mut rollups = svc.rollups.lock().unwrap();
            rollups.get_mut("r").unwrap().transactions[MAX_TX_SCAN]
                .data
                .push(1);
        }
        assert_eq!(
            svc.audit_replay_page(
                query(
                    Section::Transactions,
                    Some(token),
                    Some(MAX_TX_SCAN.to_string())
                ),
                42,
                "tip"
            )
            .unwrap_err()
            .0,
            422
        );
    }
}
