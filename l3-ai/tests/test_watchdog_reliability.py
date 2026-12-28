"""Layer-3 watchdog regression tests with isolated synthetic node responses."""
import hashlib
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auditor
import nusa_client


def sample(rid="r1", bid=1, claimed_root="f" * 64, previous="genesis_root"):
    return {
        "rollup_id": rid, "rollup_type": "Optimistic", "active": True,
        "state_root": claimed_root, "pruned_through_batch_id": bid - 1, "next_batch_id": bid + 1,
        "batches": [{"batch_id": bid, "state_root": claimed_root,
                     "prev_state_root": previous, "tx_count": 1,
                     "timestamp": 1800000000, "challenge_period_end": 1800000000 + auditor.OPTIMISTIC_CHALLENGE_SECS,
                     "finalized": False, "reverted": False,
                     "pre_batch_state": {"balances": {"alice": 10}, "storage": {}}}],
        "transactions": [{"batch_id": bid, "tx_hash": f"tx-{bid}", "from": "alice",
                          "to": "bob", "value": 1, "data": []}],
    }


class WatchdogReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("09" * 32), dry_run=False)
        self.dog = auditor.RollupWatchdogAuditor(self.client)
        self.clock = [100.0]
        self.dog._clock = lambda: self.clock[0]
        self.client.submit_fraud_proof = mock.Mock(return_value={"success": True})


    def test_impossible_admitted_transaction_observation_never_submits(self):
        variants = (
            ("negative", {"value": -1}),
            ("reverted", {"reverted_pending": True}),
            ("bad reverted marker", {"reverted_pending": "false"}),
            ("oversized recipient", {"to": "é"*129}),
            ("system recipient", {"to": "system:rollup:fixture"}),
            ("oversized raw data", {"data": [0]*(256*1024+1)}),
        )
        for label, changes in variants:
            with self.subTest(label=label):
                rollup=sample("invalid-"+label.replace(" ","-"))
                rollup["transactions"][0].update(changes)
                self.client.list_rollups=lambda:[rollup]
                self.client.submit_fraud_proof.reset_mock()
                result=self.dog.scan_and_challenge()
                self.assertFalse(result["coverage_complete"])
                self.assertEqual(result["challenge_attempts"],0)
                self.client.submit_fraud_proof.assert_not_called()
                self.assertTrue(result["coverage_limitations"])

    def test_later_invalid_observation_cannot_hide_behind_earlier_overdraft(self):
        rollup=sample("mixed-inputs")
        rollup["batches"][0]["tx_count"]=2
        rollup["transactions"][0]["value"]=999
        rollup["transactions"].append({**rollup["transactions"][0],"tx_hash":"different","value":-1})
        self.client.list_rollups=lambda:[rollup]
        result=self.dog.scan_and_challenge()
        self.assertEqual(result["challenge_attempts"],0)
        self.assertTrue(result["coverage_limitations"])
        self.client.submit_fraud_proof.assert_not_called()

    def test_direct_recompute_refuses_duplicate_transaction_identity(self):
        rollup=sample()
        batch=rollup["batches"][0]
        tx=rollup["transactions"][0]
        with self.assertRaises(auditor.ReplayCoverageLimit):
            self.dog._recompute_batch_root(batch["prev_state_root"],batch["pre_batch_state"],[tx,dict(tx)])

    def test_list_error_not_mistaken_for_no_rollups(self):
        self.client.list_rollups = mock.Mock(side_effect=RuntimeError("sensitive upstream detail"))
        summary = self.dog.scan_and_challenge()
        self.assertEqual(summary["error"], "rollup_snapshot_unavailable")
        self.assertFalse(summary["coverage_complete"])
        self.assertFalse(summary["anomalies"])
        self.assertNotIn("sensitive", json.dumps(self.dog.status()))
        self.client.submit_fraud_proof.assert_not_called()

    def test_incomplete_history_and_wasm_uncertainty_never_trigger_live_challenge(self):
        incomplete = sample("incomplete")
        incomplete["transactions"] = []
        wasm = sample("wasm")
        wasm["transactions"][0]["data"] = [0, 97, 115, 109]
        wasm["transactions"][0]["execution_output"] = "ok:42"
        missing = sample("missing")
        del missing["batches"][0]["pre_batch_state"]
        self.client.list_rollups = lambda: [incomplete, wasm, missing]
        summary = self.dog.scan_and_challenge()
        self.assertEqual(len(summary["anomalies"]), 2)
        self.assertTrue(all(not row["challenge_eligible"] for row in summary["anomalies"]))
        self.assertIn("incomplete_transaction_history", [x["reason"] for x in summary["coverage_limitations"]])
        self.assertIn("wasm_execution_output_used_not_independent_vm", [x["reason"] for x in summary["coverage_limitations"]])
        self.client.submit_fraud_proof.assert_not_called()

    def test_malformed_rollup_does_not_hide_other_rollup(self):
        bad = sample("bad")
        bad["transactions"][0]["batch_id"] = "1.2"
        broken_replay = sample("broken")
        broken_replay["transactions"][0]["data"] = [256]
        self.client.list_rollups = lambda: [bad, broken_replay, sample("good")]
        summary = self.dog.scan_and_challenge()
        self.assertEqual([x["rollup_id"] for x in summary["challenges"]], ["good"])
        self.assertFalse(summary["coverage_complete"])
        self.assertIn("malformed_rollup_history", [x["reason"] for x in summary["coverage_limitations"]])
        self.assertFalse(summary["error"])

    def test_duplicate_rollup_identifiers_are_all_skipped(self):
        self.client.list_rollups = lambda: [sample("duplicate"), sample("duplicate"), sample("other")]
        summary = self.dog.scan_and_challenge()
        self.assertEqual([x["rollup_id"] for x in summary["challenges"]], ["other"])

    def test_live_submission_failure_isolated_and_backed_off(self):
        self.client.list_rollups = lambda: [sample("r1"), sample("r2")]
        self.client.submit_fraud_proof.side_effect = [
            TimeoutError("secret detail"), {"success": True, "headers": "super secret", "payload": "data"}
        ]
        summary = self.dog.scan_and_challenge()
        self.assertEqual(len(summary["challenges"]), 2)
        self.assertEqual(summary["challenges"][0]["result"]["error"], "challenge_submission_unconfirmed")
        self.assertNotIn("secret", json.dumps(summary))
        self.assertTrue(self.dog._is_challenged(("r2", 1)))
        self.assertFalse(self.dog._is_challenged(("r1", 1)))
        self.client.submit_fraud_proof.reset_mock(side_effect=True)
        deferred = self.dog.scan_and_challenge()
        self.client.submit_fraud_proof.assert_not_called()
        self.assertIn("challenge_outcome_unknown_no_resend", [x["reason"] for x in deferred["coverage_limitations"]])
        self.clock[0] += auditor.CHALLENGE_RETRY_BASE_SECS
        self.client.submit_fraud_proof.return_value = {"success": True}
        self.assertFalse(self.dog.scan_and_challenge()["challenges"])
        self.client.submit_fraud_proof.assert_not_called()

    def test_attempt_budget(self):
        self.client.list_rollups = lambda: [sample(f"r{i}") for i in range(12)]
        result = self.dog.scan_and_challenge()
        self.assertEqual(result["challenge_attempts"], auditor.MAX_CHALLENGES_PER_SCAN)
        self.assertEqual(len(result["anomalies"]), 12)
        self.assertEqual(len([x for x in result["coverage_limitations"] if x["reason"] == "challenge_budget_exhausted"]), 4)
        second = self.dog.scan_and_challenge()
        self.assertEqual(second["challenge_attempts"], 4)

    def test_historical_oversized_claim_detected_with_bounded_redacted_evidence(self):
        secret = "arbitrary historical root that must not be echoed"
        raw = secret * 2000
        r = sample(claimed_root=raw)
        self.client.list_rollups = lambda: [r]
        summary = self.dog.scan_and_challenge()
        self.assertEqual(summary["challenge_attempts"], 1)
        self.assertEqual(len(summary["anomalies"]), 1)
        anomaly = summary["anomalies"][0]
        self.assertTrue(anomaly["challenge_eligible"])
        self.assertIn("malformed_non_hex_state_root", anomaly["reasons"])
        self.assertIsNone(anomaly["claimed_state_root"])
        self.assertEqual(anomaly["claimed_state_root_length_bytes"], len(raw.encode("utf-8")))
        self.assertEqual(anomaly["claimed_state_root_sha256"], hashlib.sha256(raw.encode("utf-8")).hexdigest())
        evidence = self.client.submit_fraud_proof.call_args.kwargs["proof_bytes"]
        self.assertLess(len(evidence), 1024)
        self.assertNotIn(secret.encode("utf-8"), evidence)
        self.assertNotIn(secret, json.dumps(summary))

    def test_malformed_predecessor_and_missing_prestate_fail_closed_without_raw_text(self):
        raw = "private arbitrary malformed text" * 100
        bad_prev = sample("badprev", claimed_root=raw, previous=raw)
        missing = sample("missing", claimed_root=raw)
        del missing["batches"][0]["pre_batch_state"]
        nonstring = sample("nonstring", claimed_root={"private": raw})
        wasm = sample("wasm", claimed_root=raw)
        wasm["transactions"][0]["data"] = [0, 97, 115, 109]
        wasm["transactions"][0]["execution_output"] = "ok:42"
        self.client.list_rollups = lambda: [bad_prev, missing, nonstring, wasm]
        summary = self.dog.scan_and_challenge()
        self.assertFalse(summary["coverage_complete"])
        self.assertFalse(summary["challenges"])
        self.assertTrue(all(not a["challenge_eligible"] for a in summary["anomalies"]))
        self.assertNotIn(raw, json.dumps(summary))
        self.client.submit_fraud_proof.assert_not_called()

    def test_valid_predecessor_structure_mismatch_alone_does_not_submit_challenge(self):
        prev = "a" * 64
        root = nusa_client.compute_l2_state_root(prev, {"alice": 9, "bob": 1}, {}, [("tx-1", "transfer:1")])
        self.client.list_rollups = lambda: [sample(claimed_root=root, previous=prev)]
        summary = self.dog.scan_and_challenge()
        self.assertEqual(summary["anomalies"][0]["reasons"], ["prev_state_root_mismatch"])
        self.assertFalse(summary["anomalies"][0]["challenge_eligible"])
        self.client.submit_fraud_proof.assert_not_called()

    def test_single_live_challenge_per_rollup_snapshot(self):
        r = sample("one")
        next_batch = sample("one", bid=2, previous="f" * 64)
        r["batches"].extend(next_batch["batches"])
        r["transactions"].extend(next_batch["transactions"])
        r["next_batch_id"] = 3
        self.client.list_rollups = lambda: [r]
        summary = self.dog.scan_and_challenge()
        self.assertEqual(len(summary["anomalies"]), 2)
        self.assertEqual(summary["challenge_attempts"], 1)
        self.assertIn("fresh_snapshot_required_after_challenge",
                      [x["reason"] for x in summary["coverage_limitations"]])

    def test_concurrent_scan_returns_busy_without_waiting_or_duplicate_signed_request(self):
        entered = threading.Event()
        release = threading.Event()
        outcome = []
        def blocking_list():
            entered.set()
            release.wait(2)
            return [sample()]
        self.client.list_rollups = blocking_list
        thread = threading.Thread(target=lambda: outcome.append(self.dog.scan_and_challenge()))
        thread.start()
        try:
            self.assertTrue(entered.wait(1))
            self.assertTrue(self.dog.status()["scan_in_progress"])
            with self.assertRaises(auditor.ScanBusy):
                self.dog.scan_and_challenge()
        finally:
            release.set()
            thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertFalse(self.dog.status()["scan_in_progress"])
        self.assertEqual(len(outcome), 1)
        self.client.submit_fraud_proof.assert_called_once()

    def test_transaction_history_iterated_once_preserves_batch_order(self):
        class CountingList(list):
            iterations = 0
            def __iter__(self):
                self.iterations += 1
                return super().__iter__()
        txs = CountingList()
        batches = []
        previous = "genesis_root"
        for batch_id in range(1, 51):
            root = nusa_client.compute_l2_state_root(
                previous, {"alice": 9, "bob": 1}, {}, [(f"tx-{batch_id}", "transfer:1")])
            r = sample(bid=batch_id, claimed_root=root, previous=previous)
            txs.extend(r["transactions"])
            batches.extend(r["batches"])
            previous = root
        self.client.list_rollups = lambda: [{"rollup_id":"many", "rollup_type":"Optimistic", "active":True,
                                            "state_root":previous, "pruned_through_batch_id":0, "next_batch_id":51,
                                            "transactions":txs, "batches":batches}]
        result = self.dog.scan_and_challenge(dry_run=True)
        self.assertEqual(txs.iterations, 1)
        self.assertEqual(result["batches_replayed"], 50)
        self.assertTrue(result["replay_coverage_complete"])
        self.assertFalse(result["coverage_complete"])  # dry run is not live global readiness
        self.assertFalse(result["anomalies"])


    def _honest(self, rid="honest"):
        root = nusa_client.compute_l2_state_root(
            "genesis_root", {"alice": 9, "bob": 1}, {}, [("tx-1", "transfer:1")])
        return sample(rid, claimed_root=root)

    def test_no_empty_subset_or_dry_run_can_claim_global_coverage(self):
        self.client.list_rollups = lambda: []
        empty = self.dog.scan_and_challenge()
        self.assertFalse(empty["coverage_complete"])
        self.assertEqual(self.dog.status()["watchdog_status"], "idle")
        with self.assertRaises(ValueError):
            self.dog.scan_and_challenge(rollup_ids=[])
        with self.assertRaises(ValueError):
            auditor.ScanRequest(rollup_ids=[])
        self.client.list_rollups = lambda: [self._honest()]
        targeted = self.dog.scan_and_challenge(rollup_ids=["honest"])
        self.assertTrue(targeted["replay_coverage_complete"])
        self.assertEqual(targeted["scope"], "targeted")
        self.assertFalse(targeted["coverage_complete"])
        self.assertEqual(self.dog.status()["watchdog_status"], "idle")
        preview = self.dog.scan_and_challenge(dry_run=True)
        self.assertTrue(preview["replay_coverage_complete"])
        self.assertFalse(preview["coverage_complete"])
        self.assertEqual(self.dog.status()["watchdog_status"], "dry_run")
        self.assertIsNone(self.dog.status()["last_successful_global_scan_at"])
        self.client.submit_fraud_proof.assert_not_called()

    def test_last_successful_global_not_refreshed_by_subset_or_outage(self):
        self.dog._wall_clock = lambda: 1800000000
        self.client.list_rollups = lambda: [self._honest()]
        good = self.dog.scan_and_challenge()
        self.assertTrue(good["coverage_complete"])
        self.assertFalse(good["independent_da_verified"])
        before = self.dog.status(poll_secs=15)
        self.assertEqual(before["watchdog_status"], "covered")
        self.assertEqual(before["last_successful_global_scan_at"], 1800000000)
        self.clock[0] += 46
        subset = self.dog.scan_and_challenge(rollup_ids=["honest"])
        self.assertTrue(subset["replay_coverage_complete"])
        stale = self.dog.status(poll_secs=15)
        self.assertEqual(stale["watchdog_status"], "stale")
        self.assertEqual(stale["last_global_scan_age_secs"], 46)
        self.assertEqual(stale["last_successful_global_scan_age_secs"], 46)
        self.client.list_rollups = mock.Mock(side_effect=RuntimeError("offline"))
        self.dog.scan_and_challenge()
        limited = self.dog.status(poll_secs=15)
        self.assertEqual(limited["watchdog_status"], "limited")
        self.assertEqual(limited["last_global_scan_age_secs"], 0)
        self.assertEqual(limited["last_successful_global_scan_age_secs"], 46)

    def test_malformed_flags_missing_tail_or_dangling_tx_never_sign(self):
        variants = [
            lambda r: r.update(active="false"),
            lambda r: r.update(rollup_type="Unknown"),
            lambda r: r.update(rollup_type=[]),
            lambda r: r.pop("next_batch_id"),
            lambda r: r.update(next_batch_id=3),
            lambda r: r["batches"][0].update(finalized="false"),
            lambda r: r["batches"][0].update(finalized=True, reverted=True),
            lambda r: r["batches"][0].pop("reverted"),
            lambda r: r["batches"][0].update(tx_count=0),
            lambda r: r["batches"][0].update(challenge_period_end=1),
            lambda r: r["batches"][0].update(batch_id=2),
            lambda r: r["transactions"][0].update(batch_id=99),
            lambda r: r["transactions"].append(dict(r["transactions"][0])),
            lambda r: r.update(state_root="a"*64),
        ]
        malformed = []
        for i, change in enumerate(variants):
            r = sample(f"bad{i}")
            change(r)
            malformed.append(r)
        self.client.list_rollups = lambda: malformed + [self._honest("good")]
        result = self.dog.scan_and_challenge()
        self.assertEqual(result["rollups_checked"], 1)
        self.assertEqual(result["challengeable_batches"], 1)
        self.assertEqual(len(result["coverage_limitations"]), len(variants))
        self.assertFalse(result["coverage_complete"])
        self.client.submit_fraud_proof.assert_not_called()

    def test_deadline_observation_is_earliest_finalization_not_auto_expiry(self):
        r = self._honest()
        deadline = r["batches"][0]["challenge_period_end"]
        self.dog._wall_clock = lambda: deadline + 1
        self.client.list_rollups = lambda: [r]
        result = self.dog.scan_and_challenge()
        self.assertEqual(result["earliest_finalization_at"], deadline)
        self.assertEqual(result["near_or_past_earliest_finalization"], 1)
        self.assertEqual(result["challengeable_batches"], 1)  # still unfinalized
        self.assertEqual(self.dog.status()["global_earliest_finalization_at"], deadline)

    def test_unsupported_rollup_count_is_not_optimistic_coverage(self):
        self.client.list_rollups = lambda: [{"rollup_id":"zk1", "rollup_type":"ZkRollup","active":True}]
        result = self.dog.scan_and_challenge()
        self.assertEqual(result["rollups_out_of_scope"], 1)
        self.assertEqual(result["rollups_checked"], 0)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["coverage_domain"], "observed_optimistic_unfinalized_batches")


class SnapshotTransportTests(unittest.TestCase):
    def test_strict_envelope_rejects_missing_or_failed_returns(self):
        client = nusa_client.NusaClient(dry_run=True)
        for payload in ({"success":False,"data":[]}, {"data":[]}, {"success":True,"data":None}, {"success":True,"data":[],"error":"inconsistent"}, []):
            client.get_json = mock.Mock(return_value=payload)
            with self.assertRaises(RuntimeError):
                client.list_rollups()
        client.get_json = mock.Mock(return_value={"success":True,"data":[]})
        self.assertEqual(client.list_rollups(), [])
        client.get_json.assert_called_once_with("/rollups", max_bytes=nusa_client.MAX_ROLLUP_RESPONSE_BYTES)

    def test_bounded_stream_mock_http_node(self):
        import httpx
        client = nusa_client.NusaClient(dry_run=True, rpc_url="http://fixture.local")
        real_client = httpx.Client

        def run(response, max_bytes):
            def handler(req):
                self.assertEqual(str(req.url), "http://fixture.local/rollups")
                self.assertEqual(req.method, "GET")
                self.assertEqual(req.headers["accept-encoding"], "identity")
                return response
            with mock.patch.object(nusa_client.httpx, "Client",
                                   side_effect=lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)):
                return client.get_json("/rollups", max_bytes=max_bytes)

        self.assertEqual(run(httpx.Response(200, json={"success":True,"data":[]}), 128)["data"], [])
        with self.assertRaisesRegex(RuntimeError, "size budget"):
            run(httpx.Response(200, content=b"x" * 512), 128)
        import gzip
        with self.assertRaisesRegex(RuntimeError, "encoding unsupported"):
            run(httpx.Response(200, headers={"content-encoding":"gzip"}, content=gzip.compress(b"{}")), 128)
        with self.assertRaises(httpx.HTTPStatusError):
            run(httpx.Response(503, content=b"{}"), 128)
