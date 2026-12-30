import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.compare_tps import compare, read_report, reject_constant, strict_object


def result(tps=50.0):
    return {"profile": "release", "sender_pool": 800, "native_signature": "ed25519",
            "binary_sha256": {name: "a" * 64 for name in (
                "nusa-node", "gen_nusa_tx", "sign_module_request")},
            "results": [{"topology": "3val", "kind": "native", "concurrency": 100,
                         "submitted": 2400, "finalized": 2400, "admission_rejected": 0,
                         "unresolved": 0, "finalized_failed_receipt": 0,
                         "converged_all_nodes": True, "accounting_ok": True,
                         "finalized_tps": tps, "elapsed_s": round(2400 / tps, 3),
                         "sender_pool": 800, "native_signature": "ed25519", "rpc_retries": 4}]}


class PairedBenchmarkTests(unittest.TestCase):
    def test_gain_and_regression_reported(self):
        self.assertEqual(compare(result(), result(60))[0]["change_pct"], 20.0)
        self.assertEqual(compare(result(), result(40))[0]["change_pct"], -20.0)
        self.assertEqual(compare(result(), result())[0]["candidate_rpc_retries"], 4)

    def test_mismatched_workload_rejected(self):
        for key, value in (("sender_pool", 200), ("native_signature", "hybrid"),
                           ("profile", "debug")):
            right = result()
            right[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(result(), right)
        right = result()
        right["results"][0]["concurrency"] = 50
        with self.assertRaises(ValueError):
            compare(result(), right)

    def test_incorrect_and_invalid_results_rejected(self):
        for key, value in (("finalized", 2399), ("admission_rejected", 1),
                           ("converged_all_nodes", False), ("accounting_ok", False),
                           ("finalized_failed_receipt", 1), ("unresolved", 1),
                           ("finalized_tps", float("inf")), ("finalized_tps", 0)):
            right = copy.deepcopy(result())
            right["results"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(result(), right)


    def test_wrong_types_and_metadata_rejected(self):
        for key, value in (("submitted", True), ("finalized", 2400.0),
                           ("unresolved", None), ("admission_rejected", False),
                           ("finalized_tps", True), ("elapsed_s", True),
                           ("concurrency", 100.0), ("topology", "unknown"),
                           ("sender_pool", 200), ("native_signature", "hybrid")):
            right = result()
            right["results"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(result(), right)

    def test_tps_matches_producer_rounding(self):
        right = result(57.93)
        self.assertEqual(compare(result(), right)[0]["candidate_tps"], 57.93)
        for elapsed in (0, float("nan"), 100.0):
            right = result()
            right["results"][0]["elapsed_s"] = elapsed
            with self.subTest(elapsed=elapsed), self.assertRaises(ValueError):
                compare(result(), right)

    def test_json_parser_rejects_duplicate_and_nonfinite_tokens(self):
        for raw in ('{"profile":"debug","profile":"release"}',
                    '{"results":[{"finalized":0,"finalized":1}]}',
                    '{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                json.loads(raw, object_pairs_hook=strict_object, parse_constant=reject_constant)


    def test_hashes_and_optional_telemetry_checked(self):
        for value in ({}, {"nusa-node": "a" * 64}, True):
            right = result()
            right["binary_sha256"] = value
            with self.subTest(hashes=value), self.assertRaises(ValueError):
                compare(result(), right)
        for key, value in (("rpc_retries", True), ("rpc_retries", -1),
                           ("rpc_latency_p95_ms", float("inf")),
                           ("rpc_latency_p95_ms", "1.0")):
            right = result()
            right["results"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare(result(), right)


    def test_missing_and_nonrepresentable_producer_numbers_rejected(self):
        missing = result()
        del missing["results"][0]["finalized_tps"]
        with self.assertRaises(ValueError):
            compare(result(), missing)
        absurd = result()
        absurd["results"][0]["submitted"] = absurd["results"][0]["finalized"] = 10**400
        with self.assertRaises(ValueError):
            compare(absurd, absurd)
        for elapsed, tps in ((0.0001, 1e100), (48.0001, 50), (48, 50.001)):
            invalid = result()
            invalid["results"][0].update(elapsed_s=elapsed, finalized_tps=tps)
            with self.subTest(elapsed=elapsed, tps=tps), self.assertRaises(ValueError):
                compare(result(), invalid)

    def test_report_input_regular_bounded_strict_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "valid.json"
            good.write_text(json.dumps(result()), encoding="utf-8")
            self.assertEqual(read_report(good), result())
            for i, raw in enumerate([b"\xff", b"{\"x\": 1e999}", b"{\"x\":1,\"x\":2}", b"[" * 2000]):
                invalid = root / f"bad-{i}"
                invalid.write_bytes(raw)
                with self.assertRaises(ValueError):
                    read_report(invalid)
            with patch("scripts.compare_tps.MAX_REPORT_BYTES", 8), self.assertRaises(ValueError):
                read_report(good)
            with self.assertRaises(ValueError):
                read_report(root)
            if hasattr(os, "symlink"):
                link = root / "linked.json"
                link.symlink_to(good)
                with self.assertRaises(ValueError):
                    read_report(link)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFO")
    def test_cli_refuses_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "blocked.fifo"
            os.mkfifo(fifo)
            script = Path(__file__).resolve().with_name("compare_tps.py")
            result_cli = subprocess.run([sys.executable, str(script), str(fifo), str(fifo)],
                                        capture_output=True, text=True, timeout=3)
            self.assertEqual(result_cli.returncode, 1)
            self.assertIn("comparison refused", result_cli.stderr)
            self.assertNotIn("Traceback", result_cli.stderr)
            self.assertEqual(result_cli.stdout, "")
