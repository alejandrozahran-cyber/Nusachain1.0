import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import benchmark_tps as bench


class BenchmarkEvidenceTest(unittest.TestCase):
    def test_receipt_requires_matching_commitment(self):
        good = {"hash": "0xabc", "from": "sender", "to": "recipient",
                "amount": "1", "fee": "1", "status": "success", "height": 5}
        self.assertTrue(bench.receipt_matches(good, "0xabc", "sender", "recipient", 5))
        for field, invalid in (("hash", "0xdef"), ("from", "other"), ("to", "other"),
                               ("amount", "2"), ("fee", "0"), ("status", "failed"),
                               ("height", 6), ("height", 0)):
            with self.subTest(field=field):
                self.assertFalse(bench.receipt_matches(dict(good, **{field: invalid}),
                                                       "0xabc", "sender", "recipient", 5))

    def test_committed_read_retries_only_explicit_busy(self):
        busy = {"result": None, "error": {"code": -32005, "message": "state busy; retry"}}
        with patch.object(bench.h, "rpc", side_effect=[busy, {"result": "42"}]) as rpc, \
                patch.object(bench.time, "sleep"):
            self.assertEqual(bench.committed_balance(18661, "scratch"), 42)
            self.assertEqual(rpc.call_count, 2)

    def test_committed_read_unknown_error_and_null_are_not_zero(self):
        with patch.object(bench.h, "rpc", return_value={
                "result": None, "error": {"code": -32603, "message": "db failed"}}) as rpc:
            with self.assertRaisesRegex(RuntimeError, "db failed"):
                bench.committed_balance(18661, "scratch")
            self.assertEqual(rpc.call_count, 1)
        with patch.object(bench.h, "rpc", return_value={"result": None}):
            with self.assertRaisesRegex(RuntimeError, "invalid committed result"):
                bench.committed_balance(18661, "scratch")

    def test_committed_read_budget_and_no_mutation_retries(self):
        busy = {"result": None, "error": {"code": -32005, "message": "state busy; retry"}}
        with patch.object(bench.h, "rpc", return_value=busy) as rpc, \
                patch.object(bench.time, "monotonic", side_effect=[0, 26]):
            with self.assertRaisesRegex(RuntimeError, "remained busy"):
                bench.committed_rpc_result(18661, "nusa_getBalance", ["scratch"])
            with self.assertRaisesRegex(ValueError, "only committed"):
                bench.committed_rpc_result(18661, "nusa_sendRawTx", ["scratch"])
            self.assertEqual(rpc.call_count, 1)

    def test_pair_scratch_database_names_are_fixed(self):
        obj = object.__new__(bench.Bench)
        for ns in ("", "baseline", "candidate", "baseline_pq", "candidate_pq", "candidate_stress"):
            obj.args = SimpleNamespace(db_namespace=ns)
            expected = f"nusa_bench_{ns + '_' if ns else ''}4val_2"
            self.assertEqual(obj.db_name("4val_2"), expected)
        obj.args = SimpleNamespace(db_namespace="live; DROP")
        with self.assertRaises(ValueError):
            obj.db_name("4val_2")

    def test_hybrid_presigning_reuses_exact_scratch_keys(self):
        obj = object.__new__(bench.Bench)
        obj.args = SimpleNamespace(native_signature="hybrid")
        obj.sender_keys = ["dummy-ed-key"]
        obj.sender_pq = [{"NUSA_SIG_ALG": "hybrid", "NUSA_PQ_SCHEME": "ml-dsa-44",
                          "NUSA_PQ_PUBKEY": "dummy-pk", "NUSA_PQ_PRIVKEY": "dummy-sk"}]
        obj.sender_seq = {}
        raw = "0x" + "a" * 110
        with patch.object(bench, "SENDER_POOL", 1), patch.dict(bench.h.ADDR, {"bob": "bob"}), \
                patch.object(obj, "helper", return_value=raw) as sign:
            self.assertEqual(obj.presign_native_txs(2), [(0, raw), (0, raw)])
            self.assertEqual(sign.call_count, 2)
            for call, seq in zip(sign.call_args_list, ["0", "1"]):
                env = call.args[1]
                self.assertEqual(env["NUSA_SIG_ALG"], "hybrid")
                self.assertEqual(env["NUSA_PQ_PUBKEY"], "dummy-pk")
                self.assertEqual(env["NUSA_SEQUENCE"], seq)

    def test_scratch_mode_refuses_non_ci(self):
        with patch.dict(bench.os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                bench.configure_ci_postgres()

    def test_scratch_mode_never_drops_database(self):
        with patch.dict(bench.os.environ, {"GITHUB_ACTIONS": "true",
                                            "ZARAX_AUDIT_SCRATCH": "1"}, clear=True):
            with patch.object(bench.subprocess, "run") as run, \
                    patch.object(bench.h, "fresh_dbs"), patch.object(bench.h, "ensure_postgres"), \
                    patch.object(bench.h, "stop_postgres"), patch.object(bench.h, "PG"):
                bench.configure_ci_postgres()
                bench.h.fresh_dbs(["nusa_bench_4val_1"])
                self.assertIn('CREATE DATABASE "nusa_bench_4val_1"', run.call_args.args[0])
                with self.assertRaises(RuntimeError):
                    bench.h.fresh_dbs(["production"])
                self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
