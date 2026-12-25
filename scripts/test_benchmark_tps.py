import pathlib
import sys
import unittest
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
