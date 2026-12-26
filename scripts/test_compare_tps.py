import copy
import unittest

from scripts.compare_tps import compare


def result(tps=50.0):
    return {"profile": "release", "sender_pool": 800, "native_signature": "ed25519",
            "results": [{"topology": "3val", "kind": "native", "concurrency": 100,
                         "submitted": 2400, "finalized": 2400, "admission_rejected": 0,
                         "unresolved": 0, "finalized_failed_receipt": 0,
                         "converged_all_nodes": True, "accounting_ok": True,
                         "finalized_tps": tps, "rpc_retries": 4}]}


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
