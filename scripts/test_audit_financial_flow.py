"""Test receipt evidence checks without invoking a real chain."""
import pathlib
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_financial_flow as flow


class FinancialEvidenceTests(unittest.TestCase):
    def test_get_rejects_validator_disagreement(self):
        answers = [(200, {"balance": "1"}, {})] * 3 + [(200, {"balance": "2"}, {})]
        with patch.object(flow.bench, "http_raw", side_effect=answers):
            with self.assertRaisesRegex(RuntimeError, "differs"):
                flow.Flow().get("/token/balance/CI/CI")

    def test_signed_requires_exact_committed_receipt(self):
        result = {"success": False, "error": "synthetic denied"}
        headers = {"x-nusa-module-op-id": "op", "x-nusa-block-height": "2"}
        expected = {"op_id": "op", "height": 2, "http_status": 200,
                    "response": result, "success": False}
        with patch.object(flow.h, "sign_headers", return_value={}), \
                patch.object(flow.bench, "http_raw", return_value=(200, result, headers)), \
                patch.object(flow, "converge"), \
                patch.object(flow.Flow, "get", return_value=expected):
            f = flow.Flow()
            f.signed("alice", "/scratch", {}, False)
            self.assertEqual(f.receipts, [("op", expected)])
            with self.assertRaises(RuntimeError):
                f.signed("alice", "/scratch", {}, True)

    def test_signed_rejects_http_success_without_receipt(self):
        with patch.object(flow.h, "sign_headers", return_value={}), \
                patch.object(flow.bench, "http_raw", return_value=(200, {"success": True}, {})):
            with self.assertRaisesRegex(RuntimeError, "lacks finalized"):
                flow.Flow().signed("alice", "/scratch", {})


if __name__ == "__main__":
    unittest.main()
