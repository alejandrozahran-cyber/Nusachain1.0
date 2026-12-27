"""Test receipt evidence checks without invoking a real chain."""
import copy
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

    def test_oracle_fixture_verifies_exact_complete_evidence(self):
        expected = {"fixture-c": 1.25, "fixture-a": 1.20, "fixture-b": 1.30}
        view = {"asset": "ZRAX", "source": "oracle:median",
                "quorum_met": True, "stale": False, "min_submitters": 3,
                "stale_window_secs": 300, "submissions": 3, "price_usd": 1.25,
                "pending_deviations": [],
                "observations": [{"oracle": signer, "price_usd": expected[signer],
                                  "timestamp": 900, "fresh": True}
                                 for signer in sorted(expected)]}
        flow.verify_oracle_fixture(view, expected, 1000, 1001)
        for field, value in (("source", "unverified"), ("asset", "OTHER"),
                             ("price_usd", float("nan")), ("price_usd", 10**400),
                             ("min_submitters", True),
                             ("submissions", 2), ("stale", 0),
                             ("stale_window_secs", 600), ("quorum_met", 1)):
            altered = dict(view, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "oracle observation"):
                flow.verify_oracle_fixture(altered, expected, 1000, 1001)
        for field, value in (("timestamp", 700), ("timestamp", True),
                             ("oracle", "fixture-b"), ("fresh", 1),
                             ("price_usd", 1.30)):
            altered = copy.deepcopy(view)
            altered["observations"][0][field] = value
            with self.subTest(row_field=field), self.assertRaisesRegex(RuntimeError, "oracle observation"):
                flow.verify_oracle_fixture(altered, expected, 1000, 1001)
        for rows in (view["observations"][::-1], view["observations"][:2],
                     view["observations"] + view["observations"][:1]):
            with self.assertRaisesRegex(RuntimeError, "oracle observation"):
                flow.verify_oracle_fixture(dict(view, observations=rows), expected, 1000, 1001)

    def test_stablecoin_fixture_requires_exact_typed_units(self):
        stats = {"total_supply": "99", "nusd_supply": "99", "nusa_reserves": "100",
                 "bad_debt": "0", "paused": False, "nusd_token_address": "0xTOKEN_ZRAXD"}
        position = {"user": "synthetic", "collateral_asset": "ZRAX",
                    "nusa_deposited": "100", "collateral_amount": "100",
                    "nusd_minted": "99", "nusd_balance": "99", "bad_debt": "0"}
        args = dict(user="synthetic", collateral=100, debt=99, balance=99)
        flow.verify_stablecoin_fixture(stats, position, **args)
        for field, value in (("total_supply", "98"), ("nusd_supply", 99),
                             ("nusa_reserves", "0100"), ("bad_debt", "1"),
                             ("paused", 0), ("nusd_token_address", "OTHER")):
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "exact synthetic stablecoin"):
                flow.verify_stablecoin_fixture(dict(stats, **{field: value}), position, **args)
        for field, value in (("user", "other"), ("collateral_asset", "USDC"),
                             ("nusa_deposited", "99"), ("collateral_amount", 100),
                             ("nusd_minted", "100"), ("nusd_balance", "98"), ("bad_debt", "1")):
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "exact synthetic stablecoin"):
                flow.verify_stablecoin_fixture(stats, dict(position, **{field: value}), **args)
        with self.assertRaisesRegex(RuntimeError, "exact synthetic stablecoin"):
            flow.verify_stablecoin_fixture(stats, position, **dict(args, balance=98))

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
