"""Read-only watchdog output-interpretation coverage, not independent VM proof."""
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auditor
import nusa_client
from test_watchdog_reliability import sample


class WasmOutputReview(unittest.TestCase):
    def test_rust_whitespace_exactly_preserves_c0(self):
        for c in "\x1c\x1d\x1e\x1f":
            with self.subTest(character=ord(c)):
                self.assertEqual(auditor._extract_kv_writes(c + "kv:k=v"), {})
                self.assertEqual(auditor._extract_kv_writes("kv:k=v" + c), {"k": "v" + c})
                self.assertEqual(auditor._extract_kv_writes("kv:k=" + c + "v" + c), {"k": c + "v" + c})
                self.assertEqual(auditor._extract_kv_writes(c + '{"kv":{"k":"v"}}'), {})
        for c in "\u0085\u2003\u00a0\n\t ":
            self.assertEqual(auditor._extract_kv_writes(c + "kv:k=" + c + "v" + c), {"k": "v"})
        self.assertEqual(auditor._extract_kv_writes(r'{"kv":{"x":"\ud83d\ude00"}}'), {"x": "😀"})
        # serde_json last-member behavior is part of existing VM output
        # interpretation; do not substitute the strict HTTP ingress policy.
        self.assertEqual(auditor._extract_kv_writes('{"kv":{"x":"first","x":"last"}}'), {"x": "last"})

    def test_unverified_outputs_are_coverage_limits(self):
        for output, reason in (
            (r'{"kv":{"x":"\ud800"}}', "wasm_json_unicode_unverified"),
            (r'{"kv":{"\ud800":"x"}}', "wasm_json_unicode_unverified"),
            (r'{"kv":{"x":{"a":"\udfff"}}}', "wasm_json_unicode_unverified"),
            ('{"kv":{"x":' + '[' * 2000 + '0' + ']' * 2000 + '}}', "wasm_json_structure_unverified"),
            ("x" * (auditor.MAX_L2_RENDERED_OUTPUT_BYTES + 1), "wasm_output_budget"),
            ('{"kv":{"x":1.25}}', "wasm_json_number_encoding_unverified"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(auditor.ReplayCoverageLimit, reason):
                    auditor._extract_kv_writes(output)

    def test_bounded_output_does_not_hide_other_rollup_or_sign(self):
        client = nusa_client.NusaClient(keypair=nusa_client.NusaKeypair.from_hex("09" * 32), dry_run=True)
        client.submit_fraud_proof = mock.Mock(side_effect=AssertionError("no real submission"))
        dog = auditor.RollupWatchdogAuditor(client)
        bad = sample("wasm-deep")
        bad["transactions"][0].update(data=[0, 97, 115, 109],
                                      execution_output='{"kv":{"x":' + '[' * 2000 + '0' + ']' * 2000 + '}}')
        # No claimed mismatch on the independent synthetic transfer.
        good = sample("good")
        good_root = nusa_client.compute_l2_state_root("genesis_root", {"alice": 9, "bob": 1},
                                                     {}, [("tx-1", "transfer:1")])
        good["state_root"] = good_root
        good["batches"][0]["state_root"] = good_root
        client.list_rollups = lambda: [bad, good]
        result = dog.scan_and_challenge()
        self.assertEqual(result["rollups_checked"], 2)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["challenge_attempts"], 0)
        self.assertIn("wasm_json_structure_unverified", [x["reason"] for x in result["coverage_limitations"]])
        client.submit_fraud_proof.assert_not_called()

    def test_exact_reported_output_recompute_not_independent_proof(self):
        client = nusa_client.NusaClient(keypair=nusa_client.NusaKeypair.from_hex("09" * 32), dry_run=True)
        dog = auditor.RollupWatchdogAuditor(client)
        output = "kv:k=\x1cv\x1c"
        pre = {"balances": {"alice": 10}, "storage": {}}
        tx = {"tx_hash": "tx", "from": "alice", "to": "bob", "value": 1,
              "data": [0, 97, 115, 109], "execution_output": output}
        expected = nusa_client.compute_l2_state_root("genesis_root", {"alice": 9, "bob": 1},
                                                     {"ns:bob:alice:k": "\x1cv\x1c", "tx:tx:output": output}, [("tx", output)])
        self.assertEqual(dog._recompute_batch_root("genesis_root", pre, [tx]), expected)
