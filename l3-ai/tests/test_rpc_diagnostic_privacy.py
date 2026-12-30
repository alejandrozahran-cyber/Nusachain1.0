"""Synthetic URL diagnostics fixtures; no real credentials or transactions."""
from pathlib import Path
import sys
import unittest
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import nusa_client


class RpcDiagnosticPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.real_client = httpx.Client
        self.client = nusa_client.NusaClient(
            dry_run=False, rpc_url="http://fixture-user:fixture-pass@fixture.local/fixture-path-marker",
            api_key="fixture-header-marker", keypair=nusa_client.NusaKeypair.from_hex("09" * 32))
        self.markers = ("fixture-user", "fixture-pass", "fixture-path-marker", "fixture-location-marker", "fixture-header-marker", "fixture-error-marker")

    def assert_no_markers(self, text):
        for marker in self.markers:
            self.assertNotIn(marker, text)

    def mock_client(self, handler):
        return mock.patch.object(nusa_client.httpx, "Client", side_effect=lambda **kw:
                                 self.real_client(transport=httpx.MockTransport(handler), **kw))

    def test_status_error_contains_no_configured_path_or_redirect_url(self):
        calls = []
        def handler(req):
            calls.append(req)
            self.assertEqual(req.url.host, "fixture.local")
            self.assertTrue(req.url.path.startswith("/fixture-path-marker/"))
            self.assertEqual(req.headers["x-api-key"], "fixture-header-marker")
            self.assertTrue(req.headers["authorization"].startswith("Basic "))
            return httpx.Response(302, headers={"location":"https://other.local/fixture-location-marker"})
        reserved=[]
        funcs=(lambda: self.client.json_rpc("nusa_getBalance"), lambda: self.client.get_json("/fixture"),
               lambda: self.client.post_signed("/fixture", {"dummy":True}),
               lambda: self.client.post_signed("/fixture", {"dummy":True}, before_send=reserved.append))
        with self.mock_client(handler):
            for invoke in funcs:
                with self.subTest(invoke=invoke):
                    with self.assertRaises(httpx.HTTPStatusError) as raised:
                        invoke()
                    err=raised.exception
                    self.assertEqual(err.response.status_code, 302)
                    self.assert_no_markers(str(err))
                    self.assert_no_markers(str(err.request.url))
                    self.assert_no_markers(str(err.response.headers))
        self.assertEqual(len(calls), 4)
        self.assertEqual(len(reserved), 1)

    def test_transport_error_diagnostic_does_not_echo_exception_text(self):
        def handler(req):
            raise httpx.ConnectError("fixture-error-marker", request=req)
        with self.mock_client(handler):
            with self.assertRaisesRegex(RuntimeError, "RPC transport failed") as raised:
                self.client.get_json("/fixture")
        self.assert_no_markers(str(raised.exception))

    def test_timeout_class_and_successful_target_preserved(self):
        def timed_out(req):
            raise httpx.ReadTimeout("fixture-error-marker", request=req)
        with self.mock_client(timed_out):
            with self.assertRaisesRegex(RuntimeError, "RPC transport timed out") as raised:
                self.client.get_json("/fixture")
        self.assert_no_markers(str(raised.exception))
        seen=[]
        def success(req):
            seen.append(req)
            return httpx.Response(200,json={"ok":True})
        with self.mock_client(success):
            self.assertEqual(self.client.get_json("/fixture"), {"ok":True})
        self.assertEqual(seen[0].url.path,"/fixture-path-marker/fixture")
        self.assertEqual(seen[0].headers["x-api-key"],"fixture-header-marker")
        self.assertTrue(seen[0].headers["authorization"].startswith("Basic "))

if __name__ == "__main__":
    unittest.main()
