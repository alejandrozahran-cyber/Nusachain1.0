"""Regression coverage for the configured RPC boundary; no real network or keys."""
import gzip
import json
import os
import threading
from urllib.parse import urlsplit
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import unittest
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import nusa_client


class _Chunks(httpx.SyncByteStream):
    def __iter__(self):
        yield b"x" * 80
        yield b"x" * 80


class RpcResponseReviewTests(unittest.TestCase):
    def setUp(self):
        self.client = nusa_client.NusaClient(
            dry_run=True, rpc_url="http://fixture.local", api_key="fixture-only",
            keypair=nusa_client.NusaKeypair.from_hex("09" * 32))
        self.real_client = httpx.Client

    def run_response(self, response, invoke=None):
        seen = []
        def handler(req):
            seen.append(req)
            self.assertEqual(req.url.host, "fixture.local")
            self.assertEqual(req.headers["accept-encoding"], "identity")
            return response
        with mock.patch.object(nusa_client.httpx, "Client", side_effect=lambda **kw:
                               self.real_client(transport=httpx.MockTransport(handler), **kw)):
            result = (invoke or (lambda: self.client.json_rpc("nusa_getBalance")))()
        self.assertEqual(len(seen), 1)
        return result

    def test_accept_correlated_result_including_null(self):
        for value in (0, None, {"balance": "100"}):
            with self.subTest(value=value):
                self.assertEqual(self.run_response(httpx.Response(200, json={
                    "jsonrpc": "2.0", "id": 1, "result": value})), value)

    def test_wrong_or_missing_envelope_is_not_a_result(self):
        for body in (
            {"jsonrpc": "2.0", "id": 2, "result": 123},
            {"jsonrpc": "2.0", "id": True, "result": 123},
            {"jsonrpc": "2.0", "id": "1", "result": 123},
            {"jsonrpc": "1.0", "id": 1, "result": 123},
            {"result": 123}, {"jsonrpc": "2.0", "id": 1}, [123],
            {"jsonrpc": "2.0", "id": 1, "result": 123, "error": {}},
        ):
            with self.subTest(body=body), self.assertRaisesRegex(RuntimeError, "envelope"):
                self.run_response(httpx.Response(200, json=body))

    def test_node_error_shape_is_refused_without_remote_detail(self):
        with self.assertRaisesRegex(RuntimeError, "^JSON-RPC returned an error$"):
            self.run_response(httpx.Response(200, json={
                "jsonrpc": "2.0", "id": 1, "result": None,
                "error": {"code": -32601, "message": "untrusted fixture detail"}}))

    def test_get_and_rpc_reject_compressed_and_oversized_responses(self):
        for invoke in (lambda: self.client.get_json("/rollups/stats"),
                       lambda: self.client.json_rpc("nusa_getBalance")):
            with self.subTest(invoke=invoke):
                with self.assertRaisesRegex(RuntimeError, "encoding unsupported"):
                    self.run_response(httpx.Response(200, headers={"content-encoding": "gzip"},
                                                     content=gzip.compress(b"{}")), invoke)
                with mock.patch.object(nusa_client, "MAX_RPC_RESPONSE_BYTES", 100):
                    with self.assertRaisesRegex(RuntimeError, "size budget"):
                        self.run_response(httpx.Response(200, content=b"x" * 101), invoke)
                    with self.assertRaisesRegex(RuntimeError, "size budget"):
                        self.run_response(httpx.Response(200, stream=_Chunks()), invoke)

    def test_reject_nonstandard_or_ambiguous_rpc_json(self):
        raw = (
            b'{"jsonrpc":"2.0","id":2,"id":1,"result":123}',
            b'{"jsonrpc":"2.0","id":1,"result":0,"result":123}',
            b'{"jsonrpc":"2.0","id":1,"result":{"x":0,"\\u0078":1}}',
            b'{"jsonrpc":"2.0","id":1,"result":NaN}',
            b'{"jsonrpc":"2.0","id":1,"result":Infinity}',
            b'{"jsonrpc":"2.0","id":1,"result":1e309}',
            '{"jsonrpc":"2.0","id":1,"result":123}'.encode("utf-16"),
            b'{"jsonrpc":"2.0","id":1,"result":"\xff"}',
            b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"result":123}',
        )
        for i, body in enumerate(raw):
            with self.subTest(index=i), self.assertRaisesRegex(RuntimeError, "valid JSON"):
                self.run_response(httpx.Response(200, content=body))

    def test_valid_unicode_finite_float_and_null_rpc_json(self):
        body = '{"jsonrpc":"2.0","id":1,"result":{"note":"café","price":1.25,"nullable":null}}'
        self.assertEqual(self.run_response(httpx.Response(200, content=body.encode("utf-8"))),
                         {"note": "café", "price": 1.25, "nullable": None})

    def test_journaled_fixture_rejects_ambiguous_receipt_once(self):
        for body in (b'{"success":false,"success":true}', b'{"success":true,"extra":NaN}',
                     '{"success":true}'.encode("utf-16")):
            with self.subTest(body=body):
                client = nusa_client.NusaClient(
                    dry_run=False, rpc_url="http://fixture.local", api_key="fixture-only",
                    keypair=nusa_client.NusaKeypair.from_hex("09" * 32))
                reserved, sent = [], []
                def handler(req):
                    self.assertEqual(req.url.host, "fixture.local")
                    self.assertEqual(len(reserved), 1)
                    sent.append(req)
                    return httpx.Response(200, headers={"x-nusa-module-op-id": reserved[0]},
                                          content=body)
                with mock.patch.object(nusa_client.httpx, "Client", side_effect=lambda **kw:
                                       self.real_client(transport=httpx.MockTransport(handler), **kw)):
                    with self.assertRaisesRegex(RuntimeError, "valid JSON"):
                        client.post_signed("/fixture", {"dummy": True}, before_send=reserved.append)
                self.assertEqual(len(reserved), 1)
                self.assertEqual(len(sent), 1)

    def test_inherited_proxy_never_receives_scoped_rpc_headers(self):
        # Actual disposable loopback servers, not MockTransport. No live
        # RPC, real keys or transactions; fixture-only signed body.
        seen = {"origin": [], "proxy": []}
        reserved = []

        def handler(role):
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def do_GET(self):
                    self.respond()

                def do_POST(self):
                    self.respond()

                def respond(self):
                    self.rfile.read(int(self.headers.get("content-length", "0")))
                    seen[role].append((self.command, self.path.startswith("http://"),
                                       self.headers.get("x-api-key") == "fixture-only"))
                    if self.command == "POST" and self.path.endswith("/"):
                        data = {"jsonrpc": "2.0", "id": 1, "result": role}
                    else:
                        data = {"success": True, "source": role}
                    if urlsplit(self.path).path == "/journal-fixture":
                        data["module_op_id"] = reserved[0] if len(reserved) == 1 else "not-reserved"
                    raw = json.dumps(data).encode()
                    self.send_response(200)
                    if "module_op_id" in data:
                        self.send_header("x-nusa-module-op-id", data["module_op_id"])
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
            return Handler

        with ExitStack() as stack:
            servers = {}
            for role in seen:
                server = ThreadingHTTPServer(("127.0.0.1", 0), handler(role))
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                stack.callback(server.server_close)
                stack.callback(thread.join, 2)
                stack.callback(server.shutdown)
                servers[role] = server
            origin = f"http://127.0.0.1:{servers['origin'].server_port}"
            proxy = f"http://127.0.0.1:{servers['proxy'].server_port}"
            overrides = {name: proxy for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                                   "http_proxy", "https_proxy", "all_proxy")}
            overrides.update(NO_PROXY="", no_proxy="")
            with mock.patch.dict(os.environ, overrides):
                fixture = nusa_client.NusaClient(
                    dry_run=False, rpc_url=origin, api_key="fixture-only",
                    keypair=nusa_client.NusaKeypair.from_hex("09" * 32),
                    nonce_file="", timeout=3)
                self.assertEqual(fixture.get_json("/fixture")["source"], "origin")
                self.assertEqual(fixture.json_rpc("fixture_get"), "origin")
                self.assertEqual(fixture.post_signed("/fixture", {"fixture": True})["source"], "origin")
                journaled = fixture.post_signed("/journal-fixture", {"fixture": True},
                                                before_send=reserved.append)
                self.assertEqual(len(reserved), 1)
                self.assertEqual(journaled["module_op_id"], reserved[0])
                self.assertTrue(journaled["success"])
            self.assertEqual(seen["proxy"], [])
            self.assertEqual(seen["origin"], [("GET", False, True),
                                              ("POST", False, True),
                                              ("POST", False, True),
                                              ("POST", False, True)])

    def test_redirects_do_not_contact_other_destinations(self):
        with self.assertRaises(httpx.HTTPStatusError):
            self.run_response(httpx.Response(302, headers={"location": "http://other.local/"}))

    def test_signed_fixture_post_refuses_nonobject_and_oversize(self):
        live = nusa_client.NusaClient(
            dry_run=False, rpc_url="http://fixture.local",
            api_key="fixture-only", keypair=nusa_client.NusaKeypair.from_hex("09" * 32))
        invoke = lambda: live.post_signed("/fixture", {"dummy": True})
        with self.assertRaisesRegex(RuntimeError, "not an object"):
            self.run_response(httpx.Response(200, json=[]), invoke)
        with mock.patch.object(nusa_client, "MAX_RPC_RESPONSE_BYTES", 100):
            with self.assertRaisesRegex(RuntimeError, "size budget"):
                self.run_response(httpx.Response(200, stream=_Chunks()), invoke)
        self.assertEqual(self.run_response(httpx.Response(200, json={"success": True}), invoke),
                         {"success": True})


if __name__ == "__main__":
    unittest.main()
