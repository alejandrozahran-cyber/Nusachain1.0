"""Strict L3 JSON ingress: synthetic requests, mocked endpoints, no RPC or signing."""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auditor
import httpx
import security
import trading_bot


class StrictHTTPJSONReview(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.key = mock.patch.dict(os.environ, {"L3_API_KEY": "local-fixture"})
        self.key.start()
        self.addCleanup(self.key.stop)
        self.headers = {"X-API-Key": "local-fixture", "Content-Type": "application/json"}

    def client(self, app):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")

    async def test_auditor_ambiguous_dry_run_refused_before_call(self):
        async with self.client(auditor.app) as c:
            with mock.patch.object(auditor.watchdog, "scan_and_challenge", return_value={"fixture": True}) as scan:
                for body in (
                    b'{"dry_run":true,"dry_run":false}',
                    b'{"dry_run":true,"dry_\\u0072un":false}',
                    b'{"x":{"a":1,"a":2}}',
                    b'{"dry_run":NaN}',
                    b'{"extra":1e10000}',
                    b'{"extra":"\\ud800"}',
                    b'{"\\ud800":1}',
                    b'{"dry_run":true}{}',
                    b'\xef\xbb\xbf{"dry_run":true}',
                    '{"dry_run":true}'.encode("utf-16"),
                    b'{"rollup_ids":["\xff"]}',
                    b'[' * 2000 + b']' * 2000,
                ):
                    with self.subTest(body=body[:100]):
                        r = await c.post("/rollups/scan", content=body, headers=self.headers)
                        self.assertEqual(r.status_code, 400)
                        scan.assert_not_called()
                r = await c.post("/rollups/scan", content=b'{"dry_run":true}', headers=self.headers)
                self.assertEqual(r.status_code, 200)
                scan.assert_called_once_with(dry_run=True, rollup_ids=None)
                scan.reset_mock()
                self.assertEqual((await c.post("/rollups/scan", content=b"", headers=self.headers)).status_code, 200)
                scan.assert_called_once_with(dry_run=None, rollup_ids=None)

    async def test_trading_and_audit_never_call_ambiguous_payload(self):
        for app, path, target, method, body, control in (
            (trading_bot.app, "/trade", trading_bot.bot, "execute_trade",
             b'{"amount_in":1,"amount_in":2,"dry_run":true}', b'{"amount_in":1,"dry_run":true}'),
            (trading_bot.app, "/analyze", trading_bot.bot, "analyze_market",
             b'{"prices":[1],"prices":[2]}', b'{"prices":[1]}'),
            (auditor.app, "/audit", auditor, "audit_api",
             b'{"contract_code":"a","contract_code":"b"}', b'{"contract_code":"a"}'),
        ):
            async with self.client(app) as c:
                with mock.patch.object(target, method, return_value={"fixture": True}) as call:
                    for media in ("application/json", "application/vnd.zarax+json; charset=utf-8"):
                        r = await c.post(path, content=body, headers={**self.headers, "Content-Type": media})
                        self.assertEqual(r.status_code, 400)
                        call.assert_not_called()
                    r = await c.post(path, content=control, headers=self.headers)
                    self.assertEqual(r.status_code, 200)
                    call.assert_called_once()
                    if path == "/trade":
                        self.assertIs(call.call_args.kwargs["dry_run"], True)

    async def test_auth_and_body_bound_schema_validation_remain(self):
        async with self.client(auditor.app) as c:
            with mock.patch.object(auditor.watchdog, "scan_and_challenge") as scan:
                self.assertEqual((await c.post("/rollups/scan", content=b'{"x":1,"x":2}', headers={"Content-Type":"application/json"})).status_code, 401)
                self.assertEqual((await c.post("/rollups/scan", json={"extra":1}, headers=self.headers)).status_code, 422)
                async def chunks():
                    yield b" " * security.MAX_BODY_BYTES
                    yield b"{}"
                self.assertEqual((await c.post("/rollups/scan", content=chunks(),headers=self.headers)).status_code, 413)
                scan.assert_not_called()
                self.assertEqual((await c.get("/health")).status_code, 200)

    async def test_chunked_unicode_and_escaped_brackets_valid(self):
        # Brackets and escaped quotes/backslashes inside strings must not
        # consume the structural nesting budget. Split UTF-8 and escape
        # sequences across chunk boundaries and verify exact typed value.
        code = 'contract "例" \\ ' + '[' * 200 + ']' * 200 + ' 😀'
        payload = json.dumps({"contract_code": code}, ensure_ascii=False).encode("utf-8")
        async def chunks():
            for offset in range(0, len(payload), 3):
                yield payload[offset:offset+3]
        async with self.client(auditor.app) as c:
            with mock.patch.object(auditor, "audit_api", return_value={"fixture": True}) as audit:
                self.assertEqual((await c.post("/audit", content=chunks(), headers=self.headers)).status_code, 200)
                self.assertEqual(audit.call_args.args[0], code)
                self.assertEqual((await c.post("/audit", content=b'{"contract_code":"\\ud83d\\ude00"}', headers=self.headers)).status_code, 200)
                self.assertEqual(audit.call_args.args[0], "😀")
