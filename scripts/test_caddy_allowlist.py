#!/usr/bin/env python3
"""Batch 85: public Caddy RPC proxy allowlist tests.

No Caddy binary is required: parse the two named matchers from
deploy/vps/Caddyfile and simulate Caddy path matching (exact or
trailing /* prefix) + method matching. This proves the committed
allowlist/default-deny shape; a live `caddy validate` + proxy
smoke on the deployment host remains an operator step before any
public RPC is announced.
"""
import fnmatch
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CADDYFILE = ROOT / "deploy" / "vps" / "Caddyfile"


def parse_matchers(text):
    matchers = {}
    for name, body in re.findall(r"@(\w+)\s*\{(.*?)\n\t\}", text, re.S):
        methods = re.search(r"^\s*method\s+(.+)$", body, re.M)
        paths = re.search(r"^\s*path\s+(.+)$", body, re.M)
        if methods and paths and name not in matchers:
            matchers[name] = (
                set(methods.group(1).split()),
                paths.group(1).split(),
            )
    return matchers


def allowed(matchers, method, path):
    for methods, patterns in matchers.values():
        if method not in methods:
            continue
        if any(fnmatch.fnmatchcase(path, pat) for pat in patterns):
            return True
    return False


class CaddyAllowlistTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = CADDYFILE.read_text()
        cls.matchers = parse_matchers(cls.text)

    def test_only_public_matchers_and_default_deny(self):
        self.assertEqual(set(self.matchers), {"public_read", "public_write"})
        self.assertIn("handle {\n\t\trespond \"Forbidden: route is not on the public RPC allowlist\" 403", self.text)
        self.assertNotIn("admin_blocked", self.text)

    def test_injects_public_key_never_internal(self):
        self.assertEqual(self.text.count("header_up x-api-key {$RPC_PUBLIC_API_KEY}"), 2)
        self.assertNotIn("{$RPC_API_KEY}", self.text)
        self.assertEqual(self.text.count("header_up -x-nusa-internal"), 2)
        # Bare header_up set overwrites client values. A simultaneous
        # delete of the same header removes Caddy's injected credential.
        self.assertNotIn("header_up -x-api-key", self.text.lower())
        self.assertNotIn("header_up +x-api-key", self.text.lower())

    def test_public_routes_allowed(self):
        for method, path in [
            ("GET", "/health"), ("GET", "/supply"),
            ("GET", "/ubi/status/nusa1abc"),
            ("GET", "/token/balance/0xTOKEN_WZRAX/nusa1abc"),
            ("GET", "/events/ws"), ("POST", "/"),
            ("POST", "/token/transfer"), ("POST", "/dex/swap"),
            ("POST", "/validator/delegate"), ("POST", "/ubi/claim"),
            ("OPTIONS", "/token/transfer"),
        ]:
            self.assertTrue(allowed(self.matchers, method, path), f"{method} {path}")

    def test_operator_and_unknown_routes_denied(self):
        for method, path in [
            ("POST", "/v1/control/produce_block"),
            ("GET", "/state/snapshot/export"),
            ("GET", "/state/rollup-replay/page"),
            ("POST", "/state/snapshot/import"),
            ("POST", "/dex/pool/bootstrap"),
            ("POST", "/stablecoin/pause"), ("POST", "/lending/pause"),
            ("POST", "/bridge/mint"), ("POST", "/bridge/burn"),
            ("POST", "/bridge/deposit"), ("POST", "/oracle/price"),
            ("POST", "/ubi/verify"), ("POST", "/validator/unsuspend"),
            ("POST", "/validator/slash"), ("POST", "/vesting/release"),
            ("POST", "/upgrade/propose"), ("POST", "/upgrade/execute"),
            ("POST", "/gamefi/rewards/fund"),
            ("POST", "/gamefi/player/reward"),
            ("POST", "/gamefi/tournament/complete"),
            ("POST", "/lending/pool/create"),
            ("POST", "/zkvm/prove"), ("POST", "/private-contracts/deploy"),
            ("GET", "/metrics"), ("GET", "/p2p/status"),
            ("GET", "/unknown"), ("POST", "/unknown"),
            ("DELETE", "/token/transfer"), ("PUT", "/"),
            ("POST", "/health"), ("GET", "/token/transfer"),
        ]:
            self.assertFalse(allowed(self.matchers, method, path), f"{method} {path}")


if __name__ == "__main__":
    unittest.main()
