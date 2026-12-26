"""Explicit actual Node24 fixture test; no real keys or RPC."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "l3-ai" / "src"))
from pq_fixture_preflight import run_fixture_preflight, PqFixtureUnavailable, _FILES

NODE = None


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class FixtureBoundaryTests(unittest.TestCase):
    def test_reject_incomplete_pins(self):
        with self.assertRaises(PqFixtureUnavailable):
            run_fixture_preflight(node=Path("/unused"), wallet_directory=ROOT, pins={})

    def test_reject_invalid_executable_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "bad"
            bad.write_bytes(b"fixture")
            bad.chmod(0o700)
            pins = {"node": digest(bad), **{name: "0"*64 for name in _FILES}}
            link = root / "link"
            link.symlink_to(bad)
            for node in (link, root, Path("relative")):
                with self.assertRaises(PqFixtureUnavailable):
                    run_fixture_preflight(node=node, wallet_directory=ROOT, pins=pins)
            bad.chmod(0o777)
            with self.assertRaises(PqFixtureUnavailable):
                run_fixture_preflight(node=bad, wallet_directory=ROOT, pins=pins)
            bad.chmod(0o700)
            pins["node"] = "0"*64
            with self.assertRaises(PqFixtureUnavailable):
                run_fixture_preflight(node=bad, wallet_directory=ROOT, pins=pins)

    def test_actual_provider_preflight(self):
        if NODE is None:
            self.skipTest("explicit --node Node24 executable required")
        with tempfile.TemporaryDirectory() as tmp:
            # Test-only copy to ensure owner boundary even on shared runtimes.
            node = Path(tmp) / "node"
            shutil.copyfile(NODE, node)
            node.chmod(0o500)
            wallet = ROOT / "wallet-app"
            pins = {"node": digest(node), **{name: digest(wallet / name) for name in _FILES}}
            # Inherited Node flags must never be interpreted by the helper.
            with patch.dict(os.environ, {"NODE_OPTIONS": "--not-a-valid-node-option"}):
                result = run_fixture_preflight(node=node, wallet_directory=wallet, pins=pins)
            self.assertIs(result["rust_fixture_verified"], True)
            self.assertIs(result["native_fixture_signed_and_verified"], True)
            self.assertIs(result["usable_for_live_signing"], False)
            self.assertEqual(set(result), {"version", "scope", "scheme", "rust_fixture_verified",
                                           "native_fixture_signed_and_verified", "usable_for_live_signing"})
            pins["pq-local.mjs"] = "0"*64
            with self.assertRaises(PqFixtureUnavailable):
                run_fixture_preflight(node=node, wallet_directory=wallet, pins=pins)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", required=True, type=Path)
    NODE = parser.parse_args().node.resolve(strict=True)
    unittest.main(argv=[sys.argv[0]])
