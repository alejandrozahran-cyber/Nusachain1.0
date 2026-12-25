#!/usr/bin/env python3
"""Batch 85 validator-kit --check-only tests (temp copies only)."""
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def fixture(base, *, placeholder=False, seed=""):
    kit = base / "validator-kit"
    shutil.copytree(ROOT / "validator-kit", kit)
    (kit / "keys").mkdir(exist_ok=True)
    addr = "nusa1" + "a" * 38
    ed = "11" * 32
    pq_pub = "22" * 1312
    pq_priv = "33" * 2560
    key = {
        "address": addr,
        "scheme": "ed25519+dilithium2",
        "ed25519_privkey_hex": ed,
        "ed25519_pubkey_hex": "44" * 32,
        "dilithium2_pubkey_hex": "REPLACE_WITH_DILITHIUM2_PUBKEY" if placeholder else pq_pub,
        "dilithium2_privkey_hex": pq_priv,
    }
    key_file = kit / "keys" / "validator-key.json"
    key_file.write_text(json.dumps(key, indent=2) + "\n")
    os.chmod(key_file, 0o600)
    env = "\n".join([
        "POSTGRES_PASSWORD=" + "p" * 32,
        "RPC_API_KEY=" + "r" * 32,
        "FAUCET_ENABLED=false",
        "TRUSTED_RPC=false",
        "NUSA_REQUIRE_PQ=false",
        "NUSA_CHAIN_ID=1313376900",
        "NUSA_NETWORK=dev",
        "NUSA_UPGRADE_ADMIN_PUBKEY=" + "55" * 32,
        f"NODE_ID={addr}",
        f"VALIDATOR_PRIVKEY={ed}",
        f"VALIDATOR_PQ_PUBKEY={pq_pub}",
        "VALIDATORS=",
        f"SEED_PEERS={seed}",
        "PRIVATE_PEERS_ONLY=false",
        "SENTRY_MODE=false",
        "PRIVATE_PEERS=",
        "",
    ])
    env_file = kit / ".env"
    env_file.write_text(env)
    os.chmod(env_file, 0o600)
    return kit


def check(kit):
    return subprocess.run(
        ["bash", str(kit / "init-validator.sh"), "--check-only"],
        capture_output=True, text=True, timeout=30,
    )


class ValidatorKitTest(unittest.TestCase):
    def test_production_requires_four_distinct_genesis_validators(self):
        for network, validators in (
            ("mainnet", ""),
            ("testnet", "nusa1" + "a" * 38),
            ("testnet", ",".join(["nusa1" + "a" * 38] * 4)),
            ("testnet", "nusa1invalid"),
        ):
            with self.subTest(network=network, validators=validators):
                with tempfile.TemporaryDirectory() as td:
                    kit = fixture(pathlib.Path(td))
                    env = kit / ".env"
                    env.write_text(
                        env.read_text().replace("NUSA_NETWORK=dev", f"NUSA_NETWORK={network}")
                        .replace("VALIDATORS=\n", f"VALIDATORS={validators}\n")
                    )
                    result = check(kit)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("VALIDATORS", result.stdout + result.stderr)

    def test_production_marker_requires_genesis_even_in_dev(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            env = kit / ".env"
            with env.open("a") as f:
                f.write("NUSA_PRODUCTION=true\n")
            result = check(kit)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("VALIDATORS", result.stdout + result.stderr)

    def test_valid_fixture_passes(self):
        with tempfile.TemporaryDirectory() as td:
            result = check(fixture(pathlib.Path(td)))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_placeholder_key_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            result = check(fixture(pathlib.Path(td), placeholder=True))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("placeholder", result.stdout + result.stderr)

    def test_placeholder_seed_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            result = check(fixture(pathlib.Path(td), seed="seed1.nusa.network:30303"))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SEED_PEERS", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
