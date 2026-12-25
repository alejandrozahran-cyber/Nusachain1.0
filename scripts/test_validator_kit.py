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
    pq_priv = "33" * 32
    key = {
        "address": addr,
        "scheme": "ed25519+ml-dsa-44",
        "ed25519_privkey_hex": ed,
        "ed25519_pubkey_hex": "44" * 32,
        "mldsa44_pubkey_hex": "REPLACE_WITH_MLDSA44_PUBKEY" if placeholder else pq_pub,
        "mldsa44_seed_hex": pq_priv,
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
        "NUSA_SNAPSHOT_MAC_KEY=" + "66" * 32,
        "NUSA_GENESIS_HASH=0x" + "77" * 32,
        "NUSA_DEV_FUND_MULTISIG_SIGNERS=" + ",".join("nusa1" + c * 38 for c in "qpz"),
        "NUSA_FOUNDER_MULTISIG_SIGNERS=" + ",".join("nusa1" + c * 38 for c in "ry9"),
        "NUSA_COMMUNITY_MULTISIG_SIGNERS=" + ",".join("nusa1" + c * 38 for c in "x8g"),
        "NUSA_FOUNDER_ADDRESS=nusa1" + "q" * 38,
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
                        .replace("NUSA_CHAIN_ID=1313376900", f"NUSA_CHAIN_ID={1313376901 if network == 'testnet' else 1313376900}")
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

    def test_testnet_pair_and_mainnet_mismatch(self):
        validators = ",".join("nusa1" + char * 38 for char in "qpzr")
        for network, chain, expected in (
            ("testnet", "1313376901", True),
            ("testnet", "1313376900", False),
            ("mainnet", "1313376901", False),
        ):
            with self.subTest(network=network, chain=chain):
                with tempfile.TemporaryDirectory() as td:
                    kit = fixture(pathlib.Path(td))
                    env = kit / ".env"
                    env.write_text(
                        env.read_text().replace("NUSA_NETWORK=dev", f"NUSA_NETWORK={network}")
                        .replace("NUSA_CHAIN_ID=1313376900", f"NUSA_CHAIN_ID={chain}")
                        .replace("VALIDATORS=\n", f"VALIDATORS={validators}\n")
                    )
                    result = check(kit)
                    self.assertEqual(result.returncode == 0, expected, result.stdout + result.stderr)
                    if not expected:
                        self.assertIn("NUSA_CHAIN_ID", result.stdout + result.stderr)

    def test_testnet_requires_vesting_and_expected_genesis(self):
        validators = ",".join("nusa1" + char * 38 for char in "qpzr")
        for field in ("NUSA_GENESIS_HASH", "NUSA_DEV_FUND_MULTISIG_SIGNERS", "NUSA_FOUNDER_ADDRESS"):
            with self.subTest(field=field):
                with tempfile.TemporaryDirectory() as td:
                    kit = fixture(pathlib.Path(td))
                    env = kit / ".env"
                    config = env.read_text().replace("NUSA_NETWORK=dev", "NUSA_NETWORK=testnet")
                    config = config.replace("NUSA_CHAIN_ID=1313376900", "NUSA_CHAIN_ID=1313376901")
                    config = config.replace("VALIDATORS=\n", f"VALIDATORS={validators}\n")
                    env.write_text("\n".join(line for line in config.split("\n") if not line.startswith(field + "=")))
                    result = check(kit)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(field, result.stdout + result.stderr)

    def test_missing_snapshot_mac_is_rejected_without_printing_secret(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            env = kit / ".env"
            env.write_text(env.read_text().replace("NUSA_SNAPSHOT_MAC_KEY=" + "66" * 32, "NUSA_SNAPSHOT_MAC_KEY=too-short"))
            result = check(kit)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("NUSA_SNAPSHOT_MAC_KEY", result.stdout + result.stderr)
            self.assertNotIn("too-short", result.stdout + result.stderr)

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
