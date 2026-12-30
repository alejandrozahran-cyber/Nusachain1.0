#!/usr/bin/env python3
"""Shell/config-only validator preflight tests (temp copies; explicit mock crypto helper).
Actual key derivation/backup/manifest proof is covered separately by
scripts/test_pq_key_recovery.py using a compiled Rust gen_nusa_tx.
"""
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
    (kit / "keys").mkdir(mode=0o700, exist_ok=True)
    addr = "nusa1" + "a" * 38
    hybrid_addr = "nusa1" + "w" * 38
    # Test-only PATH override, fixture strings are NOT keys. Stub the
    # public results of the Rust helper to test shell behavior without a
    # heavyweight Rust build in this CI job. Never claim this is crypto.
    helper_dir = base / "static-helper"
    helper_dir.mkdir()
    helper = helper_dir / "cargo"
    helper.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "assert sys.argv[1:] == ['run','--quiet','--locked','--bin','gen_nusa_tx','--','--check-validator-key']\n"
        "key=json.load(sys.stdin)\n"
        "assert key['scheme']=='ed25519+ml-dsa-44'\n"
        "legacy='address' in key\n"
        f"print('Consensus address: {addr}')\n"
        f"print('Hybrid account address: {hybrid_addr}')\n"
        "print('Legacy manifest: '+str(legacy).lower())\n"
    )
    helper.chmod(0o700)
    ed = "11" * 32
    pq_pub = "22" * 1312
    pq_priv = "33" * 32
    key = {
        "consensus_address": addr,
        "hybrid_account_address": hybrid_addr,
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


def check(kit, *, check_only=True, overrides=None):
    env = os.environ.copy()
    env["PATH"] = str(kit.parent / "static-helper") + os.pathsep + env.get("PATH", "")
    env.update(overrides or {})
    args = ["bash", str(kit / "init-validator.sh")]
    if check_only:
        args.append("--check-only")
    return subprocess.run(args, env=env, capture_output=True, text=True, timeout=30)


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

    def test_preflight_policy_matches_runtime_boolean_and_genesis_intent(self):
        cases = (
            ({"NUSA_PRODUCTION": "treu"}, "NUSA_PRODUCTION"),
            ({"NUSA_GENESIS_HASH": "not-a-hash"}, "NUSA_GENESIS_HASH"),
            ({"NUSA_GENESIS_HASH": "0x" + "AB" * 32}, "NUSA_GENESIS_HASH"),
            ({"PRIVATE_PEERS_ONLY": "TRUE"}, "PRIVATE_PEERS_ONLY"),
            ({"PRIVATE_PEERS_ONLY": "1"}, "PRIVATE_PEERS_ONLY"),
            ({"PRIVATE_PEERS_ONLY": "true", "PRIVATE_PEERS": ", ,"}, "PRIVATE_PEERS_ONLY"),
            ({"PRIVATE_PEERS_ONLY": "treu"}, "PRIVATE_PEERS_ONLY"),
            ({"SENTRY_MODE": "treu"}, "SENTRY_MODE"),
            ({"NUSA_PRODUCTION": ""}, None),
            ({"NUSA_PRODUCTION": "FALSE", "PRIVATE_PEERS_ONLY": "0",
              "SENTRY_MODE": "FALSE"}, None),
            ({"PRIVATE_PEERS_ONLY": "TRUE", "PRIVATE_PEERS": "127.0.0.1:30303",
              "SENTRY_MODE": "1"}, None),
            ({"NUSA_GENESIS_HASH": "0x" + "ab" * 32}, None),
        )
        for updates, rejected_field in cases:
            with self.subTest(fields=tuple(updates), rejected_field=rejected_field):
                with tempfile.TemporaryDirectory() as td:
                    kit = fixture(pathlib.Path(td))
                    env = kit / ".env"
                    key = kit / "keys" / "validator-key.json"
                    lines = [line for line in env.read_text().splitlines()
                             if not any(line.startswith(name + "=") for name in updates)]
                    env.write_text("\n".join(lines + [f"{name}={value}"
                                   for name, value in updates.items()]) + "\n")
                    before = env.read_bytes(), key.read_bytes()
                    result = check(kit)
                    self.assertEqual(result.returncode == 0, rejected_field is None)
                    if rejected_field:
                        self.assertIn(rejected_field, result.stderr)
                        self.assertNotIn("Validation passed cleanly", result.stdout)
                    self.assertEqual(before, (env.read_bytes(), key.read_bytes()))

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


    def test_legacy_manifest_preserved_but_hybrid_node_id_is_not_consensus(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            key_file = kit / "keys" / "validator-key.json"
            key = json.loads(key_file.read_text())
            hybrid = key.pop("hybrid_account_address")
            consensus = key.pop("consensus_address")
            key["address"] = hybrid
            key_file.write_text(json.dumps(key))
            env = kit / ".env"
            env.write_text(env.read_text().replace(f"NODE_ID={consensus}", f"NODE_ID={hybrid}"))
            before = key_file.read_bytes(), env.read_bytes()
            denied = check(kit, check_only=False)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn("Ed25519 consensus address", denied.stdout + denied.stderr)
            self.assertEqual(before, (key_file.read_bytes(), env.read_bytes()))
            env.write_text(env.read_text().replace(f"NODE_ID={hybrid}", f"NODE_ID={consensus}"))
            self.assertEqual(check(kit).returncode, 0)

    def test_local_hybrid_address_rejected_in_validator_list(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            key = json.loads((kit / "keys" / "validator-key.json").read_text())
            env = kit / ".env"
            env.write_text(env.read_text().replace("VALIDATORS=\n", f"VALIDATORS={key['hybrid_account_address']}\n"))
            result = check(kit)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("local hybrid account", result.stdout + result.stderr)

    def test_existing_env_missing_key_never_regenerates(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            key = kit / "keys" / "validator-key.json"
            key.unlink()  # Only the temporary fixture.
            env = kit / ".env"
            before = env.read_bytes()
            result = check(kit, check_only=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("restore your backup", result.stdout + result.stderr)
            self.assertFalse(key.exists())
            self.assertEqual(env.read_bytes(), before)

    def test_symlink_private_file_refused_without_touching_target(self):
        for relative in ("keys/validator-key.json", ".env"):
            with self.subTest(relative=relative), tempfile.TemporaryDirectory() as td:
                kit = fixture(pathlib.Path(td))
                key = kit / relative
                target = pathlib.Path(td) / "sentinel"
                key.rename(target)
                before = target.read_bytes()
                key.symlink_to(target)
                result = check(kit, check_only=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("non-symlink", result.stdout + result.stderr)
                self.assertTrue(key.is_symlink())
                self.assertEqual(target.read_bytes(), before)

    def test_classical_consensus_kit_refuses_pq_activation(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            env = kit / ".env"
            env.write_text(env.read_text().replace("NUSA_REQUIRE_PQ=false", "NUSA_REQUIRE_PQ=true"))
            before = env.read_bytes()
            result = check(kit)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("classical consensus", result.stdout + result.stderr)
            self.assertEqual(env.read_bytes(), before)

    def test_dotenv_ambiguous_syntax_is_refused_without_leaking_values(self):
        cases = (
            ("duplicate", "\nNUSA_REQUIRE_PQ=false\n"),
            ("leading-space override", "\n NUSA_REQUIRE_PQ=true\n"),
            ("interpolation", "\nP2P_PEERS=${DO_NOT_PRINT_FIXTURE}\n"),
            ("quote syntax", '\nP2P_PEERS="DO_NOT_PRINT_FIXTURE"\n'),
            ("inline comment", "\nP2P_PEERS=peer:30303 # DO_NOT_PRINT_FIXTURE\n"),
            ("export syntax", "\nexport NODE_ID=DO_NOT_PRINT_FIXTURE\n"),
            ("compose directive", "\nCOMPOSE_ENV_FILES=DO_NOT_PRINT_FIXTURE\n"),
        )
        for label, suffix in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as td:
                kit = fixture(pathlib.Path(td))
                env = kit / ".env"
                env.write_text(env.read_text() + suffix)
                before = env.read_bytes()
                result = check(kit)
                self.assertNotEqual(result.returncode, 0, label)
                self.assertNotIn("DO_NOT_PRINT_FIXTURE", result.stdout + result.stderr)
                self.assertEqual(env.read_bytes(), before)

    def test_compose_environment_override_is_refused_even_if_file_passes(self):
        for key in ("NUSA_REQUIRE_PQ", "VALIDATORS", "VALIDATOR_PRIVKEY", "COMPOSE_ENV_FILES",
                    "COMPOSE_DISABLE_ENV_FILE", "COMPOSE_FILE"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as td:
                kit = fixture(pathlib.Path(td))
                env = kit / ".env"
                before = env.read_bytes()
                result = check(kit, overrides={key: "DO_NOT_PRINT_FIXTURE"})
                self.assertNotEqual(result.returncode, 0, key)
                self.assertNotIn("DO_NOT_PRINT_FIXTURE", result.stdout + result.stderr)
                self.assertEqual(env.read_bytes(), before)

    def test_literal_dotenv_crlf_comments_and_lists_are_preserved(self):
        with tempfile.TemporaryDirectory() as td:
            kit = fixture(pathlib.Path(td))
            env = kit / ".env"
            content = env.read_text() + "# Optional settings\nPOSTGRES_USER=nusa_user\nPOSTGRES_DB=nusa-validator\nP2P_PEERS=peer1:30303, peer2:30303\n"
            env.write_bytes(content.replace("\n", "\r\n").encode())
            before = env.read_bytes()
            result = check(kit)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(env.read_bytes(), before)

    def test_uri_and_healthcheck_values_refused_without_printing_value(self):
        for key, value in (("POSTGRES_PASSWORD", "DO_NOT_PRINT_FIXTURE@host:5432"),
                           ("POSTGRES_USER", "nusa;DO_NOT_PRINT_FIXTURE"),
                           ("POSTGRES_DB", "nusa DO_NOT_PRINT_FIXTURE")):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as td:
                kit = fixture(pathlib.Path(td))
                env = kit / ".env"
                lines = [line for line in env.read_text().splitlines() if not line.startswith(key + "=")]
                env.write_text("\n".join(lines) + "\n" + key + "=" + value + "\n")
                before = env.read_bytes()
                result = check(kit)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)
                self.assertNotIn("DO_NOT_PRINT_FIXTURE", result.stdout + result.stderr)
                self.assertEqual(env.read_bytes(), before)

    def test_invalid_values_are_not_echoed_to_terminal(self):
        for key in ("FAUCET_ENABLED", "TRUSTED_RPC", "NODE_ID"):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as td:
                kit = fixture(pathlib.Path(td))
                env = kit / ".env"
                lines = [line for line in env.read_text().splitlines() if not line.startswith(key + "=")]
                env.write_text("\n".join(lines) + "\n" + key + "=DO_NOT_PRINT_FIXTURE\n")
                result = check(kit)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)
                self.assertNotIn("DO_NOT_PRINT_FIXTURE", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
