#!/usr/bin/env python3
"""Real Rust key backup/restore and validator kit interoperability tests.

Run only with the compiled local helper from this exact checkout:
  cargo build --locked --bin gen_nusa_tx
  python3 scripts/test_pq_key_recovery.py --key-tool target/debug/gen_nusa_tx

All key material is disposable, confined to fresh private temp directories.
No node, network, deployment, or existing operator files are used.
"""
import argparse
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
KEY_TOOL = None
TOOL_ARGS = ["run", "--quiet", "--locked", "--bin", "gen_nusa_tx", "--"]


def scratch_env():
    # Never inherit a user's wallet secrets / policy / output destination.
    env = {
        key: val for key, val in os.environ.items()
        if not key.startswith(("NUSA_", "VALIDATOR_", "RPC_", "OPERATOR_", "WORLD_", "ZARAX_"))
    }
    env["NUSA_PRINT_PRIVATE_KEY"] = "false"
    return env


def run_tool(*args, env=None, stdin=None):
    return subprocess.run(
        [str(KEY_TOOL), *args], input=stdin, env=env or scratch_env(), text=True,
        capture_output=True, timeout=30,
    )


def read_export(path):
    fields = {}
    for line in path.read_text().splitlines():
        name, value = line.split("=", 1)
        if name in fields:
            raise AssertionError("duplicate key export field")
        fields[name] = value
    return fields


def make_export(path):
    env = scratch_env()
    env.update(NUSA_SIG_ALG="ml-dsa-44", NUSA_PRIVKEY="31" * 32,
               NUSA_KEY_OUT=str(path), NUSA_AMOUNT="0", NUSA_FEE="0")
    result = run_tool(env=env)
    if result.returncode != 0:
        raise AssertionError("scratch hybrid key export failed")
    return result, read_export(path)


def field(output, name):
    prefix = name + ": "
    values = [line[len(prefix):] for line in output.splitlines() if line.startswith(prefix)]
    if len(values) != 1:
        raise AssertionError("missing/duplicate public address output")
    return values[0]


def assert_no_seeds(test, result, fields):
    # A failed assertIn would print a private seed, even though synthetic.
    output = result.stdout + result.stderr
    for name in ("NUSA_PRIVKEY", "NUSA_PQ_PRIVKEY"):
        test.assertFalse(fields[name].removeprefix("0x") in output,
                         "private seed appeared in tool output")


def manifest(fields):
    return {
        "scheme": "ed25519+ml-dsa-44",
        "consensus_address": fields["NUSA_ED25519_ADDRESS"],
        "hybrid_account_address": fields["NUSA_HYBRID_ADDRESS"],
        "ed25519_privkey_hex": fields["NUSA_PRIVKEY"].removeprefix("0x"),
        "ed25519_pubkey_hex": fields["NUSA_ED25519_PUBKEY"].removeprefix("0x"),
        "mldsa44_seed_hex": fields["NUSA_PQ_PRIVKEY"].removeprefix("0x"),
        "mldsa44_pubkey_hex": fields["NUSA_PQ_PUBKEY"].removeprefix("0x"),
    }


class PqRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if KEY_TOOL is None:
            raise unittest.SkipTest("Run explicitly with --key-tool pointing to the compiled checkout helper")

    def test_real_key_backup_no_clobber_symlink_roundtrip_and_manifest(self):
        with tempfile.TemporaryDirectory(prefix="zarax-pq-scratch-") as temp:
            path = pathlib.Path(temp) / "keys.env"
            generated, backup = make_export(path)
            self.assertEqual(backup["NUSA_SIG_ALG"], "ml-dsa-44")
            self.assertEqual(backup["NUSA_PQ_SCHEME"], "ml-dsa-44")
            self.assertEqual(len(backup["NUSA_PQ_PUBKEY"].removeprefix("0x")), 2624)
            self.assertEqual(len(backup["NUSA_PQ_PRIVKEY"].removeprefix("0x")), 64)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            assert_no_seeds(self, generated, backup)
            self.assertNotEqual(backup["NUSA_ED25519_ADDRESS"], backup["NUSA_HYBRID_ADDRESS"])
            self.assertEqual(field(generated.stdout, "From address"), backup["NUSA_HYBRID_ADDRESS"])

            # Restore ALL keys from one backup into a second freshly
            # signed synthetic tx, without copying public data from stdout.
            recovered_env = scratch_env() | backup | {"NUSA_AMOUNT": "1", "NUSA_FEE": "1"}
            recovered = run_tool(env=recovered_env)
            self.assertEqual(recovered.returncode, 0, "backup restore failed")
            assert_no_seeds(self, recovered, backup)
            self.assertEqual(field(recovered.stdout, "Consensus address"), backup["NUSA_ED25519_ADDRESS"])
            self.assertEqual(field(recovered.stdout, "From address"), backup["NUSA_HYBRID_ADDRESS"])
            # A legacy incomplete export without the scheme selector,
            # or an explicitly wrong classical mode with hybrid fields,
            # cannot silently sign for an unrelated Ed-only address.
            legacy_env = recovered_env.copy()
            legacy_env.pop("NUSA_SIG_ALG")
            for ambiguous in (legacy_env, recovered_env | {"NUSA_SIG_ALG": "ed25519"}):
                result = run_tool(env=ambiguous)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("PQ key fields supplied", result.stderr)
                self.assertNotIn("Raw tx hex:", result.stdout)
                assert_no_seeds(self, result, backup)
            partial = recovered_env.copy()
            partial.pop("NUSA_PQ_PUBKEY")
            result = run_tool(env=partial)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("Raw tx hex:", result.stdout)
            assert_no_seeds(self, result, backup)

            before = path.read_bytes()
            denied = run_tool(env=recovered_env | {"NUSA_KEY_OUT": str(path)})
            self.assertNotEqual(denied.returncode, 0)
            self.assertTrue(path.read_bytes() == before, "existing export was overwritten")
            assert_no_seeds(self, denied, backup)
            link = pathlib.Path(temp) / "symlink.env"
            link.symlink_to(path)
            refusal = run_tool(env=recovered_env | {"NUSA_KEY_OUT": str(link)})
            self.assertNotEqual(refusal.returncode, 0)
            self.assertTrue(link.is_symlink() and path.read_bytes() == before)
            dangling = pathlib.Path(temp) / "dangling.env"
            missing = pathlib.Path(temp) / "must-stay-missing"
            dangling.symlink_to(missing)
            refusal = run_tool(env=recovered_env | {"NUSA_KEY_OUT": str(dangling)})
            self.assertNotEqual(refusal.returncode, 0)
            self.assertTrue(dangling.is_symlink())
            self.assertFalse(missing.exists())

            # Real cryptographic kit preflight checks both seeds, public
            # keys, and both distinct addresses, including a legacy fixture.
            key = manifest(backup)
            accepted = run_tool("--check-validator-key", stdin=json.dumps(key))
            self.assertEqual(accepted.returncode, 0, "valid manifest rejected")
            assert_no_seeds(self, accepted, backup)
            self.assertEqual(field(accepted.stdout, "Consensus address"), key["consensus_address"])
            self.assertEqual(field(accepted.stdout, "Hybrid account address"), key["hybrid_account_address"])
            legacy = key.copy()
            legacy["address"] = legacy.pop("hybrid_account_address")
            legacy.pop("consensus_address")
            accepted = run_tool("--check-validator-key", stdin=json.dumps(legacy))
            self.assertEqual(accepted.returncode, 0)
            self.assertEqual(field(accepted.stdout, "Legacy manifest"), "true")
            for name, replacement in (
                ("ed25519_privkey_hex", "32" * 32),
                ("ed25519_pubkey_hex", "00" * 32),
                ("mldsa44_seed_hex", "35" * 32),
                ("mldsa44_pubkey_hex", "00" * 1312),
                ("consensus_address", key["hybrid_account_address"]),
                ("hybrid_account_address", key["consensus_address"]),
                ("scheme", "ed25519+dilithium2"),
            ):
                bad = key | {name: replacement}
                result = run_tool("--check-validator-key", stdin=json.dumps(bad))
                self.assertNotEqual(result.returncode, 0, f"bad {name} accepted")
                assert_no_seeds(self, result, backup)

    def test_real_validator_kit_fresh_generation_and_legacy_preservation(self):
        with tempfile.TemporaryDirectory(prefix="zarax-validator-scratch-") as temp:
            root = pathlib.Path(temp)
            kit = root / "validator-kit"
            shutil.copytree(ROOT / "validator-kit", kit)
            # The scratch kit has no Cargo workspace. This explicit test
            # PATH shim forwards only the expected cargo command to the
            # REAL compiled tool (unlike static shell/config fixture mocks).
            wrapper_dir = root / "bin"
            wrapper_dir.mkdir(mode=0o700)
            wrapper = wrapper_dir / "cargo"
            wrapper.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                f"tool={str(KEY_TOOL)!r}\n"
                f"expected={TOOL_ARGS!r}\n"
                "assert sys.argv[1:1+len(expected)] == expected\n"
                "os.execv(tool,[tool,*sys.argv[1+len(expected):]])\n"
            )
            wrapper.chmod(0o700)
            env = scratch_env()
            env["PATH"] = str(wrapper_dir) + os.pathsep + env.get("PATH", "")

            def kit_run(*args):
                return subprocess.run(
                    ["bash", str(kit / "init-validator.sh"), *args],
                    env=env, capture_output=True, text=True, timeout=90,
                )

            # Production fields intentionally remain blank and preflight
            # fails until configured. The initializer must still produce a
            # valid fresh manifest and .env with no overwrite.
            kit_run()
            key_file = kit / "keys" / "validator-key.json"
            env_file = kit / ".env"
            self.assertTrue(key_file.is_file() and env_file.is_file(), "fresh kit files not generated")
            self.assertEqual(stat.S_IMODE(key_file.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)
            self.assertFalse(list((kit / "keys").glob(".keygen.*")), "temporary seed directory was retained")
            self.assertFalse(list(kit.glob(".env-new.*")), "temporary env file was retained")
            key = json.loads(key_file.read_text())
            public = run_tool("--check-validator-key", stdin=json.dumps(key))
            self.assertEqual(public.returncode, 0, "fresh kit failed actual key derivation")
            self.assertEqual(field(public.stdout, "Consensus address"), key["consensus_address"])
            self.assertNotEqual(key["consensus_address"], key["hybrid_account_address"])
            self.assertTrue("NODE_ID=" + key["consensus_address"] in env_file.read_text())
            # Only this disposable fixture becomes dev (no actual services).
            env_file.write_text(env_file.read_text().replace("NUSA_NETWORK=mainnet", "NUSA_NETWORK=dev"))
            result = kit_run("--check-only")
            self.assertEqual(result.returncode, 0, "fresh kit failed real preflight")
            before = key_file.read_bytes(), env_file.read_bytes()
            self.assertEqual(kit_run().returncode, 0, "existing kit check failed")
            self.assertTrue(before == (key_file.read_bytes(), env_file.read_bytes()),
                            "initializer rewrote existing key/config")

            # Old manifest labels hybrid address in 'address'. If old env
            # also uses hybrid as NODE_ID, refuse without touching either.
            legacy = key.copy()
            legacy["address"] = legacy.pop("hybrid_account_address")
            legacy.pop("consensus_address")
            key_file.write_text(json.dumps(legacy))
            env_file.write_text(env_file.read_text().replace(
                "NODE_ID=" + key["consensus_address"], "NODE_ID=" + key["hybrid_account_address"]))
            before = key_file.read_bytes(), env_file.read_bytes()
            denied = kit_run()
            self.assertNotEqual(denied.returncode, 0)
            self.assertTrue("Ed25519 consensus address" in denied.stdout + denied.stderr)
            self.assertTrue(before == (key_file.read_bytes(), env_file.read_bytes()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--key-tool", required=True, type=pathlib.Path)
    args = parser.parse_args()
    KEY_TOOL = args.key_tool.resolve(strict=True)
    unittest.main(argv=[__file__])
