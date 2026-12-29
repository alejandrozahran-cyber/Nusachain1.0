"""Regression tests for Layer-3 AI security hardening (C2-3, C5-1..C5-3, H5-1..H5-4)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest import mock

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import auditor  # noqa: E402
import nusa_client  # noqa: E402
import security  # noqa: E402
import trading_bot  # noqa: E402


async def _run_asgi(app, method: str, path: str, headers=None, chunks=None):
    sent = []
    hdr_list = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    body_chunks = list(chunks if chunks is not None else [b"{}"])

    async def receive():
        if body_chunks:
            chunk = body_chunks.pop(0)
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": bool(body_chunks),
            }
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    await app(
        {"type": "http", "method": method, "path": path, "headers": hdr_list},
        receive,
        send,
    )
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], body


class L3SecurityTests(unittest.TestCase):
    def test_pure_blake3_fallback_matches_pinned_boundary_vectors(self):
        # Deterministic byte pattern i % 251; pinned against the native
        # blake3 1.0.1 provider. The empty digest is the published vector.
        vectors = (
            (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
            (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"),
            (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
            (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"),
            (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"),
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"),
            (4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"),
            (8193, "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b"),
            (16385, "1dabe216be2578830263b049de1639f39f05a4da616b9b78c7a5e4e41662fd1f"),
        )
        for length, expected in vectors:
            with self.subTest(length=length):
                data = bytes(i % 251 for i in range(length))
                if nusa_client.blake3 is not None:
                    self.assertEqual(nusa_client._blake3_digest(data).hex(), expected)
                with mock.patch.object(nusa_client, "blake3", None):
                    self.assertEqual(nusa_client._blake3_digest(data).hex(), expected)

    def test_c2_3_canonical_request_payload_binds_chain_id(self):
        kp = nusa_client.NusaKeypair.from_hex("0x" + "01" * 32)
        body = b'{"amount":5}'
        body_hash = hashlib.sha256(body).hexdigest()
        payload_1 = nusa_client.canonical_request_payload(
            "post", "/token/transfer", body, 9, 1700000000, chain_id=1313376900
        )
        expected = (
            f"nusa-signed-request:v2\n1313376900\nPOST\n/token/transfer\n{body_hash}\n9\n1700000000"
        ).encode("utf-8")
        self.assertEqual(payload_1, expected)

        hdrs_1 = kp.sign_http_headers(
            "POST", "/token/transfer", body, 9, 1700000000, chain_id=1313376900
        )
        hdrs_2 = kp.sign_http_headers(
            "POST", "/token/transfer", body, 9, 1700000000, chain_id=1313376901
        )
        self.assertEqual(hdrs_1["x-nusa-chain-id"], "1313376900")
        self.assertEqual(hdrs_2["x-nusa-chain-id"], "1313376901")
        self.assertNotEqual(hdrs_1["x-nusa-signature"], hdrs_2["x-nusa-signature"])

    def test_h5_1_path_segment_sanitization(self):
        self.assertEqual(
            security.sanitize_path_segment("rollup-main_1.0", "rollup_id"),
            "rollup-main_1.0",
        )
        for bad in [
            "",
            ".",
            "..",
            "../admin",
            "pool/../../x",
            "pool?foo=bar",
            "pool#frag",
            "pool name",
            "pool\n",
            "a" * 65,
        ]:
            with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                security.sanitize_path_segment(bad, "id")

        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("01" * 32), dry_run=True
        )
        with self.assertRaises(ValueError):
            client.get_dex_pool("../oracle/price")
        with self.assertRaises(ValueError):
            client.get_rollup("r1?evil=1")

    def test_classical_client_refuses_pq_policy_without_downgrade(self):
        # Known disposable Ed component from the Rust/Node v4 fixture.
        seed = "81" * 32
        fixture = json.loads(
            (_ROOT.parent / "wallet-app/fixtures/hybrid-v4-interop.json").read_text()
        )
        keypair = nusa_client.NusaKeypair.from_hex(seed)
        self.assertEqual(keypair.address, fixture["ed25519Address"])
        self.assertNotEqual(keypair.address, fixture["address"])
        for options in (
            {"NUSA_REQUIRE_PQ": "true"},
            {"NUSA_REQUIRE_PQ": " TRUE "},
            {"NUSA_REQUIRE_PQ": ""},
            {"NUSA_REQUIRE_PQ": "yes"},
            {"NUSA_SIG_ALG": "ml-dsa-44"},
            {"NUSA_SIG_ALG": "dilithium2"},
            {"NUSA_SIG_ALG": ""},
            {"NUSA_PQ_PUBKEY": fixture["rustHeaders"]["x-nusa-mldsa44-pubkey"]},
            {"NUSA_PQ_PRIVKEY": "82" * 32},
            {"NUSA_PQ_SCHEME": "ml-dsa-44"},
            {"NUSA_PQ_SIGN_CMD": ""},
            {"NUSA_HYBRID_ADDRESS": fixture["address"]},
            {"NUSA_HYBRID_BACKUP": "does-not-exist"},
        ):
            with self.subTest(option=next(iter(options))):
                with mock.patch.dict(os.environ, options, clear=True):
                    with mock.patch.object(nusa_client.NusaKeypair, "generate",
                                           side_effect=AssertionError("ephemeral downgrade")):
                        with self.assertRaisesRegex(RuntimeError, "Refusing to start or downgrade"):
                            nusa_client.NusaKeypair.from_env_or_ephemeral()
                        with self.assertRaisesRegex(RuntimeError, "Refusing to start or downgrade"):
                            nusa_client.NusaClient(keypair=keypair, dry_run=True)
                        with self.assertRaisesRegex(RuntimeError, "Refusing to start or downgrade"):
                            nusa_client.NusaClient(keypair=keypair, dry_run=False)
        with mock.patch.dict(os.environ, {"NUSA_REQUIRE_PQ": "false",
                                           "NUSA_SIG_ALG": "ed25519",
                                           "NUSA_PRIVATE_KEY": seed}, clear=True):
            self.assertEqual(nusa_client.NusaClient().keypair.address, fixture["ed25519Address"])

    def test_l3_process_entrypoints_reject_pq_before_service_or_rpc(self):
        # Exercise both real command entrypoints, not a mocked constructor.
        # The deliberately unusable loopback endpoint cannot be contacted
        # before configuration validation, and no service is started.
        env = {"PATH": os.environ.get("PATH", ""), "NUSA_REQUIRE_PQ": "true",
               "NUSA_PRIVATE_KEY": "81" * 32, "NUSA_L1_RPC": "http://127.0.0.1:1",
               "DRY_RUN": "true"}
        for entry in ("auditor.py", "trading_bot.py"):
            with self.subTest(entry=entry):
                run = subprocess.run([sys.executable, str(_SRC / entry)],
                                     env=env, capture_output=True, text=True,
                                     timeout=20)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("Refusing to start or downgrade", run.stderr)
                self.assertNotIn(env["NUSA_PRIVATE_KEY"], run.stderr + run.stdout)

    def test_h5_2_fail_closed_without_key_when_live_and_atomic_nonce(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(RuntimeError):
                nusa_client.NusaClient(dry_run=False)

        with tempfile.TemporaryDirectory() as tmpdir:
            nonce_path = os.path.join(tmpdir, "nonce.txt")
            c1 = nusa_client.NusaClient(
                keypair=nusa_client.NusaKeypair.from_hex("02" * 32),
                dry_run=True,
                nonce_file=nonce_path,
            )
            n1 = c1.next_nonce()
            n2 = c1.next_nonce()
            self.assertEqual(n2, n1 + 1)

            # Restart with fresh client using same nonce file: strictly monotonic.
            c2 = nusa_client.NusaClient(
                keypair=nusa_client.NusaKeypair.from_hex("02" * 32),
                dry_run=True,
                nonce_file=nonce_path,
            )
            n3 = c2.next_nonce()
            self.assertGreater(n3, n2)

    def test_live_keypair_public_suffix_and_private_file_provenance(self):
        seed = "09" * 32
        pair = nusa_client.NusaKeypair.from_hex(seed)
        valid = seed + pair.pubkey_bytes.hex()
        self.assertEqual(nusa_client.NusaKeypair.from_hex(valid).address, pair.address)
        with self.assertRaisesRegex(ValueError, "public suffix"):
            nusa_client.NusaKeypair.from_hex(seed + "00" * 32)
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "key"
            link = Path(directory) / "link"
            key.write_text(valid + "\n")
            key.chmod(0o600)
            link.symlink_to(key)
            with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(key)}, clear=True):
                self.assertEqual(nusa_client.NusaKeypair.from_env_or_ephemeral(
                    allow_ephemeral=False).address, pair.address)
                key.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
                key.chmod(0o600)
                key.write_text(seed + "00" * 32)
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
                key.write_text(valid)
                os.link(key, Path(directory) / "hard")
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
                (Path(directory) / "hard").unlink()
                key.write_bytes(b"x" * 513)
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
                key.write_text(valid)
            with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(link)}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
            missing = Path(directory) / "missing"
            with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(missing)}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "invalid live private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=False)
            self.assertEqual(key.read_text(), valid)

    def test_dry_run_explicit_key_file_is_private_and_does_not_fallback(self):
        seed = "42" * 32
        pair = nusa_client.NusaKeypair.from_hex(seed)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "key"
            key.write_text(seed + "\n")
            key.chmod(0o600)
            with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(key)}, clear=True):
                self.assertEqual(nusa_client.NusaKeypair.from_env_or_ephemeral(
                    allow_ephemeral=True).address, pair.address)
                key.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "invalid dry-run private key file"):
                    nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=True)
                key.chmod(0o600)
            link = root / "link"
            link.symlink_to(key)
            hardlink = root / "hardlink"
            os.link(key, hardlink)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            empty = root / "empty"
            empty.touch(mode=0o600)
            oversize = root / "oversize"
            oversize.write_bytes(b"x" * 513)
            oversize.chmod(0o600)
            for path in (key, link, hardlink, fifo, empty, oversize, root, root / "missing"):
                with self.subTest(path=path.name), mock.patch.dict(
                        os.environ, {"NUSA_KEY_FILE": str(path)}, clear=True), mock.patch.object(
                            nusa_client.NusaKeypair, "generate", side_effect=AssertionError("fallback")):
                    with self.assertRaisesRegex(RuntimeError, "invalid dry-run private key file"):
                        nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=True)
            self.assertEqual(key.read_text(), seed + "\n")
            hardlink.unlink()  # disposable test alias only
            with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(key)}, clear=True):
                self.assertEqual(nusa_client.NusaKeypair.from_env_or_ephemeral(
                    allow_ephemeral=True).address, pair.address)
        # No requested file or key: intentional dry-run behavior unchanged.
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                nusa_client.NusaKeypair, "generate", return_value=pair) as generate:
            self.assertIs(nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=True), pair)
            generate.assert_called_once()

    def test_explicit_key_changed_during_read_refused_in_both_modes(self):
        real_fdopen = os.fdopen
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "key"

            class ChangeAfterRead:
                def __init__(self, fd, *args, **kwargs):
                    self.stream = real_fdopen(fd, *args, **kwargs)

                def __enter__(self):
                    return self

                def __exit__(self, *_):
                    self.stream.close()

                def fileno(self):
                    return self.stream.fileno()

                def read(self, size):
                    raw = self.stream.read(size)
                    # Same-size change in a disposable fixture, never a
                    # production or live operator key.
                    old = key.stat()
                    key.write_text("13" * 32)
                    os.utime(key, ns=(old.st_atime_ns, old.st_mtime_ns + 1_000_000_000))
                    return raw

            for ephemeral, mode in ((True, "dry-run"), (False, "live")):
                key.write_text("42" * 32)
                key.chmod(0o600)
                with mock.patch.dict(os.environ, {"NUSA_KEY_FILE": str(key)}, clear=True), mock.patch(
                        "nusa_client.os.fdopen", ChangeAfterRead):
                    with self.assertRaisesRegex(RuntimeError, f"invalid {mode} private key file"):
                        nusa_client.NusaKeypair.from_env_or_ephemeral(allow_ephemeral=ephemeral)
                self.assertEqual(key.read_text(), "13" * 32)

    def test_live_nonce_private_restart_corruption_and_exhaustion(self):
        pair = nusa_client.NusaKeypair.from_hex("02" * 32)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nonce"
            def client():
                return nusa_client.NusaClient(keypair=pair, dry_run=False,
                                              nonce_file=str(path))
            with mock.patch.dict(os.environ, {}, clear=True):
                first = client()
                n1 = first.next_nonce()
                self.assertEqual(path.read_text(), f"{n1}\n")
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                restarted = client()
                n2 = restarted.next_nonce()
                self.assertGreater(n2, n1)
                # A sequential stale signer must not overwrite the newer file.
                with self.assertRaisesRegex(RuntimeError, "persistence failed"):
                    first.next_nonce()
                self.assertEqual(path.read_text(), f"{n2}\n")
                with self.assertRaisesRegex(RuntimeError, "operator recovery"):
                    first.next_nonce()
                for malformed in (b"", b"not a nonce", b"-1", b"+1", b"01",
                                  b"1 2", b"18446744073709551616", b"0" * 22):
                    path.write_bytes(malformed)
                    with self.subTest(malformed=malformed):
                        with self.assertRaisesRegex(RuntimeError, "invalid live nonce storage"):
                            client()
                        self.assertEqual(path.read_bytes(), malformed)
                path.write_bytes(b"18446744073709551615\n")
                exhausted = client()
                with self.assertRaisesRegex(RuntimeError, "operator recovery"):
                    exhausted.next_nonce()
                self.assertEqual(path.read_bytes(), b"18446744073709551615\n")
                path.write_bytes(b"123\n")
                path.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "invalid live nonce storage"):
                    client()
                path.chmod(0o600)
                target = Path(directory) / "target"
                path.rename(target)
                path.symlink_to(target)
                with self.assertRaisesRegex(RuntimeError, "invalid live nonce storage"):
                    client()
                self.assertEqual(target.read_bytes(), b"123\n")
                path.unlink()
                os.chmod(directory, 0o755)
                with self.assertRaisesRegex(RuntimeError, "invalid live nonce storage"):
                    client()
                os.chmod(directory, 0o700)
                self.assertFalse(path.exists())

    def test_live_nonce_directory_fsync_failure_latches_signing(self):
        pair = nusa_client.NusaKeypair.from_hex("02" * 32)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nonce"
            client = nusa_client.NusaClient(keypair=pair, dry_run=False,
                                           nonce_file=str(path))
            original_fsync = os.fsync
            def fail_directory(fd):
                import stat
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("test-only failure")
                return original_fsync(fd)
            with mock.patch.object(os, "fsync", side_effect=fail_directory):
                with self.assertRaisesRegex(RuntimeError, "persistence failed"):
                    client.next_nonce()
            written = int(path.read_text())
            with self.assertRaisesRegex(RuntimeError, "operator recovery"):
                client.next_nonce()
            self.assertEqual(int(path.read_text()), written)
            restarted = nusa_client.NusaClient(keypair=pair, dry_run=False,
                                               nonce_file=str(path))
            self.assertGreater(restarted.next_nonce(), written)

    def test_dry_run_requires_explicit_boolean_and_preserves_supported_values(self):
        pair = nusa_client.NusaKeypair.from_hex("0b" * 32)
        for value in ("treu", "enabled", "maybe", "2"):
            with self.subTest(value=value), mock.patch.dict(
                    os.environ, {"DRY_RUN": value}, clear=True):
                with self.assertRaisesRegex(ValueError, "DRY_RUN must be an explicit boolean"):
                    nusa_client.NusaClient(keypair=pair)
        for value in ("true", "1", "yes", "on", "TRUE", ""):
            with mock.patch.dict(os.environ, {"DRY_RUN": value}, clear=True):
                self.assertTrue(nusa_client.NusaClient(keypair=pair).dry_run)
        for value in ("false", "0", "no", "off", "FALSE"):
            with mock.patch.dict(os.environ, {"DRY_RUN": value}, clear=True):
                self.assertFalse(nusa_client.NusaClient(keypair=pair).dry_run)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(nusa_client.NusaClient(keypair=pair).dry_run)

    def test_manual_live_trade_requires_switches_and_never_signs_on_denial(self):
        pair = nusa_client.NusaKeypair.from_hex("0c" * 32)
        client = nusa_client.NusaClient(keypair=pair, dry_run=False,
                                       allowed_recipients=frozenset([pair.address]))
        client.submit_rollup_tx = mock.Mock(return_value={"success": True, "data": "tx_fixture"})
        bot = trading_bot.AITradingBot(client)
        params = dict(mode="rollup", rollup_id="fixture", amount_in=1,
                      to_address=pair.address, dry_run=False)
        for config in ({}, {"TRADING_LIVE_ENABLED": "false"},
                       {"TRADING_LIVE_ENABLED": "treu"},
                       {"TRADING_LIVE_ENABLED": "true", "TRADING_KILL_SWITCH": "true"},
                       {"TRADING_LIVE_ENABLED": "true", "TRADING_KILL_SWITCH": "treu"}):
            with self.subTest(config=config), mock.patch.dict(os.environ, config, clear=True):
                with self.assertRaises(PermissionError):
                    bot.execute_trade(**params)
                client.submit_rollup_tx.assert_not_called()
                self.assertEqual(bot._daily_volumes, [])
                self.assertEqual(len(bot.trade_history), 0)
        # The authorized branch uses a mock transport, no real signing or assets.
        with mock.patch.dict(os.environ, {"TRADING_LIVE_ENABLED": "true",
                                          "TRADING_KILL_SWITCH": "false"}, clear=True):
            self.assertFalse(bot.execute_trade(**params)["dry_run"])
            self.assertFalse(client.submit_rollup_tx.call_args.kwargs["dry_run"])
        with mock.patch.dict(os.environ, {"TRADING_LIVE_ENABLED": "false"}, clear=True):
            self.assertTrue(bot.execute_trade(**{**params, "dry_run": True})["dry_run"])
            self.assertTrue(client.submit_rollup_tx.call_args.kwargs["dry_run"])

    def test_manual_dex_policy_rechecked_after_quote(self):
        pair = nusa_client.NusaKeypair.from_hex("0d" * 32)
        client = nusa_client.NusaClient(keypair=pair, dry_run=False)
        client.submit_dex_swap = mock.Mock()
        client.get_dex_pool = mock.Mock(return_value={"reserve_a": 1000, "reserve_b": 2000})
        client.get_oracle_price = mock.Mock(return_value={"price_usd": 2.0})
        def quote(*args):
            os.environ["TRADING_KILL_SWITCH"] = "true"
            return {"amount_out": 100, "token_out": "USDC"}
        client.get_dex_quote = mock.Mock(side_effect=quote)
        bot = trading_bot.AITradingBot(client)
        with mock.patch.dict(os.environ, {"TRADING_LIVE_ENABLED":"true",
                                          "TRADING_KILL_SWITCH":"false"}, clear=True):
            with self.assertRaises(PermissionError):
                bot.execute_trade(mode="dex", pool_id="fixture", token_in="ZRAX",
                                  amount_in=10, dry_run=False)
        client.get_dex_quote.assert_called_once()
        client.submit_dex_swap.assert_not_called()
        self.assertEqual(bot._daily_volumes, [])
        self.assertEqual(len(bot.trade_history), 0)

    def test_unknown_live_trade_retains_reservation_and_latches_process(self):
        pair = nusa_client.NusaKeypair.from_hex("1b" * 32)
        for response in (TimeoutError("test-only"), {"pending": True}, {"success": False},
                         {"success": True}, {"success": True, "data": "fixture", "pending": True}):
            with self.subTest(response=response), mock.patch.dict(
                    os.environ, {"TRADING_LIVE_ENABLED":"true", "TRADING_KILL_SWITCH":"false"},
                    clear=True):
                client = nusa_client.NusaClient(keypair=pair, dry_run=False,
                                                allowed_recipients=frozenset([pair.address]))
                if isinstance(response, Exception):
                    client.submit_rollup_tx = mock.Mock(side_effect=response)
                else:
                    client.submit_rollup_tx = mock.Mock(return_value=response)
                bot = trading_bot.AITradingBot(client)
                params = dict(mode="rollup", rollup_id="fixture", amount_in=1,
                              to_address=pair.address, dry_run=False)
                with self.assertRaisesRegex(trading_bot.LiveTradeOutcomeUnknown,
                                            "manual reconciliation"):
                    bot.execute_trade(**params)
                self.assertEqual(sum(amt for _, amt in bot._daily_volumes), 1)
                self.assertTrue(bot._live_outcome_unknown)
                self.assertEqual(len(bot.trade_history), 0)
                with self.assertRaises(trading_bot.LiveTradeHalted):
                    bot.execute_trade(**params)
                client.submit_rollup_tx.assert_called_once()
                self.assertEqual(sum(amt for _, amt in bot._daily_volumes), 1)
                # Dry-run remains non-signing and usable for diagnostics.
                client.submit_rollup_tx = mock.Mock(return_value={"dry_run": True})
                self.assertTrue(bot.execute_trade(**{**params, "dry_run": True})["dry_run"])
                self.assertTrue(client.submit_rollup_tx.call_args.kwargs["dry_run"])

    def test_concurrent_live_trade_refused_without_reserving_extra_exposure(self):
        pair = nusa_client.NusaKeypair.from_hex("1c" * 32)
        client = nusa_client.NusaClient(keypair=pair, dry_run=False,
                                       allowed_recipients=frozenset([pair.address]))
        client.submit_rollup_tx = mock.Mock(return_value={"success": True, "data": "fixture"})
        bot = trading_bot.AITradingBot(client)
        params = dict(mode="rollup", rollup_id="fixture", amount_in=1,
                      to_address=pair.address, dry_run=False)
        with mock.patch.dict(os.environ, {"TRADING_LIVE_ENABLED":"true"}, clear=True):
            self.assertTrue(bot._live_submission_lock.acquire(blocking=False))
            try:
                with self.assertRaisesRegex(trading_bot.LiveTradeHalted, "in progress"):
                    bot.execute_trade(**params)
            finally:
                bot._live_submission_lock.release()
            client.submit_rollup_tx.assert_not_called()
            self.assertFalse(bot._live_outcome_unknown)
            self.assertEqual(bot._daily_volumes, [])
            self.assertFalse(bot.execute_trade(**params)["dry_run"])
            client.submit_rollup_tx.assert_called_once()

    def test_dex_live_receipt_requires_exact_identity_and_output(self):
        pair = nusa_client.NusaKeypair.from_hex("1d" * 32)
        receipt = {"success": True, "pool_id": "fixture", "trader": pair.address,
                   "token_in": "ZRAX", "token_out": "USDC",
                   "amount_in": "10", "amount_out": "100"}
        for mutation in (None, {"success": False}, {"pending": True}, {"pool_id":"other"},
                         {"trader":"other"}, {"token_in":"USDC"}, {"token_out":"ZRAX"},
                         {"amount_in":"11"}, {"amount_out":"1"}, {"amount_out":1.0}):
            with self.subTest(mutation=mutation), mock.patch.dict(
                    os.environ, {"TRADING_LIVE_ENABLED":"true"}, clear=True):
                client = nusa_client.NusaClient(keypair=pair, dry_run=False)
                client.get_dex_pool = mock.Mock(return_value={"reserve_a": 1000, "reserve_b": 2000})
                client.get_oracle_price = mock.Mock(return_value={"price_usd": 2.0})
                client.get_dex_quote = mock.Mock(return_value={"amount_out":100,"token_out":"USDC"})
                client.submit_dex_swap = mock.Mock(return_value={**receipt, **(mutation or {})})
                bot = trading_bot.AITradingBot(client)
                params = dict(mode="dex", pool_id="fixture", token_in="ZRAX",
                              amount_in=10, dry_run=False)
                if mutation is None:
                    self.assertFalse(bot.execute_trade(**params)["dry_run"])
                    self.assertFalse(bot._live_outcome_unknown)
                else:
                    with self.assertRaises(trading_bot.LiveTradeOutcomeUnknown):
                        bot.execute_trade(**params)
                    self.assertTrue(bot._live_outcome_unknown)
                client.submit_dex_swap.assert_called_once()
                self.assertEqual(sum(amt for _, amt in bot._daily_volumes), 10)

    def test_c5_1_and_c5_3_auth_middleware_and_body_size_limit(self):
        async def ok_app(_scope, receive, send):
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"ok":true}'})

        wrapped = security.MaxBodySizeMiddleware(
            security.ApiKeyAuthMiddleware(ok_app, api_key="top-secret-key"),
            max_bytes=256 * 1024,
        )

        # Unauthenticated /health allowed.
        status, _ = asyncio.run(_run_asgi(wrapped, "GET", "/health"))
        self.assertEqual(status, 200)

        # Missing or wrong key -> 401.
        status, _ = asyncio.run(_run_asgi(wrapped, "POST", "/trade"))
        self.assertEqual(status, 401)
        status, _ = asyncio.run(
            _run_asgi(wrapped, "POST", "/trade", headers={"authorization": "Bearer wrong"})
        )
        self.assertEqual(status, 401)

        # Empty expected key fails closed even when client sends a key.
        closed = security.ApiKeyAuthMiddleware(ok_app, api_key="")
        status, _ = asyncio.run(
            _run_asgi(closed, "POST", "/trade", headers={"x-api-key": "anything"})
        )
        self.assertEqual(status, 401)

        # Valid Bearer or X-API-Key passes.
        status, _ = asyncio.run(
            _run_asgi(
                wrapped,
                "POST",
                "/trade",
                headers={"authorization": "Bearer top-secret-key"},
            )
        )
        self.assertEqual(status, 200)
        status, _ = asyncio.run(
            _run_asgi(wrapped, "POST", "/trade", headers={"x-api-key": "top-secret-key"})
        )
        self.assertEqual(status, 200)

        # Oversized Content-Length -> 413 before auth/body handlers.
        status, _ = asyncio.run(
            _run_asgi(
                wrapped,
                "POST",
                "/trade",
                headers={
                    "authorization": "Bearer top-secret-key",
                    "content-length": str(256 * 1024 + 1),
                },
            )
        )
        self.assertEqual(status, 413)

        # Streaming oversized body without Content-Length -> 413.
        status, _ = asyncio.run(
            _run_asgi(
                wrapped,
                "POST",
                "/trade",
                headers={"authorization": "Bearer top-secret-key"},
                chunks=[b"a" * (150 * 1024), b"b" * (120 * 1024)],
            )
        )
        self.assertEqual(status, 413)

    def test_c5_1_monotonic_dry_run_and_recipient_allowlist(self):
        kp_allowed = nusa_client.NusaKeypair.from_hex("03" * 32)
        kp_evil = nusa_client.NusaKeypair.from_hex("04" * 32)
        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("05" * 32),
            dry_run=True,
            allowed_recipients=frozenset({kp_allowed.address}),
        )

        # HTTP dry_run=False CANNOT turn off client.dry_run=True.
        res = client.post_signed("/dex/swap", {"ok": True}, dry_run=False)
        self.assertTrue(res["dry_run"])

        # Allowlisted recipient succeeds in dry_run.
        tx_ok = client.send_native_tx(kp_allowed.address, 100, sequence=0, dry_run=False)
        self.assertTrue(tx_ok["dry_run"])

        # Non-allowlisted recipient rejected.
        with self.assertRaises(PermissionError):
            client.send_native_tx(kp_evil.address, 100, sequence=0, dry_run=True)

        bot = trading_bot.AITradingBot(client)
        rec = bot.execute_trade(
            mode="rollup",
            rollup_id="r1",
            amount_in=10,
            to_address=kp_allowed.address,
            dry_run=False,
        )
        self.assertTrue(rec["dry_run"])
        with self.assertRaises(PermissionError):
            bot.execute_trade(
                mode="rollup",
                rollup_id="r1",
                amount_in=10,
                to_address=kp_evil.address,
            )

    def test_batch49_dry_run_returns_no_usable_signature(self):
        # A dry-run response must not be replayable/broadcastable: no
        # signed headers, no payload values, no raw signed tx.
        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("09" * 32), dry_run=True
        )
        res = client.post_signed(
            "/dex/swap", {"amount_in": 12345, "secret_note": "do-not-leak"}
        )
        self.assertTrue(res["dry_run"])
        self.assertTrue(res["unsigned"])
        self.assertNotIn("headers", res)
        self.assertNotIn("payload", res)
        self.assertNotIn("nonce", res)
        self.assertEqual(res["payload_keys"], ["amount_in", "secret_note"])
        self.assertNotIn("do-not-leak", str(res))
        self.assertNotIn("12345", str(res))

        tx = client.send_native_tx(client.keypair.address, 100, sequence=0)
        self.assertTrue(tx["dry_run"])
        self.assertTrue(tx["unsigned"])
        self.assertNotIn("raw_hex", tx)
        self.assertNotIn("tx_hash", tx)
        self.assertEqual(tx["amount"], 100)

    def test_c5_2_risk_limits_slippage_and_oracle_circuit_breaker(self):
        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("06" * 32), dry_run=True
        )
        client.get_dex_pool = lambda _pid: {"reserve_a": 1_000, "reserve_b": 2_000}
        client.get_oracle_price = lambda _asset="ZRAX": {"price_usd": 2.0}
        client.get_dex_quote = lambda _pid, _tok, amt: {"amount_out": amt * 2}

        # Invalid risk_level rejected.
        with self.assertRaises(ValueError):
            trading_bot.AITradingBot(client, risk_level="yolo")

        bot = trading_bot.AITradingBot(
            client,
            max_trade_amount=1_000,
            max_daily_volume=700,
            risk_level="medium",  # effective max tx = 500
            max_slippage_bps=100,
            max_oracle_deviation_bps=500,
        )
        self.assertEqual(bot.effective_max_trade_amount(), 500)

        # Exceeding risk-adjusted per-tx cap rejected (501 > 500).
        with self.assertRaises(ValueError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=501)

        # Valid 400 succeeds, then another 400 exceeds MAX_DAILY_VOLUME (800 > 700).
        r1 = bot.execute_trade(mode="dex", pool_id="pool1", amount_in=400)
        self.assertEqual(r1["min_amount_out"], str((800 * 9900) // 10000))
        with self.assertRaises(ValueError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=400)

        # Zero quoted_out or min_amount_out <= 1 rejected.
        client.get_dex_quote = lambda _pid, _tok, _amt: {"amount_out": 0}
        with self.assertRaises(ValueError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=10)
        client.get_dex_quote = lambda _pid, _tok, _amt: {"amount_out": 1}
        with self.assertRaises(ValueError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=10)
        with self.assertRaises(ValueError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=10, min_amount_out=1)

        # Oracle circuit breaker trips when AMM spot diverges > 5%.
        client.get_dex_quote = lambda _pid, _tok, amt: {"amount_out": amt * 2}
        client.get_oracle_price = lambda _asset="ZRAX": {"price_usd": 3.0}  # 33% diff
        with self.assertRaises(RuntimeError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=10)

        # Missing oracle fails closed.
        client.get_oracle_price = lambda _asset="ZRAX": {}
        with self.assertRaises(RuntimeError):
            bot.execute_trade(mode="dex", pool_id="pool1", amount_in=10)

    def test_c5_3_strict_models_reject_int_data_and_bounded_deques(self):
        # Integer in `data` rejected by both TradeRequest and AuditRequest!
        with self.assertRaises(Exception):
            security.TradeRequest.model_validate(
                {"mode": "rollup", "rollup_id": "r1", "amount_in": 10, "data": 12345}
            )
        with self.assertRaises(Exception):
            security.AuditRequest.model_validate(
                {"contract_code": "contract X {}", "address": "nusa1a", "data": 12345}
            )
        # Non-hex or oversized hex rejected.
        with self.assertRaises(Exception):
            security.TradeRequest.model_validate(
                {"mode": "rollup", "rollup_id": "r1", "amount_in": 10, "data": "0xzzzz"}
            )
        # Extra unexpected field rejected.
        with self.assertRaises(Exception):
            security.AuditRequest.model_validate(
                {"contract_code": "", "extra_field": "bad"}
            )
        ok_trade = security.TradeRequest.model_validate(
            {"mode": "rollup", "rollup_id": "r1", "amount_in": 10, "data": "0xdeadbeef"}
        )
        self.assertEqual(security.validate_hex_data(ok_trade.data), b"\xde\xad\xbe\xef")

        # Bounded deque(maxlen=1000) for price_history, trade_history, challenged_batches.
        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("07" * 32), dry_run=True
        )
        bot = trading_bot.AITradingBot(client)
        self.assertEqual(bot.price_history.maxlen, 1000)
        self.assertEqual(bot.trade_history.maxlen, 1000)

        dog = auditor.RollupWatchdogAuditor(client)
        self.assertEqual(dog.challenged_batches.maxlen, 1000)
        for i in range(1200):
            dog._mark_challenged(("r1", i))
        self.assertEqual(len(dog.challenged_batches), 1000)
        self.assertEqual(len(dog._challenged_index), 1000)
        self.assertFalse(dog._is_challenged(("r1", 0)))
        self.assertTrue(dog._is_challenged(("r1", 1199)))

    def test_h5_4_auditor_flags_overdraft_anomaly_and_only_records_successful_live_challenge(self):
        client = nusa_client.NusaClient(
            keypair=nusa_client.NusaKeypair.from_hex("08" * 32),
            dry_run=False,
        )
        rollup = {
            "rollup_id": "opt1",
            "rollup_type": "Optimistic",
            "active": True,
            "state_root": "a" * 64,
            "pruned_through_batch_id": 0,
            "next_batch_id": 2,
            "batches": [
                {
                    "batch_id": 1,
                    "timestamp": 1800000000,
                    "challenge_period_end": 1800000000 + auditor.OPTIMISTIC_CHALLENGE_SECS,
                    "finalized": False, "reverted": False,
                    "prev_state_root": "genesis_root",
                    "state_root": "a" * 64,
                    "tx_count": 1,
                    "pre_batch_state": {"balances": {"nusa1alice": 10}, "storage": {}},
                }
            ],
            "transactions": [
                {
                    "batch_id": 1,
                    "tx_hash": "0xtx1",
                    "from": "nusa1alice",
                    "to": "nusa1bob",
                    "value": 999,  # overdraft > balance 10!
                    "data": [],
                }
            ],
        }
        client.list_rollups = lambda: [rollup]
        dog = auditor.RollupWatchdogAuditor(client)
        clock = [100.0]
        dog._clock = lambda: clock[0]

        # Failed fraud proof submission (success=False) must NOT poison challenged_batches.
        client.submit_fraud_proof = lambda **_kw: {"dry_run": False, "success": False}
        res_fail = dog.scan_and_challenge()
        self.assertEqual(len(res_fail["anomalies"]), 1)
        self.assertIn("insufficient_balance_in_batch_tx", res_fail["anomalies"][0]["reasons"][0])
        self.assertFalse(dog._is_challenged(("opt1", 1)))

        # Dry run must NOT record challenged_batches either.
        client.submit_fraud_proof = lambda **_kw: {"dry_run": True, "success": True}
        res_dry = dog.scan_and_challenge(dry_run=True)
        self.assertTrue(res_dry["dry_run"])
        self.assertFalse(dog._is_challenged(("opt1", 1)))

        # Failed live submissions are deferred; dry-run does not bypass
        # the live retry delay or poison the challenge index.
        deferred = dog.scan_and_challenge()
        self.assertEqual(deferred["challenges"], [])
        self.assertEqual(deferred["coverage_limitations"][-1]["reason"], "challenge_retry_deferred")
        clock[0] += auditor.CHALLENGE_RETRY_BASE_SECS
        # Live success=True records challenged_batches.
        client.submit_fraud_proof = lambda **_kw: {"dry_run": False, "success": True}
        res_ok = dog.scan_and_challenge()
        self.assertEqual(len(res_ok["challenges"]), 1)
        self.assertTrue(dog._is_challenged(("opt1", 1)))


class WatchdogReplayCoverageTests(unittest.TestCase):
    def test_pruned_history_does_not_trigger_false_fraud(self):
        client = nusa_client.NusaClient(keypair=nusa_client.NusaKeypair.from_hex("08" * 32),
                                        dry_run=True)
        previous = "a" * 64
        pre = {"balances": {"alice": 10}, "storage": {}}
        tx = {"batch_id": 5, "tx_hash": "tx", "from": "alice", "to": "bob",
              "value": 1, "data": []}
        expected = nusa_client.compute_l2_state_root(previous, {"alice": 9, "bob": 1},
                                                     {}, [("tx", "transfer:1")])
        rollup = {"rollup_id": "opt", "rollup_type": "Optimistic", "active": True,
                  "state_root": expected, "next_batch_id": 6,
                  "pruned_through_batch_id": 4, "transactions": [tx],
                  "batches": [{"batch_id": 5, "prev_state_root": previous,
                               "timestamp": 1800000000, "challenge_period_end": 1800000000 + auditor.OPTIMISTIC_CHALLENGE_SECS,
                               "finalized": False, "reverted": False,
                               "state_root": expected, "tx_count": 1,
                               "pre_batch_state": pre}]}
        client.list_rollups = lambda: [rollup]
        result = auditor.RollupWatchdogAuditor(client).scan_and_challenge()
        self.assertFalse(result["anomalies"])
        self.assertEqual(result["coverage_limitations"][0]["pruned_through_batch_id"], 4)

    def test_storage_write_cap_unicode_and_key_order(self):
        import json
        payload = {"kv": {str(i).zfill(4): {"z": "é", "a": True}
                          for i in reversed(range(1025))}}
        writes = auditor._extract_kv_writes(json.dumps(payload))
        self.assertEqual(len(writes), 1024)
        self.assertNotIn("1024", writes)
        self.assertEqual(writes["0000"], '{"a":true,"z":"é"}')
        with self.assertRaises(auditor.ReplayCoverageLimit):
            auditor._extract_kv_writes('{"kv":{"a":1.25}}')

    def test_recipient_balance_overflow_is_detected(self):
        client = nusa_client.NusaClient(keypair=nusa_client.NusaKeypair.from_hex("08" * 32),
                                        dry_run=True)
        dog = auditor.RollupWatchdogAuditor(client)
        pre = {"balances": {"alice": 1, "bob": (1 << 128) - 1}, "storage": {}}
        with self.assertRaises(auditor.BatchExecutionAnomaly):
            dog._recompute_batch_root("genesis_root", pre,
                [{"tx_hash": "t", "from": "alice", "to": "bob", "value": 1, "data": []}])


class L3HttpCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the deployed ASGI app, not just the middleware in isolation."""

    async def test_auditor_http_auth_and_health(self):
        import httpx

        self.assertIsNotNone(auditor.app)
        # ASGITransport deliberately does not run lifespan/watchdog threads.
        with mock.patch.dict(os.environ, {"L3_API_KEY": "test-only-key"}):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=auditor.app),
                base_url="http://testserver",
            ) as client:
                health = await client.get("/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.json()["status"], "healthy")
                self.assertIn(health.json()["watchdog_status"], ("not_scanned", "covered", "limited", "stale", "scanning", "idle", "dry_run", "anomaly"))
                self.assertIn("last_scan_age_secs", health.json())
                self.assertEqual(
                    (await client.get("/rollups/status")).status_code, 401
                )
                self.assertEqual(
                    (await client.get(
                        "/rollups/status", headers={"X-API-Key": "incorrect"}
                    )).status_code,
                    401,
                )
                self.assertEqual(
                    (await client.get(
                        "/rollups/status", headers={"Authorization": "Bearer test-only-key"}
                    )).status_code,
                    200,
                )
                # An authenticated malformed request must be rejected by schema validation.
                self.assertEqual(
                    (await client.post(
                        "/audit", json={"extra_field": "bad"}, headers={"X-API-Key": "test-only-key"}
                    )).status_code,
                    422,
                )


    async def test_auditor_http_source_coverage_is_not_attestation(self):
        import httpx
        with mock.patch.dict(os.environ, {"L3_API_KEY": "test-only-key"}):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=auditor.app),
                                         base_url="http://testserver") as client:
                valid={"address":"nusa1fixture","contract_code":"pragma solidity 0.8.24; contract C { function f() public pure returns (uint256) { return 1; } }"}
                self.assertEqual((await client.post("/audit",json=valid)).status_code,401)
                for code, expected_safe in (
                    (valid["contract_code"], True),
                    ("pragma solidity 0.8.24; contract C { function f() public {}", False),
                    ('(module (func (export "run") (frobnicate_op (i32.const 1))))', False),
                ):
                    response=await client.post("/audit",json={**valid,"contract_code":code},
                                               headers={"X-API-Key":"test-only-key"})
                    self.assertEqual(response.status_code,200)
                    payload=response.json()
                    self.assertEqual(payload["is_safe"],expected_safe)
                    self.assertEqual(payload["assessment_scope"],"source_heuristics_only")
                    self.assertFalse(payload["usable_as_security_attestation"])
                    self.assertEqual(payload["coverage_limited"],not expected_safe)


if __name__ == "__main__":
    unittest.main()
