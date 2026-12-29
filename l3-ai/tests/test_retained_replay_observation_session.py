"""Offline disposable local sessions, no live keys or nodes."""
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_retained_replay_observation as fixtures
from retained_replay_anchor import ReplayProtocolError
from retained_replay_observation import TESTNET_CHAIN_ID
from retained_replay_observation_session import issue_session, verify_once


class ObservationSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.fixture = fixtures.SignedObservationTests()
        self.fixture.setUp()
        self.base = dict(self.fixture.context, chain_id=TESTNET_CHAIN_ID,
                         roster=[{"label": r.label, "public_key": r.public_key.hex()}
                                 for r in self.fixture.roster])
        del self.base["challenge_id"]
        self.session = self.parent / "session"
        with patch("retained_replay_observation_session.time.time", return_value=1000):
            self.trust = issue_session(self.session, self.base, 10)

    def evidence(self, challenge=None):
        rows = []
        for capture, key in zip(self.fixture.captures, self.fixture.keys):
            signed = self.fixture.sign(capture, key, challenge_id=challenge or self.trust["challenge_id"])
            c = capture.collected
            rows.append({"observer": capture.source_label, "signature": signed.signature.hex(),
                         "request_id": c.request_id, "request_base64": base64.b64encode(c.request).decode(),
                         "claimed_root": c.claimed_root, "tip_height": c.tip_height,
                         "tip_hash": c.tip_hash, "tx_count": c.tx_count,
                         "proof_base64": base64.b64encode(capture.raw_proof).decode()})
        return json.dumps(rows).encode()

    def test_issued_challenge_is_fresh_and_session_not_overwritten(self):
        with patch("retained_replay_observation_session.time.time", return_value=1000):
            fresh = issue_session(self.parent / "second", self.base, 10)
            self.assertNotEqual(self.trust["challenge_id"], fresh["challenge_id"])
            self.assertEqual(len(fresh["challenge_id"]), 64)
            original = (self.session / "session.json").read_bytes()
            with self.assertRaises(FileExistsError):
                issue_session(self.session, self.base, 10)
            self.assertEqual(original, (self.session / "session.json").read_bytes())
        self.assertEqual(os.stat(self.session).st_mode & 0o777, 0o700)

    def test_invalid_evidence_does_not_consume_valid_session(self):
        with patch("retained_replay_observation_session.time.time", return_value=1001):
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence("a" * 64))
            self.assertFalse((self.session / "consumed").exists())
            result = verify_once(self.session, self.evidence())
            self.assertTrue(result.pinned_observer_signatures_verified)
            self.assertFalse(result.usable_for_challenge)
            self.assertFalse(result.l1_finality_verified)
            self.assertFalse(result.durable_availability_verified)
            self.assertFalse(result.independent_operator_ownership_verified)
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence())
            self.assertEqual((self.session / "consumed").read_bytes(), b"consumed\n")

    def test_expiry_backward_clock_and_invalid_context(self):
        for now in (999, 1010, 1011):
            with patch("retained_replay_observation_session.time.time", return_value=now):
                with self.assertRaises(ReplayProtocolError):
                    verify_once(self.session, self.evidence())
                self.assertFalse((self.session / "consumed").exists())
        for ttl in (True, 0, 3601):
            with self.assertRaises(ReplayProtocolError):
                issue_session(self.parent / "invalid", self.base, ttl)
        for context in (dict(self.base, chain_id=1313376900),
                        dict(self.base, trusted_height=True),
                        dict(self.base, roster=[self.base["roster"][0]] * 2),
                        dict(self.base, challenge_id="c" * 64)):
            with self.assertRaises(ReplayProtocolError):
                issue_session(self.parent / "invalid", context, 10)
            self.assertFalse((self.parent / "invalid").exists())

    def test_invalid_public_pin_does_not_issue_session(self):
        for point in fixtures.LOW_ORDER:
            base = dict(self.base, roster=[self.base["roster"][0],
                        dict(self.base["roster"][1], public_key=point.hex())])
            with self.subTest(point=point.hex()), patch(
                    "retained_replay_observation_session.time.time", return_value=1000):
                with self.assertRaises(ReplayProtocolError):
                    issue_session(self.parent / "invalid-point", base, 10)
                self.assertFalse((self.parent / "invalid-point").exists())

    def test_concurrent_verifiers_only_one_success(self):
        evidence = self.evidence()
        def consume(_):
            try:
                return verify_once(self.session, evidence).pinned_observer_signatures_verified
            except (ReplayProtocolError, FileExistsError):
                return False
        with patch("retained_replay_observation_session.time.time", return_value=1001):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(sum(pool.map(consume, range(4))), 1)

    def test_consume_survives_new_process(self):
        evidence_path = self.parent / "fixture.json"
        evidence_path.write_bytes(self.evidence())
        source = Path(__file__).resolve().parent.parent / "src"
        code = """
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from retained_replay_observation_session import verify_once
from retained_replay_anchor import ReplayProtocolError
with patch("retained_replay_observation_session.time.time", return_value=1001):
    try:
        result = verify_once(sys.argv[2], Path(sys.argv[3]).read_bytes())
    except (ReplayProtocolError, FileExistsError):
        sys.exit(1)
    assert result.pinned_observer_signatures_verified and not result.usable_for_challenge
"""
        args = [sys.executable, "-c", code, str(source), str(self.session), str(evidence_path)]
        first = subprocess.run(args, capture_output=True, timeout=10)
        self.assertEqual(first.returncode, 0, first.stderr)
        second = subprocess.run(args, capture_output=True, timeout=10)
        self.assertEqual(second.returncode, 1, second.stderr)

    def test_rejects_nonprivate_directory_and_existing_marker(self):
        with patch("retained_replay_observation_session.time.time", return_value=1001):
            alias = self.parent / "alias"
            alias.symlink_to(self.session, target_is_directory=True)
            with self.assertRaises(OSError):
                verify_once(alias, self.evidence())
            self.session.chmod(0o755)
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence())
            self.session.chmod(0o700)
            (self.session / "consumed").symlink_to(self.parent / "missing")
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence())

    def test_aliased_session_refused_without_consumption(self):
        original = self.session / "session.json"
        before = original.read_bytes()
        alias = self.parent / "session-alias.json"
        os.link(original, alias)
        with patch("retained_replay_observation_session.time.time", return_value=1001):
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence())
            self.assertFalse((self.session / "consumed").exists())
            self.assertEqual(alias.read_bytes(), before)
            alias.unlink()  # disposable test alias only
            self.assertTrue(verify_once(self.session, self.evidence()).pinned_observer_signatures_verified)

    def test_expiry_during_verification_does_not_return_result(self):
        with patch("retained_replay_observation_session.time.time", side_effect=[1001, 1010]):
            with self.assertRaises(ReplayProtocolError):
                verify_once(self.session, self.evidence())
        self.assertFalse((self.session / "consumed").exists())


if __name__ == "__main__":
    unittest.main()
