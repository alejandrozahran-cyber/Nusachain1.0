"""Exercise the offline command with explicitly separate synthetic inputs."""
import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_retained_replay_observation as fixtures
from retained_replay_observation import TESTNET_CHAIN_ID
from retained_replay_observation_cli import MAX_TRUST_FILE, read_regular, ReplayProtocolError

CLI = Path(__file__).resolve().parent.parent / "src" / "retained_replay_observation_cli.py"


def b64(data):
    return base64.b64encode(data).decode("ascii")


class ObservationCLITests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.SignedObservationTests()
        fixture.setUp()
        self.trust = dict(fixture.context, chain_id=TESTNET_CHAIN_ID,
                          roster=[{"label": r.label, "public_key": r.public_key.hex()}
                                  for r in fixture.roster])
        self.evidence = []
        for signed in fixture.signed:
            capture = signed.capture
            c = capture.collected
            self.evidence.append({
                "observer": capture.source_label, "signature": signed.signature.hex(),
                "request_id": c.request_id, "request_base64": b64(c.request),
                "claimed_root": c.claimed_root, "tip_height": c.tip_height,
                "tip_hash": c.tip_hash, "tx_count": c.tx_count,
                "proof_base64": b64(capture.raw_proof),
            })
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.trust_path = Path(self.tmp.name) / "trusted.json"
        self.evidence_path = Path(self.tmp.name) / "observations.json"
        self.write_inputs()

    def write_inputs(self, trust=None, evidence=None):
        self.trust_path.write_text(json.dumps(self.trust if trust is None else trust))
        self.evidence_path.write_text(json.dumps(self.evidence if evidence is None else evidence))

    def cli(self, trust=None, evidence=None):
        return subprocess.run([sys.executable, str(CLI),
                               "--trusted-context", str(trust or self.trust_path),
                               "--observations", str(evidence or self.evidence_path)],
                              capture_output=True, text=True, timeout=10)

    def assert_denied(self, result):
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr.strip(), "offline retained observation verification failed")

    def test_valid_artifacts_read_only_and_non_authorizing(self):
        before = (self.trust_path.read_bytes(), self.evidence_path.read_bytes())
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        body = json.loads(result.stdout)
        self.assertTrue(body["pinned_observer_signatures_verified"])
        self.assertEqual(body["observer_count"], 2)
        for name in ("independent_operator_ownership_verified", "l1_finality_verified",
                     "durable_availability_verified", "usable_for_challenge"):
            self.assertIs(body[name], False)
        self.assertNotIn("request_base64", result.stdout)
        self.assertNotIn("proof_base64", result.stdout)
        self.assertEqual((self.trust_path.read_bytes(), self.evidence_path.read_bytes()), before)

    def test_refuses_untrusted_context_or_artifact_changes(self):
        for change in ({"chain_id": 1313376900}, {"chain_id": float(TESTNET_CHAIN_ID)},
                       {"challenge_id": "a"*64}, {"trusted_height": True},
                       {"trusted_root": "0x"+"1"*64}, {"extra": "unknown"}):
            with self.subTest(change=change):
                self.write_inputs(trust=dict(self.trust, **change))
                self.assert_denied(self.cli())
        for field, value in (("request_base64", "AB=="), ("proof_base64", "not base64"),
                             ("signature", "00"*64), ("tx_count", True),
                             ("public_key", "untrusted extra"), ("observer", "unknown")):
            with self.subTest(field=field):
                data = copy.deepcopy(self.evidence)
                data[0][field] = value
                self.write_inputs(evidence=data)
                self.assert_denied(self.cli())

    def test_file_changed_during_read_rejected(self):
        real_fdopen = os.fdopen
        path = self.trust_path
        original = path.read_bytes()

        class ChangeDuringRead:
            def __init__(self, fd, *args, **kwargs):
                self.stream = real_fdopen(fd, *args, **kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.stream.close()

            def fileno(self):
                return self.stream.fileno()

            def read(self, size):
                data = self.stream.read(size)
                # Actual scratch-file mutation at a deterministic boundary.
                path.write_bytes(original + b" ")
                return data

        with patch("retained_replay_observation_cli.os.fdopen", ChangeDuringRead):
            with self.assertRaises(ReplayProtocolError):
                read_regular(path, MAX_TRUST_FILE)
        self.assertEqual(path.read_bytes(), original + b" ")

    def test_file_replaced_before_open_rejected(self):
        real_open = os.open
        path = self.trust_path
        other = self.evidence_path
        other.write_bytes(path.read_bytes())

        def replace_then_open(name, flags, *args, **kwargs):
            os.replace(other, name)
            return real_open(name, flags, *args, **kwargs)

        with patch("retained_replay_observation_cli.os.open", replace_then_open):
            with self.assertRaises(ReplayProtocolError):
                read_regular(path, MAX_TRUST_FILE)

    def test_duplicate_members_separation_and_file_budget(self):
        self.trust_path.write_text('{"chain_id":1,"chain_id":2}')
        self.assert_denied(self.cli())
        self.write_inputs()
        self.assert_denied(self.cli(evidence=self.trust_path))
        link = Path(self.tmp.name) / "link.json"
        link.symlink_to(self.trust_path)
        self.assert_denied(self.cli(trust=link))
        fifo = Path(self.tmp.name) / "nonregular"
        os.mkfifo(fifo)
        self.assert_denied(self.cli(trust=fifo))
        with self.trust_path.open("wb") as stream:
            stream.truncate(MAX_TRUST_FILE+1)
        self.assert_denied(self.cli())


if __name__ == "__main__":
    unittest.main()
