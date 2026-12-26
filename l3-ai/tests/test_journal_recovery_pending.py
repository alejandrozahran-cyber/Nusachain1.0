"""Synthetic journal recovery and strict observation regressions; no RPC or keys."""
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from challenge_journal import ChallengeJournal


class PendingRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "source.db"
        self.scope = (1313376900, "synthetic-signer", "a" * 64)
        self.root = "f" * 64
        self.digest = hashlib.sha256(self.root.encode()).hexdigest()
        self.op1, self.op2 = "0x" + "1" * 64, "0x" + "2" * 64
        self.journal = ChallengeJournal(str(self.path), *self.scope)
        self.addCleanup(self.journal.close)

    def batch(self, batch_id, **extra):
        return {"batch_id": batch_id, "state_root": self.root,
                "reverted": True, "finalized": False, **extra}

    def test_noncanonical_batch_observation_cannot_resolve_prepared_or_success(self):
        self.journal.reserve("r1", 1, self.digest, self.op1)
        self.journal.reserve("r1", 2, self.digest, self.op2)
        receipt = {"op_id": self.op2, "height": 9, "success": True}
        self.assertEqual(self.journal.observe(self.op2, receipt, None),
                         "receipt_success_pending_state")
        invalid = ["01", "001", "+1", " 1", "１", True, 1.0, None]
        for value in invalid:
            with self.subTest(value=value):
                self.assertEqual(self.journal.observe(self.op1, None, self.batch(value)),
                                 "prepared")
        for value in ["02", "002", "+2", " 2", "２", 2.0, None]:
            with self.subTest(value=value):
                self.assertEqual(self.journal.observe(self.op2, None, self.batch(value)),
                                 "receipt_success_pending_state")
        self.assertEqual(self.journal.pending_count(), 2)
        self.assertEqual(self.journal.observe(self.op1, None, self.batch("1")),
                         "reversion_unattributed")
        self.assertEqual(self.journal.observe(self.op2, None, self.batch(2)),
                         "receipt_and_reversion_observed")

    def test_full_u128_batch_id_requires_exact_identity_and_consistent_state(self):
        batch_id = (1 << 128) - 1
        self.journal.reserve("r1", batch_id, self.digest, self.op1)
        for malformed in (
            self.batch("0" + str(batch_id)),
            self.batch(batch_id - 1),
            self.batch(str(batch_id), state_root="e" * 64),
            self.batch(str(batch_id), finalized=True),
            self.batch(str(batch_id), reverted=1),
        ):
            self.assertEqual(self.journal.observe(self.op1, None, malformed), "prepared")
        self.assertEqual(self.journal.observe(self.op1, None, self.batch(str(batch_id))),
                         "reversion_unattributed")

    def test_abrupt_child_exit_after_reservation_preserves_pending_intent(self):
        # The child touches only another fixture journal. It exits without
        # cleanup immediately after the real synchronous reservation commits.
        child_path = self.path.with_name("abrupt.db")
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
from challenge_journal import ChallengeJournal
journal = ChallengeJournal(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
journal.reserve("r1", 1, sys.argv[6], sys.argv[7])
os._exit(17)
"""
        result = subprocess.run(
            [sys.executable, "-I", "-c", code,
             str(Path(__file__).resolve().parents[1] / "src"), str(child_path),
             str(self.scope[0]), self.scope[1], self.scope[2], self.digest, self.op1],
            env={"PATH": os.defpath, "LANG": "C"}, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 17, result.stderr.decode(errors="replace"))
        recovered = ChallengeJournal(str(child_path), *self.scope)
        try:
            self.assertEqual(recovered.pending_count(), 1)
            self.assertEqual(recovered.get("r1", 1)["op_id"], self.op1)
            self.assertEqual(recovered.observe(self.op1, None, None), "prepared")
            with self.assertRaises(sqlite3.IntegrityError):
                recovered.reserve("r1", 1, self.digest, self.op2)
        finally:
            recovered.close()

    def test_restored_pending_journal_retains_uncertainty_and_never_replaces_reservations(self):
        self.journal.reserve("r1", 1, self.digest, self.op1)
        self.journal.reserve("r1", 2, self.digest, self.op2)
        receipt = {"op_id": self.op2, "height": 9, "success": True}
        self.journal.observe(self.op2, receipt, None)
        original = [self.journal.get("r1", i) for i in (1, 2)]
        self.journal.close()
        copy_path = self.path.with_name("copy.db")
        fd = os.open(copy_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        source = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
        target = sqlite3.connect(copy_path)
        try:
            source.backup(target)
        finally:
            target.close()
            source.close()
        restored = ChallengeJournal(str(copy_path), *self.scope)
        try:
            self.assertEqual([restored.get("r1", i) for i in (1, 2)], original)
            self.assertEqual(restored.pending_count(), 2)
            self.assertEqual({r["op_id"] for r in restored.pending()}, {self.op1, self.op2})
            for i in (1, 2):
                with self.assertRaises(sqlite3.IntegrityError):
                    restored.reserve("r1", i, self.digest, "0x" + "3" * 64)
            with self.assertRaises(sqlite3.IntegrityError):
                restored.reserve("r2", 1, self.digest, self.op1)
            self.assertEqual(restored.observe(self.op1, None, None), "prepared")
            self.assertEqual(restored.observe(self.op2, None, None),
                             "receipt_success_pending_state")
            before = restored.get("r1", 2)
            for conflict in [{**receipt, "height": 10}, {**receipt, "success": False}]:
                with self.assertRaises(RuntimeError):
                    restored.observe(self.op2, conflict, self.batch(2))
                self.assertEqual(restored.get("r1", 2), before)
            self.assertEqual(restored.observe(self.op2, None, self.batch("2")),
                             "receipt_and_reversion_observed")
            self.assertEqual(restored.pending_count(), 1)
        finally:
            restored.close()
        source_journal = ChallengeJournal(str(self.path), *self.scope)
        try:
            self.assertEqual([source_journal.get("r1", i) for i in (1, 2)], original)
        finally:
            source_journal.close()


if __name__ == "__main__":
    unittest.main()
