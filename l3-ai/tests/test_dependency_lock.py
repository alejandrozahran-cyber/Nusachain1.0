"""Hash-lock structure and profile boundaries; no package installation."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify_dependency_lock import check_runtime, validate_lock

HASH = " --hash=sha256:" + "a" * 64


class DependencyLockReviewTests(unittest.TestCase):
    def test_repository_lock_preserves_direct_pins(self):
        self.assertEqual(validate_lock(
            (ROOT / "requirements.txt").read_text(),
            (ROOT / "requirements-linux-amd64-cp311.lock").read_text(),
        ), 31)

    def test_compatible_transitives_retained(self):
        self.assertEqual(validate_lock("A_B[standard]==1.0", "a-b[standard]==1.0" + HASH + "\nfoo==2" + HASH), 2)

    def test_refuses_unhashed_duplicate_or_drifted_direct(self):
        for lock in ("a==1", "a==1" + HASH + "\nA==1" + HASH,
                     "a==2" + HASH, "b==1" + HASH,
                     "a==1 --hash=sha256:not-a-hash",
                     "a==1" + HASH + "\n-r other.txt"):
            with self.subTest(lock=lock), self.assertRaises(ValueError):
                validate_lock("a==1", lock)
        with self.assertRaises(ValueError):
            validate_lock("uvicorn[standard]==1", "uvicorn==1" + HASH)

    def test_rejects_wrong_runtime_profile(self):
        check_runtime("Linux", "x86_64", "CPython", (3, 11))
        for profile in (("Linux", "aarch64", "CPython", (3, 11)),
                        ("Linux", "x86_64", "CPython", (3, 12)),
                        ("Windows", "x86_64", "CPython", (3, 11)),
                        ("Linux", "x86_64", "PyPy", (3, 11))):
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                check_runtime(*profile)


if __name__ == "__main__":
    unittest.main()
