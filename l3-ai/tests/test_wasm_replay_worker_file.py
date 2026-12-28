"""Local offline worker file admission; no real signer or replay authority."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import wasm_replay_worker as worker

OPTIONS = dict(expected_sha256=hashlib.sha256(b"abcd").hexdigest(),
               rules_fingerprint="a" * 64, prev_root="genesis_root",
               pre_state={"balances": {"alice": "10"}, "storage": {}},
               txs=[{"tx_hash": "fixture", "from": "alice", "to": "bob",
                     "value": "1", "data": []}])


@unittest.skipUnless(sys.platform == "linux", "Linux offline helper")
class WorkerFileAdmissionTests(unittest.TestCase):
    def test_fifo_does_not_block_before_file_type_check(self):
        with tempfile.TemporaryDirectory() as t:
            fifo = Path(t) / "worker.fifo"
            os.mkfifo(fifo, 0o700)
            # A subprocess keeps a baseline regression from hanging the suite.
            code = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from wasm_replay_worker import run_offline_observation, ReplayProtocolError
try:
    run_offline_observation(executable=Path(sys.argv[2]),
        expected_sha256="a"*64, rules_fingerprint="b"*64,
        prev_root="genesis_root", pre_state={"balances":{"alice":"10"},"storage":{}},
        txs=[{"tx_hash":"fixture","from":"alice","to":"bob","value":"1","data":[]}])
except ReplayProtocolError:
    sys.exit(0)
sys.exit(1)
"""
            src = str(Path(__file__).resolve().parents[1] / "src")
            run = subprocess.run([sys.executable, "-I", "-c", code, src, str(fifo)],
                                 capture_output=True, timeout=3, check=False,
                                 env={"LANG": "C", "TZ": "UTC"})
            self.assertEqual(run.returncode, 0)

    def test_digest_read_is_bounded_by_initial_size_and_one_growth_probe(self):
        with tempfile.TemporaryDirectory() as t:
            file = Path(t) / "worker"
            file.write_bytes(b"abcd")
            file.chmod(0o700)
            # Simulate extra bytes arriving after fstat, without changing a
            # real executable or spawning a worker.
            with patch.object(worker.os, "read", side_effect=[b"abcd", b"x", b"y", b""]) as read:
                with self.assertRaises(worker.ReplayProtocolError):
                    worker.run_offline_observation(executable=file, **OPTIONS)
                self.assertEqual([call.args[1] for call in read.call_args_list], [4, 1])

    def test_truncated_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as t:
            file = Path(t) / "worker"
            file.write_bytes(b"abcd")
            file.chmod(0o700)
            with patch.object(worker.os, "read", side_effect=[b"ab", b""]) as read:
                with self.assertRaises(worker.ReplayProtocolError):
                    worker.run_offline_observation(executable=file, **OPTIONS)
                self.assertEqual([call.args[1] for call in read.call_args_list], [4, 2])


if __name__ == "__main__":
    unittest.main()
