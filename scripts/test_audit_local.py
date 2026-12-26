"""Local harness guards; no process is started by these unit tests."""
import os
import pathlib
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_local
import benchmark_tps as bench


class AuditLocalGuardTest(unittest.TestCase):
    def test_port_is_loopback_candidate(self):
        port = audit_local.available_port()
        self.assertGreater(port, 1023)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))

    def test_reject_root_and_live_settings_before_starting_process(self):
        args = ["audit_local.py", "--pg-bin", "/nonexistent", "--stage", "layer"]
        with patch.object(sys, "argv", args), patch.object(audit_local.subprocess, "run") as run:
            with patch.object(os, "getuid", return_value=0):
                with self.assertRaises(SystemExit):
                    audit_local.main()
            with patch.object(os, "getuid", return_value=1000), patch.dict(os.environ, {"DATABASE_URL": "do-not-use"}):
                with self.assertRaises(SystemExit):
                    audit_local.main()
            with patch.object(os, "getuid", return_value=1000), patch.dict(os.environ, {"ZARAX_LOCAL_CONSENSUS_TIMINGS": "1"}):
                with self.assertRaises(SystemExit):
                    audit_local.main()
            run.assert_not_called()

    def test_local_cluster_creates_only_audit_databases(self):
        url = "postgres://zarax_local:dummy@127.0.0.1:54321"
        with patch.object(bench.subprocess, "run") as run, \
                patch.object(bench.h, "fresh_dbs"), patch.object(bench.h, "ensure_postgres"), \
                patch.object(bench.h, "stop_postgres"), patch.object(bench.h, "PG"):
            bench.configure_scratch_postgres(url, "/test/psql")
            bench.h.fresh_dbs(["nusa_bench_financial_0"])
            self.assertEqual(run.call_args.args[0], ["/test/psql", url + "/postgres", "-v", "ON_ERROR_STOP=1", "-c", 'CREATE DATABASE "nusa_bench_financial_0"'])
            with self.assertRaises(RuntimeError):
                bench.h.fresh_dbs(["existing_mainnet"])
            self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
