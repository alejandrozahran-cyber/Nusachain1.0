"""Local harness guards; no process is started by these unit tests."""
import os
import pathlib
from pathlib import Path
import subprocess
import tempfile
import socket
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import audit_local
import benchmark_tps as bench
import audit_local_recovery as recovery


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


class LocalRecoveryTest(unittest.TestCase):
    def fixture(self, scratch):
        path = Path(scratch)
        (path / "data").mkdir()
        (path / "data" / "PG_VERSION").write_text("17\n")
        return {"pg_bin": Path("/synthetic/bin"), "port": 54321,
                "password": "a" * 48, "scratch": path}

    def test_refuses_non_synthetic_configuration_before_command(self):
        with tempfile.TemporaryDirectory(prefix="zarax-local-pg-") as tmp:
            args = self.fixture(tmp)
            for changed in ({"port": 0}, {"port": True}, {"password": "real"},
                            {"pg_bin": Path("relative")}, {"scratch": Path("/tmp")}):
                with patch.object(recovery.subprocess, "run") as run:
                    with self.assertRaises(RuntimeError):
                        recovery.restore_archive(**{**args, **changed})
                    run.assert_not_called()
            (Path(tmp) / "layer-scratch.dump").touch()
            with patch.object(recovery.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "already exists"):
                    recovery.restore_archive(**args)
                run.assert_not_called()

    def test_nonempty_target_fails_before_dump_or_restore(self):
        with tempfile.TemporaryDirectory(prefix="zarax-local-pg-") as tmp:
            args = self.fixture(tmp)
            for result in (f"{Path(tmp) / 'data'}|54321|{recovery.DESTINATION}|1",
                           f"/different/cluster|54321|{recovery.DESTINATION}|0",
                           f"{Path(tmp) / 'data'}|54322|{recovery.DESTINATION}|0"):
                with patch.object(recovery.subprocess, "run",
                        return_value=subprocess.CompletedProcess([],0,stdout=result+"\n")) as run:
                    with self.assertRaisesRegex(RuntimeError, "not empty or cluster identity differs"):
                        recovery.restore_archive(**args)
                    self.assertEqual(run.call_count, 1)
                    self.assertEqual(run.call_args.args[0][0], "/synthetic/bin/psql")

    def test_fixed_local_commands_no_destructive_restore_flags_or_inherited_pg(self):
        with tempfile.TemporaryDirectory(prefix="zarax-local-pg-") as tmp:
            args = self.fixture(tmp)
            archive = Path(tmp) / "layer-scratch.dump"
            def stub(command, **kwargs):
                if command[0].endswith("/psql"):
                    return subprocess.CompletedProcess(command,0,
                        stdout=f"{Path(tmp) / 'data'}|54321|{recovery.DESTINATION}|0\n")
                if command[0].endswith("/pg_dump"):
                    archive.write_bytes(b"synthetic archive")
                return subprocess.CompletedProcess(command,0)
            with patch.dict(os.environ, {"PGHOST": "external.invalid", "PGDATABASE": "other",
                                        "PGOPTIONS": "-c unsafe", "PGSERVICE": "other"}):
                with patch.object(recovery.subprocess,"run",side_effect=stub) as run:
                    recovery.restore_archive(**args)
            self.assertEqual(run.call_count, 3)
            commands = [c.args[0] for c in run.call_args_list]
            self.assertEqual(commands[1][-1], recovery.SOURCE)
            self.assertIn(f"--dbname={recovery.DESTINATION}", commands[2])
            self.assertIn("--single-transaction", commands[2])
            self.assertIn("--exit-on-error", commands[2])
            for call in run.call_args_list:
                command = call.args[0]
                self.assertIn("--host=127.0.0.1", command)
                self.assertNotIn(args["password"], " ".join(command))
                if command[0].endswith("/pg_restore"):
                    self.assertFalse(set(command) & {"--clean", "-c", "--create", "-C"})
                self.assertEqual(call.kwargs["env"]["PGPASSWORD"], args["password"])
                for key in ("PGHOST","PGOPTIONS","PGDATABASE","PGSERVICE"):
                    self.assertNotIn(key, call.kwargs["env"])
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
