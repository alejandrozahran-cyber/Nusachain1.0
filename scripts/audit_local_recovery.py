"""Database-only recovery drill for audit_local's freshly created scratch cluster.

Not an operator backup/restore CLI. No production databases, arbitrary
database names, supplied archives or external connections; the archive is
created in the operator-only temporary directory of the scratch wrapper.
"""
import os
from pathlib import Path
import re
import subprocess

SOURCE = "nusa_bench_layer_flow"
DESTINATION = "nusa_bench_layer_restore"


def restore_archive(*, pg_bin: Path, port: int, password: str, scratch: Path):
    """Dump the fixed scratch source and restore into a fresh scratch target.

    Caller is audit_local after fresh cluster initialization and source
    process shutdown, with fixed synthetic database names. This helper
    neither creates nor drops a database. Never restore over existing data.
    """
    if (not isinstance(pg_bin, Path) or not pg_bin.is_absolute()
            or type(port) is not int or not 1024 <= port <= 65535
            or type(password) is not str or re.fullmatch(r"[0-9a-f]{48}", password) is None
            or not isinstance(scratch, Path) or not scratch.is_absolute()
            or not scratch.is_dir() or scratch.is_symlink()
            or not scratch.name.startswith("zarax-local-pg-")
            or scratch.stat().st_uid != os.getuid()
            or scratch.stat().st_mode & 0o077
            or not (scratch / "data" / "PG_VERSION").is_file()):
        raise RuntimeError("recovery requires the fresh private audit scratch cluster")
    archive = scratch / "layer-scratch.dump"
    if archive.exists() or archive.is_symlink():
        raise RuntimeError("recovery archive already exists")
    common = ["--host=127.0.0.1", f"--port={port}", "--username=zarax_local",
              "--no-password", "--no-owner", "--no-acl"]
    # Use generated scratch credential only in child environment, not argv/log.
    # No arbitrary PG options, startup profiles, inherited database or endpoints.
    env = {"PATH": os.defpath, "LANG": "C", "TZ": "UTC", "PGPASSWORD": password,
           "PGCONNECT_TIMEOUT": "5"}
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    # Refuse a non-empty target before the import. The wrapper has just
    # created this database; no table changes in an existing destination.
    check = subprocess.run([str(pg_bin / "psql"), "-X", "--no-password",
                            "--host=127.0.0.1", f"--port={port}", "--username=zarax_local",
                            "-d", DESTINATION, "-At", "-v", "ON_ERROR_STOP=1",
                            "-c", "SELECT current_setting('data_directory'), "
                                  "current_setting('port'), current_database(), "
                                  "(SELECT count(*) FROM pg_class c JOIN pg_namespace n "
                                  "ON n.oid = c.relnamespace WHERE n.nspname NOT IN "
                                  "('pg_catalog','information_schema') "
                                  "AND n.nspname NOT LIKE 'pg_toast%')"],
                           env=env, check=True, capture_output=True, text=True, timeout=15)
    expected = f"{scratch / 'data'}|{port}|{DESTINATION}|0"
    if check.stdout.strip() != expected:
        raise RuntimeError("scratch restore destination is not empty or cluster identity differs")
    subprocess.run([str(pg_bin / "pg_dump"), *common, "--format=custom",
                    f"--file={archive}", SOURCE], env=env, check=True, timeout=120)
    if not archive.is_file() or archive.is_symlink() or not 0 < archive.stat().st_size <= 64*1024*1024:
        raise RuntimeError("scratch archive missing or oversized")
    archive.chmod(0o600)
    subprocess.run([str(pg_bin / "pg_restore"), *common, "--exit-on-error",
                    "--single-transaction", f"--dbname={DESTINATION}", str(archive)],
                   env=env, check=True, timeout=120)
    print("PASS logical scratch PostgreSQL dump restored into a fresh database", flush=True)
