"""Offline L3 native PQ provider fixture check, not a live signer.

All executable and JavaScript/fixture hashes must be independently obtained
from a trusted release. Never accept pins or paths from an RPC peer. This
runs only the fixed synthetic fixture; no production keys or signature output.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

_FILES = {
    "pq-l3-fixture.mjs": 64 * 1024,
    "lib.mjs": 128 * 1024,
    "pq-local.mjs": 64 * 1024,
    "fixtures/hybrid-v4-interop.json": 128 * 1024,
}
_MAX_NODE_BYTES = 256 * 1024**2
_HEX = re.compile(r"[0-9a-f]{64}")
_EXPECTED = {
    "version": 1,
    "scope": "synthetic_fixture_only",
    "scheme": "ml-dsa-44",
    "rust_fixture_verified": True,
    "native_fixture_signed_and_verified": True,
    "usable_for_live_signing": False,
}
_LIMIT_EXEC = """
import os, resource, sys
resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
resource.setrlimit(resource.RLIMIT_AS, (16 * 1024**3, 16 * 1024**3))
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.execve(sys.argv[1], sys.argv[1:], {'LANG': 'C', 'TZ': 'UTC'})
"""


class PqFixtureUnavailable(RuntimeError):
    """A failure is an unavailable preflight, never a classical fallback."""


def _copy_pinned(source: Path, destination: Path, digest: str, maximum: int,
                 *, executable: bool = False) -> None:
    if not source.is_absolute() or not isinstance(digest, str) or not _HEX.fullmatch(digest):
        raise PqFixtureUnavailable("explicit absolute path and hash required")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid not in (0, os.getuid())
                or before.st_mode & 0o022 or not 0 < before.st_size <= maximum
                or (executable and not before.st_mode & 0o111)):
            raise PqFixtureUnavailable("fixture source ownership, type or size refused")
        checksum = hashlib.sha256()
        length = 0
        with destination.open("xb") as output:
            while True:
                chunk = os.read(fd, min(1024 * 1024, maximum + 1 - length))
                if not chunk:
                    break
                length += len(chunk)
                if length > maximum:
                    raise PqFixtureUnavailable("fixture source size exceeded")
                checksum.update(chunk)
                output.write(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or length != before.st_size or checksum.hexdigest() != digest):
            raise PqFixtureUnavailable("fixture source hash or metadata mismatch")
        destination.chmod(0o500 if executable else 0o400)
    finally:
        os.close(fd)


def run_fixture_preflight(*, node: Path, wallet_directory: Path, pins: dict[str, str]) -> dict:
    """Verify and stage exact inputs into a private temporary directory.

    Limits protect against accidental unbounded execution of a trusted
    helper. This is not an OS sandbox or a defense against a hostile same-UID
    process. No live signer is enabled, even if preflight passes.
    """
    if sys.platform != "linux" or set(pins) != {"node", *_FILES}:
        raise PqFixtureUnavailable("Linux and complete explicit fixture pins required")
    try:
        with tempfile.TemporaryDirectory(prefix="zarax-l3-pq-fixture-") as tmp:
            scratch = Path(tmp)
            (scratch / "fixtures").mkdir(mode=0o700)
            _copy_pinned(node, scratch / "node", pins["node"], _MAX_NODE_BYTES, executable=True)
            for name, limit in _FILES.items():
                _copy_pinned(wallet_directory / name, scratch / name, pins[name], limit)
            with tempfile.TemporaryFile(dir=scratch) as output:
                result = subprocess.run(
                    [sys.executable, "-I", "-c", _LIMIT_EXEC, str(scratch / "node"),
                     str(scratch / "pq-l3-fixture.mjs")],
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                    cwd=scratch, env={"LANG": "C", "TZ": "UTC"}, timeout=15, check=False,
                )
                output.seek(0)
                raw = output.read(4097)
            if result.returncode or len(raw) > 4096:
                raise PqFixtureUnavailable("native PQ fixture unavailable")
            # Compare exact typed canonical expected JSON, not truthiness.
            # The helper writes no other data; duplicate keys also fail.
            expected = json.dumps(_EXPECTED, separators=(",", ":")).encode("ascii")
            if raw != expected:
                raise PqFixtureUnavailable("invalid native PQ fixture response")
            return dict(_EXPECTED)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise PqFixtureUnavailable("native PQ fixture preflight unavailable") from exc
