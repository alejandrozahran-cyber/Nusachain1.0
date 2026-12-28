"""Offline replay worker runner for explicitly pinned local executables.

Not wired to the live watchdog, not an OS network sandbox, and never an
approval to challenge. Authentication of L2 prestate/history remains separate.
"""
from __future__ import annotations
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from wasm_replay_protocol import (
    MAX_REPLAY_RESPONSE_BYTES, ReplayProtocolError, prepare_replay_request,
    parse_replay_observation,
)

_HEX = re.compile(r"[0-9a-f]{64}")
# Linux-only offline helper. Limit resources before replacing this process;
# no preexec_fn in the potentially multithreaded parent. The Rust executable
# has no network, credential, file-write or signing functionality. These
# limits do not provide a general sandbox for arbitrary untrusted executables.
_LIMIT_AND_EXEC = """
import os, resource, sys
resource.setrlimit(resource.RLIMIT_CPU, (15, 16))
resource.setrlimit(resource.RLIMIT_AS, (8 * 1024**3, 8 * 1024**3))
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.execve(sys.argv[1], [sys.argv[1]], {'LANG': 'C', 'TZ': 'UTC'})
"""


def run_offline_observation(*, executable: Path, expected_sha256: str,
                            rules_fingerprint: str, prev_root: str,
                            pre_state: dict[str, Any], txs: list[dict[str, Any]]) -> dict[str, Any]:
    """Run a previously verified binary by file descriptor; never auto-discover.

    The digest and rules fingerprint must be independently pinned by the
    operator against a trusted release, not taken from node input. A computed
    root is still an untrusted observation; no challenge/output signing here.
    """
    if (sys.platform != "linux" or not isinstance(expected_sha256, str)
            or not _HEX.fullmatch(expected_sha256) or not isinstance(rules_fingerprint, str)
            or not _HEX.fullmatch(rules_fingerprint) or not isinstance(executable, Path)
            or not executable.is_absolute()):
        raise ReplayProtocolError("offline worker pin/platform unavailable")
    request_id, raw = prepare_replay_request(rules_fingerprint, prev_root, pre_state, txs)
    fd = -1
    try:
        # Opening a FIFO for reading can block before fstat sees that it
        # is not a file. Nonblocking open is harmless for a regular file.
        fd = os.open(executable, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_mode & 0o022
                or not before.st_mode & 0o111 or not 0 < before.st_size <= 512*1024*1024
                or before.st_uid not in (0, os.getuid())):
            raise ReplayProtocolError("offline worker file is not a private trusted executable")
        digest = hashlib.sha256()
        # Pin the observed byte budget as well as the digest. A file that
        # changes during hashing must not turn a bounded read into an
        # arbitrary-length scan. A trusted, immutable release remains
        # required; this is not protection from a hostile local owner.
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(1024*1024, remaining))
            if not chunk:
                raise ReplayProtocolError("offline worker executable truncated during hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise ReplayProtocolError("offline worker executable grew during hashing")
        after = os.fstat(fd)
        if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                or digest.hexdigest() != expected_sha256):
            raise ReplayProtocolError("offline worker executable digest mismatch")
        os.lseek(fd, 0, os.SEEK_SET)
        # Same open inode (no path lookup race), private scratch output,
        # bounded file size+CPU+virtual memory and wall-clock limit.
        with tempfile.TemporaryDirectory(prefix="zarax-replay-offline-") as scratch:
            with tempfile.TemporaryFile(dir=scratch) as output:
                result = subprocess.run(
                    [sys.executable, "-I", "-c", _LIMIT_AND_EXEC, f"/proc/self/fd/{fd}"],
                    input=raw, stdout=output, stderr=subprocess.DEVNULL, timeout=25,
                    cwd=scratch, env={"LANG":"C", "TZ":"UTC"}, pass_fds=(fd,), check=False,
                )
                if result.returncode != 0:
                    raise ReplayProtocolError("offline worker unavailable or invalid input")
                output.seek(0)
                response = output.read(MAX_REPLAY_RESPONSE_BYTES+1)
        return parse_replay_observation(response, request_id=request_id,
                                        rules_fingerprint=rules_fingerprint,
                                        expected_tx_count=len(txs))
    except (OSError, subprocess.SubprocessError) as exc:
        raise ReplayProtocolError("offline worker execution unavailable") from exc
    finally:
        if fd != -1:
            os.close(fd)
