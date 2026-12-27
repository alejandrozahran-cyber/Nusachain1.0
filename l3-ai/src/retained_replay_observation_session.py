"""Local TESTNET evidence session; no network, signer or chain authority.

One verifier-owned private directory per challenge. Not a distributed
registry, not safe against restoring/copying an old directory or a hostile
local owner. This is unrelated to the live watchdog journal.
"""
from contextlib import contextmanager
import json
import os
import secrets
import stat
import time

from retained_replay_anchor import require, root_hex, rollup_row_key
from retained_replay_observation import hash64, label_ok
from retained_replay_observation_cli import (
    MAX_TRUST_FILE, TRUST_FIELDS, fields, parse_trust, strict_json, verify_artifacts,
)
from wasm_replay_protocol import _root, _uint128

MAX_TTL = 3600
MAX_SESSION_FILE = MAX_TRUST_FILE + 256


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


@contextmanager
def private_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "session directory must be private and verifier owned")
        yield fd
    finally:
        os.close(fd)


def exclusive_file(directory, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)


def read_session(directory):
    fd = os.open("session.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600
                and 0 < info.st_size <= MAX_SESSION_FILE, "invalid session file")
        data = stream.read(MAX_SESSION_FILE + 1)
    require(0 < len(data) <= MAX_SESSION_FILE, "session file budget")
    return fields(strict_json(data), {"kind", "issued_at", "expires_at", "trust"})


def validate_trust(trust):
    data = canonical(trust)
    roster, context = parse_trust(data)
    require(all(label_ok(x.label) for x in roster)
            and len({x.label for x in roster}) == len(roster)
            and len({x.public_key for x in roster}) == len(roster),
            "invalid or duplicate pinned observer")
    require(hash64(context["challenge_id"]) and context["challenge_id"] != "0" * 64,
            "invalid session challenge")
    require(type(context["trusted_height"]) is int
            and 0 < context["trusted_height"] < 2**128, "invalid checkpoint height")
    root_hex(context["trusted_root"])
    root_hex(context["trusted_tip_hash"])
    _root(context["rules_fingerprint"])
    rollup_row_key(context["rollup_id"])
    batch = context["batch_id"]
    require(type(batch) is str and _uint128(batch) == batch and batch != "0",
            "invalid retained batch")
    return data


def issue_session(path, trusted_context, ttl_seconds):
    """Create a new private directory below the verifier's trusted parent.

    The caller independently supplies testnet checkpoint and roster; the
    returned public context contains the newly generated challenge. Only
    copy that context to sources, never the session directory itself.
    """
    fields(trusted_context, TRUST_FIELDS - {"challenge_id"})
    require(type(ttl_seconds) is int and 1 <= ttl_seconds <= MAX_TTL,
            "invalid session lifetime")
    trust = dict(trusted_context, challenge_id=secrets.token_hex(32))
    validate_trust(trust)
    issued_at = int(time.time())
    require(issued_at > 0, "invalid verifier clock")
    state = canonical({"kind": "offline-testnet-observation-session-v1",
                       "issued_at": issued_at, "expires_at": issued_at + ttl_seconds,
                       "trust": trust})
    require(len(state) <= MAX_SESSION_FILE, "session file budget")
    # No reuse, overwriting, or deletion. An interrupted issuance must be
    # discarded by the verifier, never repaired for reuse.
    os.mkdir(path, 0o700)
    with private_directory(path) as directory:
        exclusive_file(directory, "session.json", state)
    return trust


def require_fresh(state):
    issued, expiry = state["issued_at"], state["expires_at"]
    now = int(time.time())
    require(state["kind"] == "offline-testnet-observation-session-v1"
            and type(issued) is int and type(expiry) is int
            and 0 < issued <= now < expiry <= issued + MAX_TTL,
            "expired or invalid local observation session")


def verify_once(path, evidence_bytes):
    """Verify exact artifacts and atomically consume this local session.

    A successfully verified result is returned only after the exclusive
    consumption marker is durable. Invalid evidence leaves it unused.
    A crash after consuming may lose the result but cannot reissue it from
    this directory. A trusted local wall clock and filesystem are required.
    """
    with private_directory(path) as directory:
        state = read_session(directory)
        require_fresh(state)
        try:
            os.stat("consumed", dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            require(False, "local observation session already consumed")
        result = verify_artifacts(validate_trust(state["trust"]), evidence_bytes)
        require_fresh(state)
        # Race: only one verifier on this same filesystem can create the
        # marker. No successful result on I/O failure or a concurrent winner.
        exclusive_file(directory, "consumed", b"consumed\n")
        require_fresh(state)
        return result
