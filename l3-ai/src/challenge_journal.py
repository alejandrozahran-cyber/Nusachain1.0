"""Durable local fraud-challenge intent journal (no keys, proofs or signed bodies).

A reserved op ID is never automatically replaced/re-signed. Receipt and batch
observations are transport evidence from the configured trusted node, not
independent consensus or DA proofs.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import fcntl
except ImportError:  # live journal deliberately Linux/Unix only
    fcntl = None

from security import sanitize_path_segment

MAX_JOURNAL_RECORDS = 10_000
MAX_RECONCILE_PER_SCAN = 4
_OP_ID = re.compile(r"0x[0-9a-f]{64}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_UINT128_MAX = (1 << 128) - 1

def module_op_id(path: str, body: bytes, headers: Dict[str, str]) -> str:
    """Exact Ed25519 ModuleOp::id (src/core/module_log.rs), no secret storage."""
    if not path.startswith("/") or "?" in path:
        raise ValueError("journaled fraud path must not include query")
    h = hashlib.sha256(b"nusa-module-op:v1")
    for field in (path.encode("utf-8"), b"", body,
                  headers["x-nusa-signer"].encode("utf-8"),
                  headers["x-nusa-pubkey"].encode("utf-8"),
                  headers["x-nusa-signature"].encode("utf-8")):
        h.update(len(field).to_bytes(8, "big"))
        h.update(field)
    h.update(int(headers["x-nusa-nonce"]).to_bytes(8, "big"))
    h.update(int(headers["x-nusa-timestamp"]).to_bytes(8, "big", signed=True))
    h.update(int(headers["x-nusa-chain-id"]).to_bytes(4, "big"))
    return "0x" + h.hexdigest()


def _private_file(path: str) -> int:
    # Parent directory is operator-provisioned 0700, owned by service.
    if not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("journal requires no-follow private file support")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    meta = os.fstat(fd)
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
            or meta.st_mode & 0o077 or meta.st_nlink != 1):
        os.close(fd)
        raise RuntimeError("journal file must be privately owned, mode 0600")
    return fd


class ChallengeJournal:
    """Single-process exclusive SQLite journal bound to a chain and signer."""

    def __init__(self, path: str, chain_id: int, signer: str, chain_fingerprint: str):
        if fcntl is None:
            raise RuntimeError("live challenge journal needs exclusive Unix file locking")
        if (not isinstance(path, str) or not Path(path).is_absolute()
                or type(chain_id) is not int or not 0 <= chain_id <= 0xffffffff
                or not isinstance(signer, str) or not signer or len(signer) > 128
                or not isinstance(chain_fingerprint, str) or _DIGEST.fullmatch(chain_fingerprint) is None):
            raise ValueError("invalid journal scope")
        directory = os.lstat(os.path.dirname(path))
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
            raise RuntimeError("journal directory must be private and owned by service")
        self.chain_id = chain_id
        self.signer = signer
        self.chain_fingerprint = chain_fingerprint
        self._lock = threading.Lock()
        self._fd = _private_file(path + ".lock")
        self._db: Optional[sqlite3.Connection] = None
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fd = _private_file(path)
            os.close(fd)
            # Check any existing sqlite auxiliary files too; no unknown
            # shared-writable artifacts in the private journal directory.
            for suffix in ("-journal", "-wal", "-shm"):
                if os.path.lexists(path + suffix):
                    os.close(_private_file(path + suffix))
            self._db = sqlite3.connect(path, timeout=5, check_same_thread=False, isolation_level=None)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA journal_mode=DELETE")
            self._db.execute("PRAGMA synchronous=FULL")
            if self._db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("journal integrity check failed")
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS journal_scope (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), scope TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS attempts (
                    rollup_id TEXT NOT NULL, batch_id TEXT NOT NULL,
                    root_digest TEXT NOT NULL, op_id TEXT UNIQUE NOT NULL,
                    created_at INTEGER NOT NULL, checked_at INTEGER NOT NULL,
                    status TEXT NOT NULL CHECK(status IN (
                        'prepared', 'receipt_rejected', 'receipt_success_pending_state',
                        'receipt_and_reversion_observed', 'reversion_unattributed',
                        'finalization_observed', 'pruned_status_unknown')),
                    receipt_height TEXT,
                    PRIMARY KEY(rollup_id, batch_id));
            """)
            scope = json.dumps([chain_id, signer, chain_fingerprint], separators=(",", ":"))
            self._db.execute("INSERT OR IGNORE INTO journal_scope VALUES(1, ?)", (scope,))
            if self._db.execute("SELECT scope FROM journal_scope WHERE singleton=1").fetchone()[0] != scope:
                raise RuntimeError("journal scope mismatch")
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    @staticmethod
    def _key(rollup_id: str, batch_id: int) -> tuple[str, str]:
        sanitize_path_segment(rollup_id, "rollup_id")
        if type(batch_id) is not int or not 1 <= batch_id <= _UINT128_MAX:
            raise ValueError("invalid challenge batch id")
        return rollup_id, str(batch_id)

    def reserved(self, rollup_id: str, batch_id: int) -> bool:
        key = self._key(rollup_id, batch_id)
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM attempts WHERE rollup_id=? AND batch_id=?", key).fetchone() is not None

    def reserve(self, rollup_id: str, batch_id: int, root_digest: str, op_id: str) -> None:
        key = self._key(rollup_id, batch_id)
        if _DIGEST.fullmatch(root_digest) is None or _OP_ID.fullmatch(op_id) is None:
            raise ValueError("invalid journal digest/id")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                if self._db.execute("SELECT count(*) FROM attempts").fetchone()[0] >= MAX_JOURNAL_RECORDS:
                    raise RuntimeError("challenge journal full; audited archival required")
                self._db.execute(
                    "INSERT INTO attempts VALUES(?,?,?,?,?,?,?,NULL)",
                    (*key, root_digest, op_id, int(time.time()), 0, "prepared"))
                self._db.execute("COMMIT")
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def pending(self, limit: int = MAX_RECONCILE_PER_SCAN) -> List[Dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= MAX_RECONCILE_PER_SCAN:
            raise ValueError("reconcile budget out of range")
        with self._lock:
            rows = self._db.execute("""
                SELECT * FROM attempts WHERE status IN ('prepared','receipt_success_pending_state')
                ORDER BY checked_at, created_at, op_id LIMIT ?
            """, (limit,)).fetchall()
            out = [dict(row) for row in rows]
            # Never write request metadata, only the bounded polling order.
            order = self._db.execute("SELECT COALESCE(MAX(checked_at), 0) FROM attempts").fetchone()[0]
            for row in out:
                order += 1
                self._db.execute("UPDATE attempts SET checked_at=? WHERE op_id=?", (order, row["op_id"]))
            return out

    def pending_count(self) -> int:
        with self._lock:
            return self._db.execute(
                "SELECT count(*) FROM attempts WHERE status IN ('prepared','receipt_success_pending_state')"
            ).fetchone()[0]

    def get(self, rollup_id: str, batch_id: int) -> Optional[Dict[str, Any]]:
        key = self._key(rollup_id, batch_id)
        with self._lock:
            row = self._db.execute("SELECT * FROM attempts WHERE rollup_id=? AND batch_id=?", key).fetchone()
            return dict(row) if row else None

    def observe(self, op_id: str, receipt: Any, batch: Any) -> str:
        """Update from a strict receipt + *fresh* committed batch status.

        Missing/malformed observations leave an attempt unresolved. A success
        receipt alone is never called a confirmed reversion.
        """
        if not isinstance(op_id, str) or _OP_ID.fullmatch(op_id) is None:
            raise ValueError("invalid module op id")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT * FROM attempts WHERE op_id=?", (op_id,)).fetchone()
                if row is None:
                    raise RuntimeError("unknown local challenge reservation")
                status, height = row["status"], row["receipt_height"]
                if status not in ("prepared", "receipt_success_pending_state"):
                    self._db.execute("COMMIT")
                    return status
                if (isinstance(receipt, dict) and receipt.get("op_id") == op_id
                        and type(receipt.get("success")) is bool
                        and type(receipt.get("height")) is int and 0 <= receipt["height"] < 1 << 64):
                    if height is not None and height != str(receipt["height"]):
                        raise RuntimeError("conflicting journal receipt")
                    height = str(receipt["height"])
                    if receipt["success"]:
                        status = "receipt_success_pending_state"
                    elif status == "prepared":
                        status = "receipt_rejected"
                    else:
                        raise RuntimeError("conflicting journal receipt result")
                if isinstance(batch, dict):
                    raw_id = batch.get("batch_id")
                    # The Rust flexible integer serializer emits decimal
                    # strings; reject noncanonical or bool coercions.
                    # The reserved ID is already a canonical decimal u128.
                    # Compare text exactly instead of coercing remote strings
                    # (e.g. "01") to the same integer as the reservation.
                    if (((type(raw_id) is int and raw_id == int(row["batch_id"]))
                         or (type(raw_id) is str and raw_id == row["batch_id"]))
                            and isinstance(batch.get("state_root"), str)
                            and hashlib.sha256(batch["state_root"].encode("utf-8")).hexdigest() == row["root_digest"]
                            and type(batch.get("reverted")) is bool
                            and type(batch.get("finalized")) is bool
                            and not (batch["reverted"] and batch["finalized"])):
                        if batch["reverted"]:
                            status = ("receipt_and_reversion_observed" if status == "receipt_success_pending_state"
                                      else "reversion_unattributed" if status == "prepared" else status)
                        elif batch["finalized"] and status == "prepared":
                            status = "finalization_observed"
                self._db.execute("UPDATE attempts SET status=?, receipt_height=? WHERE op_id=?",
                                 (status, height, op_id))
                self._db.execute("COMMIT")
                return status
            except Exception:
                self._db.execute("ROLLBACK")
                raise
