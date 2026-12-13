"""NUSA Chain Layer-3 AI Smart Contract & Rollup Watchdog Auditor."""

from __future__ import annotations

from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

try:
    from fastapi import FastAPI, HTTPException  # type: ignore
    import uvicorn  # type: ignore
except ImportError:  # pragma: no cover - host unittest without fastapi
    FastAPI = None  # type: ignore
    HTTPException = Exception  # type: ignore
    uvicorn = None  # type: ignore

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from nusa_client import NusaClient, compute_l2_state_root, hash_unsigned_tx  # noqa: E402
from security import (  # noqa: E402
    ApiKeyAuthMiddleware,
    AuditRequest,
    MAX_BODY_BYTES,
    MaxBodySizeMiddleware,
    ScanRequest,
    sanitize_path_segment,
)

MAX_CHALLENGED_BATCHES = 1000


class BatchExecutionAnomaly(Exception):
    """Raised when deterministic batch re-execution hits an invalid state transition."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class AuditResult:
    contract_address: str
    risk_score: float
    vulnerabilities: List[str]
    is_safe: bool
    recommendations: List[str]
    confidence: float


class AIContractAuditor:
    def __init__(self) -> None:
        self.rug_pull_patterns = [
            r"selfdestruct",
            r"onlyOwner.*transfer",
            r"_mint.*owner",
        ]

    def audit_contract(self, contract_code: str, address: str) -> AuditResult:
        vulnerabilities = []
        risk_score = 0.0

        for pattern in self.rug_pull_patterns:
            if re.search(pattern, contract_code, re.IGNORECASE):
                vulnerabilities.append(f"Rug pull pattern: {pattern}")
                risk_score += 40.0

        is_safe = risk_score < 30.0
        recommendations = ["No major issues"] if is_safe else ["High risk detected"]

        return AuditResult(
            contract_address=address,
            risk_score=min(risk_score, 100.0),
            vulnerabilities=vulnerabilities,
            is_safe=is_safe,
            recommendations=recommendations,
            confidence=95.0,
        )


def audit_api(contract_code: str, address: str) -> Dict[str, Any]:
    auditor = AIContractAuditor()
    result = auditor.audit_contract(contract_code, address)
    return {
        "contract": address,
        "risk_score": result.risk_score,
        "is_safe": result.is_safe,
        "vulnerabilities": result.vulnerabilities,
    }


def _is_hex_root(value: str) -> bool:
    if len(value) != 64:
        return False
    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def _extract_kv_writes(output: str) -> Dict[str, str]:
    writes: Dict[str, str] = {}
    trimmed = output.strip()
    if trimmed.startswith("kv:"):
        rest = trimmed[3:]
        if "=" in rest:
            key, val = rest.split("=", 1)
            key = key.strip()
            if key:
                writes[key] = val.strip()
        return writes
    if trimmed.startswith("{"):
        try:
            parsed = json.loads(trimmed)
        except json.JSONDecodeError:
            return writes
        if isinstance(parsed, dict) and isinstance(parsed.get("kv"), dict):
            for k, v in parsed["kv"].items():
                if k:
                    writes[str(k)] = v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))
    return writes


class RollupWatchdogAuditor:
    """Monitors L1 Optimistic Rollup batches and challenges anomalous state roots."""

    def __init__(self, client: NusaClient) -> None:
        self.client = client
        self._lock = threading.Lock()
        self.challenged_batches: Deque[Tuple[str, int]] = deque(
            maxlen=MAX_CHALLENGED_BATCHES
        )
        self._challenged_index: Set[Tuple[str, int]] = set()
        self.last_scan: Dict[str, Any] = {
            "scanned_at": 0,
            "rollups_checked": 0,
            "batches_checked": 0,
            "anomalies": [],
            "challenges": [],
            "error": None,
        }

    def _is_challenged(self, key: Tuple[str, int]) -> bool:
        with self._lock:
            return key in self._challenged_index

    def _mark_challenged(self, key: Tuple[str, int]) -> None:
        with self._lock:
            if key in self._challenged_index:
                return
            if len(self.challenged_batches) == self.challenged_batches.maxlen:
                evicted = self.challenged_batches[0]
                self._challenged_index.discard(evicted)
            self.challenged_batches.append(key)
            self._challenged_index.add(key)

    def inspect_optimistic_batch(
        self,
        rollup: Dict[str, Any],
        batch: Dict[str, Any],
        prev_expected_root: str,
    ) -> Optional[Dict[str, Any]]:
        """Detect structural or deterministic state-root anomalies in an Optimistic batch."""
        if batch.get("finalized") or batch.get("reverted"):
            return None

        batch_id = int(batch.get("batch_id", 0))
        claimed_root = str(batch.get("state_root", "")).strip()
        prev_root = str(batch.get("prev_state_root", "")).strip() or prev_expected_root
        tx_count = int(batch.get("tx_count", 0))
        reasons: List[str] = []

        if not claimed_root or (tx_count > 0 and claimed_root == "genesis_root"):
            reasons.append("missing_or_unchanged_state_root")
        elif claimed_root != "genesis_root" and not _is_hex_root(claimed_root):
            reasons.append("malformed_non_hex_state_root")

        if prev_expected_root and prev_root != prev_expected_root:
            reasons.append(
                f"prev_state_root_mismatch(expected={prev_expected_root},got={prev_root})"
            )

        batch_txs = [
            tx
            for tx in (rollup.get("transactions") or [])
            if int(tx.get("batch_id", -1)) == batch_id
        ]
        if len(batch_txs) != tx_count:
            reasons.append(
                f"tx_count_mismatch(declared={tx_count},actual={len(batch_txs)})"
            )

        pre_snap = batch.get("pre_batch_state")
        if pre_snap is not None and len(batch_txs) == tx_count:
            try:
                recomputed = self._recompute_batch_root(prev_root, pre_snap, batch_txs)
            except BatchExecutionAnomaly as anomaly:
                reasons.append(anomaly.reason)
            else:
                if recomputed is not None and recomputed != claimed_root:
                    reasons.append(
                        f"deterministic_root_mismatch(expected={recomputed},claimed={claimed_root})"
                    )

        if not reasons:
            return None

        return {
            "rollup_id": rollup.get("rollup_id"),
            "batch_id": batch_id,
            "claimed_state_root": claimed_root,
            "prev_state_root": prev_root,
            "reasons": reasons,
        }

    def _recompute_batch_root(
        self,
        prev_root: str,
        pre_snap: Dict[str, Any],
        batch_txs: List[Dict[str, Any]],
    ) -> Optional[str]:
        balances: Dict[str, int] = {
            str(addr): int(amt)
            for addr, amt in (pre_snap.get("balances") or {}).items()
            if int(amt) > 0
        }
        storage: Dict[str, str] = {
            str(k): str(v) for k, v in (pre_snap.get("storage") or {}).items()
        }
        tx_outputs: List[Tuple[str, str]] = []

        for tx in batch_txs:
            tx_hash = str(tx.get("tx_hash", ""))
            from_addr = str(tx.get("from", ""))
            to_addr = str(tx.get("to", ""))
            value = int(tx.get("value", 0))
            data_bytes = bytes(int(b) for b in (tx.get("data") or []))
            exec_out = tx.get("execution_output")

            if value < 0:
                raise BatchExecutionAnomaly("negative_transfer_value_in_batch_tx")
            if value > 0:
                from_bal = balances.get(from_addr, 0)
                if value > from_bal:
                    raise BatchExecutionAnomaly(
                        f"insufficient_balance_in_batch_tx(from={from_addr},need={value},have={from_bal})"
                    )
                rem = from_bal - value
                if rem == 0:
                    balances.pop(from_addr, None)
                else:
                    balances[from_addr] = rem
                balances[to_addr] = balances.get(to_addr, 0) + value

            is_wasm = len(data_bytes) >= 4 and data_bytes[:4] == b"\x00asm"
            if is_wasm:
                if exec_out is None:
                    raise BatchExecutionAnomaly("missing_wasm_execution_output")
                out_str = str(exec_out)
                for k, v in _extract_kv_writes(out_str).items():
                    storage[f"ns:{to_addr}:{from_addr}:{k}"] = v
                storage[f"tx:{tx_hash}:output"] = out_str
                tx_outputs.append((tx_hash, out_str))
            elif len(data_bytes) > 0:
                data_hash = hash_unsigned_tx(data_bytes).hex()
                storage[f"tx:{tx_hash}:data"] = data_hash
                tx_outputs.append((tx_hash, f"data:{data_hash}"))
            else:
                tx_outputs.append((tx_hash, f"transfer:{value}"))

        return compute_l2_state_root(prev_root, balances, storage, tx_outputs)

    def scan_and_challenge(
        self,
        dry_run: Optional[bool] = None,
        rollup_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        # Monotonic dry_run: HTTP/callers may never disable client.dry_run=True.
        effective_dry_run = self.client.dry_run or bool(dry_run)
        target_ids: Optional[Set[str]] = None
        if rollup_ids is not None:
            target_ids = set()
            for rid in rollup_ids:
                sanitize_path_segment(rid, "rollup_id")
                target_ids.add(rid)

        rollups = self.client.list_rollups()
        anomalies: List[Dict[str, Any]] = []
        challenges: List[Dict[str, Any]] = []
        batches_checked = 0

        for rollup in rollups:
            if rollup.get("rollup_type") != "Optimistic" or not rollup.get("active", True):
                continue

            rollup_id = str(rollup.get("rollup_id", ""))
            if target_ids is not None and rollup_id not in target_ids:
                continue

            prev_expected_root = "genesis_root"
            for batch in rollup.get("batches") or []:
                if batch.get("reverted"):
                    continue
                batches_checked += 1
                anomaly = self.inspect_optimistic_batch(rollup, batch, prev_expected_root)
                prev_expected_root = str(batch.get("state_root", prev_expected_root))

                if anomaly is None:
                    continue

                anomalies.append(anomaly)
                key = (rollup_id, int(anomaly["batch_id"]))
                if self._is_challenged(key):
                    continue

                evidence = json.dumps(
                    {
                        "auditor": self.client.keypair.address,
                        "detected_at": int(time.time()),
                        **anomaly,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")

                challenge_res = self.client.submit_fraud_proof(
                    rollup_id=rollup_id,
                    batch_id=int(anomaly["batch_id"]),
                    proof_bytes=evidence,
                    dry_run=effective_dry_run,
                )
                if not challenge_res.get("dry_run") and challenge_res.get("success") is True:
                    self._mark_challenged(key)
                challenges.append(
                    {
                        "rollup_id": rollup_id,
                        "batch_id": int(anomaly["batch_id"]),
                        "result": challenge_res,
                    }
                )

        summary = {
            "scanned_at": int(time.time()),
            "dry_run": effective_dry_run,
            "rollups_checked": len(rollups),
            "batches_checked": batches_checked,
            "anomalies": anomalies,
            "challenges": challenges,
            "error": None,
        }
        with self._lock:
            self.last_scan = summary
        return summary


def _create_default_client() -> NusaClient:
    return NusaClient()


nusa_client = _create_default_client()
watchdog = RollupWatchdogAuditor(nusa_client)
_stop_event = threading.Event()


def _watchdog_loop(poll_secs: float) -> None:
    while not _stop_event.is_set():
        try:
            watchdog.scan_and_challenge()
        except Exception as exc:  # pragma: no cover - background resilience
            with watchdog._lock:
                watchdog.last_scan = {
                    "scanned_at": int(time.time()),
                    "rollups_checked": 0,
                    "batches_checked": 0,
                    "anomalies": [],
                    "challenges": [],
                    "error": str(exc),
                }
        _stop_event.wait(poll_secs)


if FastAPI is not None:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        poll_secs = float(os.getenv("AUDITOR_POLL_SECS", "15"))
        thread: Optional[threading.Thread] = None
        if poll_secs > 0:
            _stop_event.clear()
            thread = threading.Thread(
                target=_watchdog_loop,
                args=(poll_secs,),
                name="l3-rollup-auditor",
                daemon=True,
            )
            thread.start()
        try:
            yield
        finally:
            _stop_event.set()
            if thread is not None and thread.is_alive():
                thread.join(timeout=1.0)

    app = FastAPI(title="NUSA AI Auditor", version="0.3.0", lifespan=lifespan)
    app.add_middleware(ApiKeyAuthMiddleware, api_key_env="L3_API_KEY")
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_BODY_BYTES)

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "healthy",
            "service": "nusa-l3-auditor",
            "dry_run": nusa_client.dry_run,
        }

    @app.post("/audit")
    def audit(payload: AuditRequest) -> Dict[str, Any]:
        return audit_api(payload.contract_code, payload.address)

    @app.get("/rollups/status")
    def rollups_status() -> Dict[str, Any]:
        with watchdog._lock:
            return watchdog.last_scan

    @app.post("/rollups/scan")
    def rollups_scan(payload: Optional[ScanRequest] = None) -> Dict[str, Any]:
        try:
            return watchdog.scan_and_challenge(
                dry_run=payload.dry_run if payload is not None else None,
                rollup_ids=payload.rollup_ids if payload is not None else None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
else:  # pragma: no cover
    app = None


if __name__ == "__main__":
    if uvicorn is None or app is None:
        raise RuntimeError("fastapi and uvicorn are required to run the HTTP server")
    port = int(os.getenv("NUSA_AI_PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
