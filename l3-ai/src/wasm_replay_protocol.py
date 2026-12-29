"""Offline replay observation wire format, intentionally non-authorizing.

This module never executes WASM, spawns a process, contacts a network service,
or supplies fraud proof evidence. It prepares bounded inputs for a local offline worker sharing Rust nusa-vm code,
and validates result shape. The transport and operator pin are separate.
A matching request ID/version is not attestation or proof of execution.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Dict

PROTOCOL = "zarax-l2-replay-v1"
MAX_REPLAY_REQUEST_BYTES = 32 * 1024 * 1024
MAX_REPLAY_RAW_BYTES = 16 * 1024 * 1024
MAX_REPLAY_RESPONSE_BYTES = 4096
MAX_BATCH_TXS = 1000
MAX_TX_DATA_BYTES = 256 * 1024
MAX_STATE_ENTRIES = 100_000
MAX_U128 = (1 << 128) - 1
MAX_FUEL_PER_TX = 1_000_000
_HEX = re.compile(r"[0-9a-f]{64}")
_ERROR_CODES = {"invalid_module", "invalid_abi", "execution_trap", "fuel_exhausted",
                "balance_insufficient", "balance_overflow", "worker_unavailable"}


class ReplayProtocolError(ValueError):
    """Invalid/unsupported observation; never an authorization to challenge."""


def _uint128(value: Any) -> str:
    if type(value) is int:
        n = value
    elif isinstance(value, str) and value.isascii() and value.isdecimal() and 0 < len(value) <= 39:
        n = int(value)
    else:
        raise ReplayProtocolError("invalid replay integer")
    if not 0 <= n <= MAX_U128:
        raise ReplayProtocolError("replay integer out of range")
    return str(n)


def _root(value: Any, allow_genesis: bool = False) -> str:
    if isinstance(value, str) and (allow_genesis and value == "genesis_root" or _HEX.fullmatch(value)):
        return value
    raise ReplayProtocolError("invalid replay root/fingerprint")


def _string(value: Any, max_bytes: int, *, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > max_bytes or not (empty or value):
        raise ReplayProtocolError("invalid replay string")
    try:
        if len(value.encode("utf-8")) > max_bytes:
            raise ReplayProtocolError("replay string byte budget")
    except UnicodeError as exc:
        raise ReplayProtocolError("invalid replay UTF-8") from exc
    return value


def _json_bytes(value: Dict[str, Any]) -> bytes:
    # Bound serialized bytes while encoding, rather than allocating an
    # unbounded escaped JSON document before checking its size.
    out = bytearray()
    encoder = json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    for part in encoder.iterencode(value):
        chunk = part.encode("utf-8")
        if len(out) + len(chunk) > MAX_REPLAY_REQUEST_BYTES:
            raise ReplayProtocolError("replay serialized input budget")
        out.extend(chunk)
    return bytes(out)


def prepare_replay_request(rules_fingerprint: str, prev_root: str,
                           pre_state: Dict[str, Any], txs: list[Dict[str, Any]]) -> tuple[str, bytes]:
    """Return request ID and canonical bytes; reported outputs/fuel are ignored.

    Fingerprint must come from an approved pinned release/rules manifest,
    not the node's or worker's self-description.
    """
    _root(rules_fingerprint)
    _root(prev_root, allow_genesis=True)
    if (not isinstance(pre_state, dict) or not isinstance(pre_state.get("balances"), dict)
            or not isinstance(pre_state.get("storage"), dict)
            or not isinstance(txs, list) or not 1 <= len(txs) <= MAX_BATCH_TXS):
        raise ReplayProtocolError("invalid replay shape")
    balances = pre_state["balances"]
    storage = pre_state["storage"]
    if len(balances) + len(storage) > MAX_STATE_ENTRIES:
        raise ReplayProtocolError("replay state entry budget")
    raw_size = 0

    def charge(value: str) -> str:
        nonlocal raw_size
        raw_size += len(value.encode("utf-8"))
        if raw_size > MAX_REPLAY_RAW_BYTES:
            raise ReplayProtocolError("replay raw input budget")
        return value

    canonical_balances = {charge(_string(k, 256)): charge(_uint128(v)) for k, v in balances.items()}
    # L2 namespace keys can include contract output keys up to 64 KiB plus
    # source/destination prefixes. Larger history is a coverage limitation.
    canonical_storage = {charge(_string(k, 66 * 1024)): charge(_string(v, 64 * 1024, empty=True))
                         for k, v in storage.items()}
    canonical_txs = []
    hashes = set()
    for tx in txs:
        if not isinstance(tx, dict):
            raise ReplayProtocolError("invalid replay transaction")
        tx_hash = charge(_string(tx.get("tx_hash"), 128))
        if tx_hash in hashes:
            raise ReplayProtocolError("duplicate replay transaction")
        hashes.add(tx_hash)
        raw = tx.get("data")
        if (not isinstance(raw, list) or len(raw) > MAX_TX_DATA_BYTES
                or any(type(b) is not int or not 0 <= b <= 255 for b in raw)):
            raise ReplayProtocolError("invalid replay bytecode/data")
        raw_size += len(raw)
        if raw_size > MAX_REPLAY_RAW_BYTES:
            raise ReplayProtocolError("replay raw input budget")
        canonical_txs.append({
            "hash": tx_hash,
            "from": charge(_string(tx.get("from"), 256)),
            "to": charge(_string(tx.get("to"), 256)),
            "value": charge(_uint128(tx.get("value"))),
            "data_b64": base64.b64encode(bytes(raw)).decode("ascii"),
        })
    body = {"protocol": PROTOCOL, "rules_fingerprint": rules_fingerprint,
            "prev_root": prev_root, "pre_state": {"balances": canonical_balances, "storage": canonical_storage},
            "transactions": canonical_txs}
    body_bytes = _json_bytes(body)
    if len(body_bytes) > MAX_REPLAY_REQUEST_BYTES - 128:
        raise ReplayProtocolError("replay request budget")
    request_id = hashlib.sha256(b"zarax-l2-replay-request:v1\0" + body_bytes).hexdigest()
    wire = _json_bytes({**body, "request_id": request_id})
    return request_id, wire


def parse_replay_observation(raw: bytes, *, request_id: str, rules_fingerprint: str,
                             expected_tx_count: int) -> Dict[str, Any]:
    """Verify response shape, correlation and pinned version; not execution."""
    _root(request_id)
    _root(rules_fingerprint)
    if (not isinstance(raw, bytes) or len(raw) > MAX_REPLAY_RESPONSE_BYTES
            or type(expected_tx_count) is not int or not 1 <= expected_tx_count <= MAX_BATCH_TXS):
        raise ReplayProtocolError("replay response budget/type")

    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ReplayProtocolError("duplicate replay response key")
            obj[key] = value
        return obj

    try:
        # The pinned Rust worker writes UTF-8 JSON on stdout. Parsing
        # bytes directly also accepts UTF-16/32 and a BOM via Python's
        # encoding auto-detection, which are not this wire format.
        resp = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ReplayProtocolError("invalid replay response") from exc
    if (not isinstance(resp, dict) or resp.get("protocol") != PROTOCOL
            or resp.get("request_id") != request_id
            or resp.get("rules_fingerprint") != rules_fingerprint):
        raise ReplayProtocolError("replay response identity/version mismatch")
    expected_common = {"protocol","request_id","rules_fingerprint","status"}
    status = resp.get("status")
    out: Dict[str, Any] = {
        "status": "untrusted_worker_observation",
        "worker_status": status,
        # INTENTIONALLY FALSE until the pinned engine, authenticated replay
        # inputs and isolated transport are implemented and independently tested.
        "usable_for_challenge": False,
    }
    if status == "computed":
        if (set(resp) != expected_common | {"state_root","tx_count","fuel_consumed"}
                or type(resp["tx_count"]) is not int or resp["tx_count"] != expected_tx_count
                or type(resp["fuel_consumed"]) is not int
                or not 0 <= resp["fuel_consumed"] <= MAX_FUEL_PER_TX * expected_tx_count):
            raise ReplayProtocolError("invalid computed replay observation")
        out["state_root"] = _root(resp["state_root"])
        out["fuel_consumed"] = resp["fuel_consumed"]
    elif status == "deterministic_error":
        if (set(resp) != expected_common | {"error_code","failed_tx_index"}
                or not isinstance(resp["error_code"], str)
                or resp["error_code"] not in _ERROR_CODES - {"worker_unavailable"}
                or type(resp["failed_tx_index"]) is not int
                or not 0 <= resp["failed_tx_index"] < expected_tx_count):
            raise ReplayProtocolError("invalid replay error observation")
        out["error_code"] = resp["error_code"]
    elif status == "unavailable":
        if set(resp) != expected_common | {"error_code"} or resp["error_code"] != "worker_unavailable":
            raise ReplayProtocolError("invalid worker availability response")
        out["error_code"] = resp["error_code"]
    else:
        raise ReplayProtocolError("unknown replay response status")
    return out
