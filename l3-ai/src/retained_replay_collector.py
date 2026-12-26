"""Offline assembly of private, node-local L2 replay captures, not evidence.

No network, credentials, signing, live watchdog integration, persistent storage,
or authority. Captured request metadata is supplied by the local recorder; its
consistency is checked, not its authenticity. Any gap invalidates the whole
observation, and even success is never usable for challenges.
"""
from dataclasses import dataclass
import json
import re
from typing import Iterable

from wasm_replay_protocol import (
    MAX_BATCH_TXS, MAX_REPLAY_RAW_BYTES, MAX_STATE_ENTRIES, MAX_TX_DATA_BYTES,
    ReplayProtocolError, _root, _string, _uint128, prepare_replay_request,
)

MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_CAPTURE_BYTES = 64 * 1024 * 1024
MAX_PAGES = 16_384
MAX_VECTOR_LENGTH = 1_000_000
MAX_ROWS = 16
MAX_TX_SCAN = 256
SCOPE = "node_local_retained_data_not_cryptographic_availability"
SECTIONS = ("manifest", "transactions", "prestate_balances", "prestate_storage")
PAGE_FIELDS = {"version","snapshot","tip_height","tip_hash","rollup_id","batch_id",
               "section","retention","scope","coverage","batch","rows","next_cursor",
               "section_exhausted"}
BATCH_FIELDS = {"tx_count","rollup_type","timestamp","challenge_period_end","finalized",
                "reverted","previous_root","claimed_root","prestate_present",
                "prestate_balance_count","prestate_storage_count","transaction_vector_length"}
RETENTION_FIELDS = {"enabled","retention_secs","max_retained_batches",
                    "pruned_through_batch_id","next_batch_id","retained_batches"}


@dataclass(frozen=True)
class CapturedPage:
    # Actual request metadata, not inferred from response.
    rollup_id: str
    batch_id: str
    section: str
    snapshot: str | None
    cursor: str | None
    status: int
    body: bytes


@dataclass(frozen=True)
class CollectedReplay:
    request_id: str
    request: bytes
    claimed_root: str
    tip_height: str
    tip_hash: str
    tx_count: int
    scope: str = SCOPE
    usable_for_challenge: bool = False


def _require(ok, text):
    if not ok:
        raise ReplayProtocolError(text)


def _count(value, maximum):
    _require(type(value) is int and 0 <= value <= maximum, "invalid retained count")
    return value


def _decimal(value):
    _require(type(value) is str and _uint128(value) == value, "invalid retained decimal")
    return value


def _unique(pairs):
    out = {}
    for k, v in pairs:
        _require(k not in out, "duplicate retained page key")
        out[k] = v
    return out


def _json(raw):
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                         parse_constant=lambda _: _require(False, "non-finite retained value"))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ReplayProtocolError("invalid retained page JSON") from exc
    _require(type(obj) is dict and set(obj) == PAGE_FIELDS, "invalid retained page shape")
    return obj


def _bounded_root(v, *, genesis=False):
    _require(type(v) is dict and set(v) == {"value", "byte_length", "redacted"}
             and v["redacted"] is False, "retained root unavailable")
    root = _root(v["value"], allow_genesis=genesis)
    _require(type(v["byte_length"]) is int and v["byte_length"] == len(root),
             "retained root length mismatch")
    return root


def collect_replay_pages(captures: Iterable[CapturedPage], *, rollup_id: str,
                         batch_id: str, rules_fingerprint: str) -> CollectedReplay:
    """Consume manifest, then txs, balances, storage from their first pages.

    Rejects incomplete/excessive/misaligned captures without partial output.
    No retry/fetch: acquire a completely new capture after stale/busy/pruned
    or other unavailable status. Fingerprint is an independently trusted pin.
    """
    _string(rollup_id, 256)
    _require(_decimal(batch_id) != "0", "invalid batch ID")
    _root(rules_fingerprint)
    it = iter(captures)
    sentinel = object()
    pages = total_bytes = raw_bytes = 0
    manifest = None
    txs, hashes = [], set()
    state = {"balances": {}, "storage": {}}

    def charge(n):
        nonlocal raw_bytes
        raw_bytes += n
        _require(raw_bytes <= MAX_REPLAY_RAW_BYTES, "retained raw input budget")

    def read(section, cursor):
        nonlocal pages, total_bytes
        record = next(it, sentinel)
        _require(type(record) is CapturedPage, "retained capture incomplete")
        pages += 1
        _require(pages <= MAX_PAGES and type(record.body) is bytes
                 and 0 < len(record.body) <= MAX_PAGE_BYTES, "retained page budget")
        total_bytes += len(record.body)
        _require(total_bytes <= MAX_CAPTURE_BYTES, "retained capture budget")
        token = manifest["snapshot"] if manifest else None
        _require((record.rollup_id,record.batch_id,record.section,record.snapshot,record.cursor)
                 == (rollup_id,batch_id,section,token,cursor), "retained request sequence mismatch")
        _require(type(record.status) is int and record.status == 200,
                 "retained page unavailable; discard all sections")
        obj = _json(record.body)
        _require(type(obj["version"]) is int and obj["version"] == 1
                 and obj["rollup_id"] == rollup_id and obj["batch_id"] == batch_id
                 and obj["section"] == section and obj["scope"] == SCOPE
                 and obj["coverage"] == "retained_unverified", "retained coverage mismatch")
        _string(obj["snapshot"], 320)
        _decimal(obj["tip_height"])
        _string(obj["tip_hash"], 128)
        _require(type(obj["rows"]) is list and len(obj["rows"]) <= MAX_ROWS
                 and type(obj["section_exhausted"]) is bool
                 and obj["section_exhausted"] == (obj["next_cursor"] is None),
                 "retained row/cursor shape")
        if manifest:
            # Canonical serialized equality also distinguishes bool and int.
            for key in ("snapshot","tip_height","tip_hash","batch","retention"):
                _require(json.dumps(obj[key], sort_keys=True) == json.dumps(manifest[key], sort_keys=True),
                         "retained page metadata changed")
        return obj

    manifest = read("manifest", None)
    _require(manifest["rows"] == [] and manifest["section_exhausted"], "invalid retained manifest")
    batch = manifest["batch"]
    retention = manifest["retention"]
    _require(type(batch) is dict and set(batch) == BATCH_FIELDS
             and batch["reverted"] is False and batch["prestate_present"] is True
             and type(batch["finalized"]) is bool and batch["rollup_type"] == "Optimistic",
             "retained batch unsupported or incomplete")
    _require(type(retention) is dict and set(retention) == RETENTION_FIELDS
             and type(retention["enabled"]) is bool, "invalid retained policy")
    for key in ("retention_secs","max_retained_batches","retained_batches"):
        _count(retention[key], (1 << 64)-1)
    _require(int(_decimal(retention["pruned_through_batch_id"])) < int(batch_id)
             < int(_decimal(retention["next_batch_id"])), "retained batch outside policy")
    _decimal(batch["timestamp"])
    _decimal(batch["challenge_period_end"])
    previous = _bounded_root(batch["previous_root"], genesis=True)
    claimed = _bounded_root(batch["claimed_root"])
    tx_count = _count(batch["tx_count"], MAX_BATCH_TXS)
    vector = _count(batch["transaction_vector_length"], MAX_VECTOR_LENGTH)
    balances = _count(batch["prestate_balance_count"], MAX_STATE_ENTRIES)
    storage = _count(batch["prestate_storage_count"], MAX_STATE_ENTRIES)
    _require(0 < tx_count <= vector and balances + storage <= MAX_STATE_ENTRIES,
             "retained manifest count budget")

    start = 0
    cursor = None
    for section in SECTIONS[1:]:
        cursor = None
        last_key = None
        while True:
            page = read(section, cursor)
            nxt = page["next_cursor"]
            rows = page["rows"]
            if section == "transactions":
                # Sparse pages can have no matches; numeric scan must still
                # strictly advance and cover the promised vector prefix.
                end = vector if nxt is None else int(_decimal(nxt))
                _require(start <= end <= vector and end-start <= MAX_TX_SCAN
                         and (nxt is None or start < end < vector), "invalid retained scan cursor")
                prior = start - 1
                for row in rows:
                    _require(type(row) is dict and set(row) == {"source_index","tx_hash","from","to","value","data_hex"},
                             "invalid retained transaction row")
                    idx = _count(row["source_index"], vector)
                    _require(prior < idx < end, "retained transaction order/index mismatch")
                    prior = idx
                    h = _string(row["tx_hash"],128)
                    _require(h not in hashes and len(txs) < tx_count, "retained transaction count/duplicate")
                    hashes.add(h)
                    src, dst = _string(row["from"],256), _string(row["to"],256)
                    value = _decimal(row["value"])
                    raw = _string(row["data_hex"], MAX_TX_DATA_BYTES*2, empty=True)
                    _require(len(raw)%2 == 0 and re.fullmatch(r"[0-9a-f]*", raw) is not None,
                             "invalid retained data hex")
                    charge(sum(len(x.encode("utf-8")) for x in (h,src,dst,value)) + len(raw)//2)
                    txs.append({"tx_hash":h,"from":src,"to":dst,"value":value,"data":list(bytes.fromhex(raw))})
                start = end
            else:
                kind = "balances" if section == "prestate_balances" else "storage"
                maximum = balances if kind == "balances" else storage
                for row in rows:
                    _require(type(row) is dict and set(row) == {"key","value"}, "invalid retained map row")
                    key = _string(row["key"],256 if kind == "balances" else 1024)
                    _require((last_key is None or key > last_key) and len(state[kind]) < maximum,
                             "retained map ordering/count mismatch")
                    val = _decimal(row["value"]) if kind == "balances" else _string(row["value"],64*1024,empty=True)
                    charge(len(key.encode("utf-8")) + len(val.encode("utf-8")))
                    state[kind][key] = val
                    last_key = key
                if nxt is not None:
                    _require(bool(rows) and nxt == last_key, "invalid retained map cursor")
            if nxt is None:
                break
            cursor = nxt
    _require(len(txs) == tx_count and len(state["balances"]) == balances
             and len(state["storage"]) == storage, "retained snapshot count mismatch")
    _require(next(it, sentinel) is sentinel, "unexpected trailing retained page")
    request_id, wire = prepare_replay_request(rules_fingerprint, previous, state, txs)
    return CollectedReplay(request_id,wire,claimed,manifest["tip_height"],manifest["tip_hash"],tx_count)
