"""Verify a bounded retained L2 capture against an explicitly trusted L1 root.

Existing module-row-v4 Merkle inclusion only: no network, certificate
verification, DA promise, live watchdog, signing, or challenge authorization.
For large/proof-unavailable rollup rows the result remains unavailable.
"""
from dataclasses import dataclass
import json
import re

from nusa_client import _blake3_digest
from retained_replay_collector import CollectedReplay, SCOPE
from wasm_replay_protocol import (
    ReplayProtocolError, _root, _string, _uint128, prepare_replay_request,
)

SCHEME = "merkle-v2-consensus-auth-nonces"
MAX_VALUE_BYTES = 64 * 1024
MAX_PROOF_RESPONSE_BYTES = 384 * 1024
MAX_LEAVES = (1 << 64) - 1
HEX = re.compile(r"[0-9a-f]+")
HASH = re.compile(r"0x[0-9a-f]{64}")


@dataclass(frozen=True)
class RootBoundReplay:
    request_id: str
    checkpoint_height: int
    checkpoint_tip_hash: str
    checkpoint_root: str
    scope: str = "retained_module_row_inclusion_at_supplied_trusted_root"
    usable_for_challenge: bool = False


def require(ok, reason):
    if not ok:
        raise ReplayProtocolError(reason)


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate committed proof key")
        out[key] = value
    return out


def strict_json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda _: require(False, "non-finite committed proof value"))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ReplayProtocolError("invalid committed proof JSON") from exc


def root_hex(value):
    require(type(value) is str and HASH.fullmatch(value) is not None, "invalid L1 checkpoint hash")
    return bytes.fromhex(value[2:])


def rollup_row_key(rollup_id):
    _string(rollup_id, 256)
    # Rust escape_segment percent-encodes every byte outside [A-Za-z0-9._-].
    escaped = "".join(chr(b) if b in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
                      else f"%{b:02X}" for b in rollup_id.encode("utf-8"))
    key = "module/module-row-v4:rollups:rollups:" + escaped
    return _string(key, 256)


def leaf_hash(key, value):
    k = key.encode("utf-8")
    return _blake3_digest(b"nusa-merkle-leaf-v1" + len(k).to_bytes(8, "little") + k
                  + len(value).to_bytes(8, "little") + value)


def node_hash(left, right):
    return _blake3_digest(b"nusa-merkle-node-v1" + left + right)


def verify_leaf(root, key, value, proof):
    require(type(proof) is dict and set(proof) == {"key","leaf_index","leaf_count","steps"}
            and proof["key"] == key, "invalid committed proof identity")
    index, count, steps = proof["leaf_index"], proof["leaf_count"], proof["steps"]
    require(type(index) is int and type(count) is int and 0 <= index < count <= MAX_LEAVES
            and type(steps) is list and len(steps) == (count - 1).bit_length(),
            "invalid committed proof shape")
    current = leaf_hash(key, value)
    for step in steps:
        require(type(step) is dict and set(step) == {"sibling","sibling_is_left"}
                and type(step["sibling_is_left"]) is bool
                and step["sibling_is_left"] == bool(index % 2)
                and type(step["sibling"]) is str and len(step["sibling"]) == 64
                and HEX.fullmatch(step["sibling"]) is not None,
                "invalid committed path step")
        sibling = bytes.fromhex(step["sibling"])
        # The existing tree duplicates the final unpaired leaf at each level.
        if count % 2 == 1 and index == count - 1:
            require(current == sibling, "invalid duplicated odd-tail path")
        current = node_hash(sibling, current) if index % 2 else node_hash(current, sibling)
        index //= 2
        count = (count + 1) // 2
    require(current == root, "committed proof root mismatch")


def bind_retained_replay(*, collected: CollectedReplay, rollup_id: str, batch_id: str,
                         rules_fingerprint: str, raw_proof: bytes, trusted_height: int,
                         trusted_tip_hash: str, trusted_root: str) -> RootBoundReplay:
    """Reconstruct exact replay bytes from a verified retained module entity.

    Caller supplies height, block hash and root from its independently
    verified checkpoint, never from this response or the local page set.
    This function does not verify certificate, finality, or data retention.
    It returns no authorization even when inclusion and replay bytes match.
    """
    require(type(collected) is CollectedReplay and collected.scope == SCOPE
            and collected.usable_for_challenge is False, "invalid local capture")
    require(type(trusted_height) is int and 0 < trusted_height < (1 << 128),
            "invalid L1 checkpoint height")
    root = root_hex(trusted_root)
    root_hex(trusted_tip_hash)
    require(collected.tip_height == str(trusted_height)
            and collected.tip_hash == trusted_tip_hash, "capture/checkpoint mismatch")
    require(type(batch_id) is str and _uint128(batch_id) == batch_id and batch_id != "0",
            "invalid retained batch ID")
    _root(rules_fingerprint)
    key = rollup_row_key(rollup_id)
    require(type(raw_proof) is bytes and 0 < len(raw_proof) <= MAX_PROOF_RESPONSE_BYTES,
            "committed proof response budget")
    obj = strict_json(raw_proof)
    require(type(obj) is dict and set(obj) == {"key","value_hex","value_utf8","root","committed_root",
                                             "height","tip_hash","state_hash_scheme","proof"}
            and obj["key"] == key and obj["root"] == obj["committed_root"] == trusted_root
            and type(obj["height"]) is int and obj["height"] == trusted_height
            and obj["tip_hash"] == trusted_tip_hash and obj["state_hash_scheme"] == SCHEME,
            "committed proof/checkpoint metadata mismatch")
    v = obj["value_hex"]
    require(type(v) is str and v.startswith("0x") and 2 < len(v) <= 2+2*MAX_VALUE_BYTES
            and len(v) % 2 == 0 and HEX.fullmatch(v[2:]) is not None, "invalid committed value hex")
    raw = bytes.fromhex(v[2:])
    try:
        require(type(obj["value_utf8"]) is str and obj["value_utf8"].encode("utf-8") == raw,
                "committed value UTF-8 mismatch")
    except UnicodeError as exc:
        raise ReplayProtocolError("invalid committed value UTF-8") from exc
    verify_leaf(root, key, raw, obj["proof"])
    wrapped = strict_json(raw)
    require(type(wrapped) is dict and set(wrapped) == {"v","value"}
            and type(wrapped["v"]) is int and wrapped["v"] == 4, "unsupported committed row format")
    rollup = wrapped["value"]
    require(type(rollup) is dict and rollup.get("rollup_id") == rollup_id
            and rollup.get("rollup_type") == "Optimistic", "invalid committed rollup identity")
    require(int(_uint128(rollup.get("pruned_through_batch_id"))) < int(batch_id)
            < int(_uint128(rollup.get("next_batch_id"))), "committed batch outside retained history")
    batches, transactions = rollup.get("batches"), rollup.get("transactions")
    require(type(batches) is list and type(transactions) is list, "invalid committed rollup vectors")
    matches = [b for b in batches if type(b) is dict and _uint128(b.get("batch_id")) == batch_id]
    require(len(matches) == 1, "committed batch missing or ambiguous")
    batch = matches[0]
    require(batch.get("reverted") is False and type(batch.get("tx_count")) is int
            and batch["tx_count"] == collected.tx_count and batch["tx_count"] > 0
            and type(batch.get("pre_batch_state")) is dict, "committed batch unavailable")
    txs = []
    for tx in transactions:
        require(type(tx) is dict, "invalid committed transaction")
        if _uint128(tx.get("batch_id")) == batch_id:
            require(tx.get("reverted_pending") is False, "committed transaction reverted")
            txs.append({k:tx.get(k) for k in ("tx_hash","from","to","value","data")})
    require(len(txs) == batch["tx_count"], "committed batch transaction count mismatch")
    request_id, request = prepare_replay_request(rules_fingerprint,
        batch.get("prev_state_root"), batch["pre_batch_state"], txs)
    require(request_id == collected.request_id and request == collected.request
            and _root(batch.get("state_root")) == collected.claimed_root,
            "captured replay disagrees with committed row")
    return RootBoundReplay(request_id, trusted_height, trusted_tip_hash, trusted_root)


@dataclass(frozen=True)
class CapturedAnchor:
    """One operator-labeled independent collection; label is not identity proof."""
    source_label: str
    collected: CollectedReplay
    raw_proof: bytes


@dataclass(frozen=True)
class CorroboratedRetainedReplay:
    request_id: str
    checkpoint_height: int
    checkpoint_tip_hash: str
    checkpoint_root: str
    capture_count: int
    scope: str = "matching_retained_captures_at_supplied_trusted_root"
    independently_authenticated_sources: bool = False
    usable_for_challenge: bool = False


def corroborate_retained_replays(*, captures: tuple[CapturedAnchor, ...], rollup_id: str,
                                 batch_id: str, rules_fingerprint: str,
                                 trusted_height: int, trusted_tip_hash: str,
                                 trusted_root: str) -> CorroboratedRetainedReplay:
    """Check >=2 separately collected, bounded captures at the same trusted root.

    Operators must supply the independently verified checkpoint and arrange
    separate sources; arbitrary source labels cannot prove independence.
    Each proof is checked separately, and every canonical request must match.
    Unavailable or differing captures invalidate the entire observation.
    This is neither a data availability proof nor challenge authorization.
    It does not fetch data, run workers, verify certificates, or sign.
    """
    require(type(captures) is tuple and 2 <= len(captures) <= 8,
            "require two to eight retained captures")
    labels = set()
    first = None
    for capture in captures:
        require(type(capture) is CapturedAnchor
                and type(capture.source_label) is str
                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", capture.source_label)
                is not None, "invalid retained source label")
        require(capture.source_label not in labels, "duplicate retained source label")
        labels.add(capture.source_label)
        bound = bind_retained_replay(
            collected=capture.collected, rollup_id=rollup_id, batch_id=batch_id,
            rules_fingerprint=rules_fingerprint, raw_proof=capture.raw_proof,
            trusted_height=trusted_height, trusted_tip_hash=trusted_tip_hash,
            trusted_root=trusted_root)
        if first is None:
            first = capture.collected
        else:
            require(capture.collected == first, "retained captures disagree")
        require(bound.usable_for_challenge is False, "invalid retained binding scope")
    return CorroboratedRetainedReplay(first.request_id, trusted_height, trusted_tip_hash,
                                      trusted_root, len(captures))
