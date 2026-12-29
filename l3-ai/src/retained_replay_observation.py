"""Offline TESTNET observation signatures for retained L2 captures.

A separately pinned observer key can authenticate capture bytes, not the
ownership of a host, L1 finality, durable availability, or fraud. Classical
Ed25519 here is a disposable observation-evidence mechanism, NOT ZaraX
wallet/validator/consensus signing or a PQ migration path. No network,
private keys, signing, live watchdog integration, or challenge authority.
"""
from dataclasses import dataclass
import hashlib
import json
import re

from nacl.bindings import crypto_core_ed25519_is_valid_point
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from retained_replay_anchor import (
    CapturedAnchor, MAX_PROOF_RESPONSE_BYTES, corroborate_retained_replays,
    require, root_hex, rollup_row_key,
)
from retained_replay_collector import CollectedReplay, SCOPE
from wasm_replay_protocol import (MAX_BATCH_TXS, MAX_REPLAY_REQUEST_BYTES,
                                  ReplayProtocolError, _root, _uint128)

TESTNET_CHAIN_ID = 1313376901
DOMAIN = b"zarax-offline-testnet-retained-observation-v1\x00"
HEX64 = re.compile(r"[0-9a-f]{64}")
LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
# The inclusion verifier already limits a committed row to 64 KiB.
# Cap the total signed capture input before processing it.
MAX_OBSERVATION_INPUT = 32 * 1024 * 1024


@dataclass(frozen=True)
class PinnedObserver:
    label: str
    public_key: bytes


@dataclass(frozen=True)
class SignedObservation:
    capture: CapturedAnchor
    signature: bytes


@dataclass(frozen=True)
class VerifiedObservations:
    request_id: str
    checkpoint_height: int
    checkpoint_tip_hash: str
    checkpoint_root: str
    observer_count: int
    scope: str = "testnet_pinned_observer_signatures_and_retained_inclusion"
    pinned_observer_signatures_verified: bool = True
    independent_operator_ownership_verified: bool = False
    l1_finality_verified: bool = False
    durable_availability_verified: bool = False
    usable_for_challenge: bool = False


def label_ok(label):
    return type(label) is str and LABEL.fullmatch(label) is not None


def hash64(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def valid_observer_key(key):
    # Existing libsodium point validation: canonical encoding, main subgroup,
    # non-small-order. Reject unusable independent pins before issuing a local
    # challenge; retain the provider's full signature verification below.
    return (type(key) is bytes and len(key) == 32
            and crypto_core_ed25519_is_valid_point(key))


def observation_statement(*, capture, challenge_id, rollup_id, batch_id,
                          rules_fingerprint, trusted_height, trusted_tip_hash,
                          trusted_root):
    """Derive public canonical bytes; never takes or uses a secret.

    challenge_id is a verifier-supplied unpredictable one-time identifier
    generated outside this module. It is not inferred from a capture.
    The verifier is responsible for lifetime and single-use tracking.
    """
    require(hash64(challenge_id) and challenge_id != "0" * 64,
            "invalid observation challenge")
    require(type(capture) is CapturedAnchor and label_ok(capture.source_label),
            "invalid observation label")
    c = capture.collected
    require(type(c) is CollectedReplay and c.scope == SCOPE
            and c.usable_for_challenge is False, "invalid observation capture")
    require(type(c.request) is bytes and 0 < len(c.request) <= MAX_REPLAY_REQUEST_BYTES
            and type(capture.raw_proof) is bytes
            and 0 < len(capture.raw_proof) <= MAX_PROOF_RESPONSE_BYTES,
            "observation capture budget")
    require(hash64(c.request_id) and type(c.tx_count) is int
            and 0 < c.tx_count <= MAX_BATCH_TXS, "invalid observation replay identity")
    require(type(trusted_height) is int and 0 < trusted_height < 2**128,
            "invalid observation checkpoint height")
    root_hex(trusted_tip_hash)
    root_hex(trusted_root)
    require(c.tip_height == str(trusted_height) and c.tip_hash == trusted_tip_hash,
            "observation checkpoint mismatch")
    _root(c.claimed_root)
    _root(rules_fingerprint)
    rollup_row_key(rollup_id)
    require(type(batch_id) is str and _uint128(batch_id) == batch_id and batch_id != "0",
            "invalid observation batch")
    body = {
        "chain_id": TESTNET_CHAIN_ID,
        "challenge_id": challenge_id,
        "observer": capture.source_label,
        "rollup_id": rollup_id,
        "batch_id": batch_id,
        "rules_fingerprint": rules_fingerprint,
        "checkpoint_height": str(trusted_height),
        "checkpoint_tip_hash": trusted_tip_hash,
        "checkpoint_root": trusted_root,
        "request_id": c.request_id,
        "request_sha256": hashlib.sha256(c.request).hexdigest(),
        "proof_sha256": hashlib.sha256(capture.raw_proof).hexdigest(),
        "claimed_root": c.claimed_root,
        "tx_count": c.tx_count,
    }
    return DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False).encode("ascii")


def verify_signed_observations(*, roster, observations, challenge_id, rollup_id,
                               batch_id, rules_fingerprint, trusted_height,
                               trusted_tip_hash, trusted_root):
    """Require every pinned observer and every independently checked capture.

    A roster must come from the verifier's own trusted test-only arrangement,
    not from these observations. Distinct labels and keys do not establish
    independent operators. Success remains non-authorizing, even with valid
    signatures. No private key or certificate is read or generated here.
    """
    require(type(roster) is tuple and 2 <= len(roster) <= 8
            and type(observations) is tuple and len(observations) == len(roster),
            "observation roster/capture count mismatch")
    keys = {}
    public_keys = set()
    for observer in roster:
        require(type(observer) is PinnedObserver and label_ok(observer.label)
                and valid_observer_key(observer.public_key)
                and observer.label not in keys and observer.public_key not in public_keys,
                "invalid or duplicate pinned observer")
        keys[observer.label] = observer.public_key
        public_keys.add(observer.public_key)
    seen = set()
    captures = []
    total = 0
    for observation in observations:
        require(type(observation) is SignedObservation
                and type(observation.capture) is CapturedAnchor
                and label_ok(observation.capture.source_label)
                and type(observation.signature) is bytes and len(observation.signature) == 64,
                "invalid signed observation")
        capture = observation.capture
        label = capture.source_label
        require(label in keys and label not in seen, "unknown or repeated observer")
        seen.add(label)
        c = capture.collected
        require(type(c) is CollectedReplay and type(c.request) is bytes
                and type(capture.raw_proof) is bytes, "invalid observation bytes")
        total += len(c.request) + len(capture.raw_proof)
        require(total <= MAX_OBSERVATION_INPUT, "total observation input budget")
        message = observation_statement(
            capture=capture, challenge_id=challenge_id, rollup_id=rollup_id,
            batch_id=batch_id, rules_fingerprint=rules_fingerprint,
            trusted_height=trusted_height, trusted_tip_hash=trusted_tip_hash,
            trusted_root=trusted_root)
        try:
            VerifyKey(keys[label]).verify(message, observation.signature)
        except (BadSignatureError, ValueError) as exc:
            raise ReplayProtocolError("invalid pinned observer signature") from exc
        captures.append(capture)
    result = corroborate_retained_replays(
        captures=tuple(captures), rollup_id=rollup_id, batch_id=batch_id,
        rules_fingerprint=rules_fingerprint, trusted_height=trusted_height,
        trusted_tip_hash=trusted_tip_hash, trusted_root=trusted_root)
    return VerifiedObservations(result.request_id, trusted_height, trusted_tip_hash,
                                trusted_root, len(captures))
