"""Read-only offline verifier for TESTNET evidence, not a live signer.

The trust file is obtained independently by the verifier. Never accept a
roster or checkpoint delivered by an observation source as trusted input.
The result is non-authorizing and intentionally omits raw capture material.
"""
import argparse
import base64
import binascii
from dataclasses import asdict
import json
import os
import re
import stat
import sys

from retained_replay_anchor import CapturedAnchor, MAX_PROOF_RESPONSE_BYTES
from retained_replay_collector import CollectedReplay
from retained_replay_observation import (
    MAX_OBSERVATION_INPUT, TESTNET_CHAIN_ID, PinnedObserver,
    SignedObservation, valid_observer_key, verify_signed_observations,
)
from wasm_replay_protocol import MAX_REPLAY_REQUEST_BYTES, ReplayProtocolError

MAX_TRUST_FILE = 16 * 1024
MAX_EVIDENCE_FILE = 45 * 1024 * 1024
TRUST_FIELDS = {"chain_id", "challenge_id", "rollup_id", "batch_id",
                "rules_fingerprint", "trusted_height", "trusted_tip_hash",
                "trusted_root", "roster"}
OBSERVATION_FIELDS = {"observer", "signature", "request_id", "request_base64",
                      "claimed_root", "tip_height", "tip_hash", "tx_count",
                      "proof_base64"}


def require(ok, message):
    if not ok:
        raise ReplayProtocolError(message)


def read_regular(path, maximum, *, directory=None, private=False):
    # Only stable, bounded local regular files. Do not open known devices,
    # FIFOs or symlinks, and verify the actual descriptor against the
    # pre-open observation. No creation, modification or deletion.
    # These metadata checks detect ordinary concurrent changes, not all
    # attacks by a hostile local owner/filesystem; trust must remain independent.
    def valid(info):
        return (stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum
                and (not private or (info.st_uid == os.getuid()
                                     and stat.S_IMODE(info.st_mode) == 0o600
                                     and info.st_nlink == 1)))

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    before = os.stat(path, dir_fd=directory, follow_symlinks=False)
    require(valid(before), "file type or size outside evidence budget")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(valid(info) and identity(info) == identity(before),
                "evidence file changed before read")
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require(len(data) == info.st_size and len(data) <= maximum and valid(after)
                and identity(after) == identity(info), "evidence file changed during read")
        return data, (info.st_dev, info.st_ino)


def strict_json(data):
    def pairs(items):
        value = {}
        for key, entry in items:
            require(key not in value, "duplicate evidence member")
            value[key] = entry
        return value

    def invalid(_):
        raise ReplayProtocolError("invalid evidence number")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=invalid, parse_float=invalid)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReplayProtocolError("invalid evidence JSON") from exc


def fields(obj, names):
    require(type(obj) is dict and set(obj) == names, "unexpected evidence fields")
    return obj


def hex_bytes(value, size):
    require(type(value) is str and len(value) == 2 * size
            and re.fullmatch(r"[0-9a-f]+", value) is not None, "invalid evidence hex")
    return bytes.fromhex(value)


def base64_bytes(value, maximum):
    require(type(value) is str and 0 < len(value) <= 4 * ((maximum + 2) // 3)
            and value.isascii(), "evidence base64 budget")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ReplayProtocolError("invalid evidence base64") from exc
    require(0 < len(raw) <= maximum
            and base64.b64encode(raw).decode("ascii") == value,
            "noncanonical evidence base64")
    return raw


def verify_files(trust_path, evidence_path):
    trust_bytes, trust_identity = read_regular(trust_path, MAX_TRUST_FILE)
    roster, context = parse_trust(trust_bytes)
    evidence_bytes, evidence_identity = read_regular(evidence_path, MAX_EVIDENCE_FILE)
    require(trust_identity != evidence_identity, "trust and evidence must be separate files")
    return _verify_with_context(roster, context, evidence_bytes)


def parse_trust(trust_bytes):
    require(type(trust_bytes) is bytes and 0 < len(trust_bytes) <= MAX_TRUST_FILE,
            "trust input budget")
    trust = fields(strict_json(trust_bytes), TRUST_FIELDS)
    require(type(trust["chain_id"]) is int and trust["chain_id"] == TESTNET_CHAIN_ID,
            "only expected testnet context accepted")
    require(type(trust["roster"]) is list and 2 <= len(trust["roster"]) <= 8,
            "invalid trusted observer roster")
    roster = []
    for entry in trust["roster"]:
        fields(entry, {"label", "public_key"})
        key = hex_bytes(entry["public_key"], 32)
        require(valid_observer_key(key), "invalid pinned observer point")
        roster.append(PinnedObserver(entry["label"], key))

    context = {key: trust[key] for key in TRUST_FIELDS - {"chain_id", "roster"}}
    return tuple(roster), context


def verify_artifacts(trust_bytes, evidence_bytes):
    roster, context = parse_trust(trust_bytes)
    return _verify_with_context(roster, context, evidence_bytes)


def _verify_with_context(roster, context, evidence_bytes):
    require(type(evidence_bytes) is bytes and 0 < len(evidence_bytes) <= MAX_EVIDENCE_FILE,
            "encoded evidence input budget")
    evidence = strict_json(evidence_bytes)
    require(type(evidence) is list and len(evidence) == len(roster),
            "evidence count does not match roster")
    observations = []
    total = 0
    for entry in evidence:
        fields(entry, OBSERVATION_FIELDS)
        request = base64_bytes(entry["request_base64"], MAX_REPLAY_REQUEST_BYTES)
        proof = base64_bytes(entry["proof_base64"], MAX_PROOF_RESPONSE_BYTES)
        total += len(request) + len(proof)
        require(total <= MAX_OBSERVATION_INPUT, "total observation input budget")
        capture = CapturedAnchor(entry["observer"], CollectedReplay(
            entry["request_id"], request, entry["claimed_root"], entry["tip_height"],
            entry["tip_hash"], entry["tx_count"]), proof)
        observations.append(SignedObservation(capture, hex_bytes(entry["signature"], 64)))
    return verify_signed_observations(roster=roster, observations=tuple(observations), **context)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trusted-context", required=True,
                        help="local independently obtained trust JSON (never source supplied)")
    parser.add_argument("--observations", required=True, help="separate local signed evidence JSON")
    args = parser.parse_args(argv)
    try:
        result = verify_files(args.trusted_context, args.observations)
    except (OSError, ReplayProtocolError, ValueError, TypeError, RecursionError):
        # Deliberately no untrusted filenames, raw input or error contents.
        print("offline retained observation verification failed", file=sys.stderr)
        return 1
    print(json.dumps(asdict(result), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
