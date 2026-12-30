#!/usr/bin/env python3
"""Read-only, fail-closed convergence evidence for ten configured testnet validators.

This is an operator-side probe, NOT a proof of independent ownership, safety
under faults, or mainnet readiness. It never submits a transaction, restarts a
node, or queries mainnet deliberately. Use individual operator RPCs or SSH
forwarded loopback ports; do not expose validator RPC ports to the internet.
The operator manifest must be a bounded, stable regular UTF-8 JSON file, not
a final-component symlink, pipe, or device.
"""
import argparse
import concurrent.futures
import datetime as dt
import ipaddress
import http.client
import json
import math
import multiprocessing
import os
import re
import sys
import stat
import time
import urllib.request
import urllib.error
from urllib.parse import urlsplit

TESTNET_CHAIN_ID = 1_313_376_901
MIN_VALIDATORS = 10
MAX_VALIDATORS = 128  # existing protocol active-set cap
STATE_HASH_SCHEME = "merkle-v2-consensus-auth-nonces"
MAX_MANIFEST = 256 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
MAX_API_KEY_BYTES = 512
MAX_SOAK_SECONDS = 7 * 24 * 3600
MAX_SOAK_HEIGHTS = 100_000
CLI_GRACE_SECONDS = 5
WORKER_STOP_GRACE_SECONDS = 1


class ProbeError(RuntimeError):
    pass


class RetrySample(ProbeError):
    """Tip advanced while sampling, so the observation cannot be compared."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def require(condition, message):
    if not condition:
        raise ProbeError(message)


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def number(value, field):
    if type(value) is int:
        result = value
    elif isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,38}", value):
        result = int(value)
    else:
        raise ProbeError(f"invalid {field}")
    require(0 <= result < 2**128, f"invalid {field}")
    return result


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ProbeError("non-finite JSON value")

    def finite_float(value):
        result = float(value)
        require(math.isfinite(result), "non-finite JSON value")
        return result

    try:
        return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant,
                          parse_float=finite_float)
    except (ValueError, RecursionError, UnicodeError):
        raise ProbeError("invalid JSON") from None


BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32_polymod(values):
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for i, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                checksum ^= generator
    return checksum


def canonical_validator(value):
    if not isinstance(value, str) or not re.fullmatch(r"nusa1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}", value):
        return False
    prefix = [ord(c) >> 5 for c in "nusa"] + [0] + [ord(c) & 31 for c in "nusa"]
    return bech32_polymod(prefix + [BECH32_ALPHABET.index(c) for c in value[5:]]) == 1


def network_hash(value):
    return isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value) is not None


def canonical_rpc_origin(url):
    # Reject input that URL parsers / DNS / HTTP clients may interpret
    # differently, before touching any operator API credential.
    require(isinstance(url, str) and 1 <= len(url) <= 2048 and
            all(33 <= ord(ch) <= 126 for ch in url) and
            not any(ch in url for ch in ("\\", "%")),
            "RPC URL must be a printable ASCII origin")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ProbeError("invalid RPC URL origin or port") from None
    require(host and not parsed.username and not parsed.password and
            not parsed.query and not parsed.fragment and parsed.path in ("", "/"),
            "RPC URL must be an origin without credentials, query or path")
    require(parsed.scheme in ("http", "https"), "invalid RPC URL scheme")
    require(re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", parsed.netloc)
            if ":" in host else re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", parsed.netloc),
            "invalid RPC URL host or port")
    require(port is None or 1 <= port <= 65535, "invalid RPC port")
    try:
        ip = ipaddress.ip_address(host)
        canonical_host = ip.compressed
    except ValueError:
        require(not re.fullmatch(r"[0-9.]+", host) and len(host) <= 253 and
                all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in host.split(".")),
                "RPC hostname must be a canonical ASCII DNS name or IP literal")
        canonical_host = host
    require(parsed.scheme == "https" or canonical_host in ("127.0.0.1", "localhost", "::1"),
            "RPC requires HTTPS or a loopback SSH tunnel")
    default_port = 443 if parsed.scheme == "https" else 80
    numeric_port = default_port if port is None else port
    host_part = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
    origin = f"{parsed.scheme}://{host_part}"
    if numeric_port != default_port:
        origin += f":{numeric_port}"
    return origin, (parsed.scheme, canonical_host, numeric_port)


def read_manifest(path):
    """Refuse nonregular or changing local inputs before credential lookup."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)

    def metadata(info):
        return (info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def bounded_regular(info):
        return stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_MANIFEST

    try:
        before = os.lstat(path)
        require(bounded_regular(before), "manifest must be a bounded regular file")
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            require(bounded_regular(opened) and os.path.samestat(before, opened) and
                    metadata(before) == metadata(opened),
                    "manifest changed before opening or exceeds its size budget")
            raw = stream.read(MAX_MANIFEST + 1)
            after = os.fstat(stream.fileno())
            named_after = os.lstat(path)
            require(bounded_regular(after) and bounded_regular(named_after) and
                    os.path.samestat(opened, after) and os.path.samestat(opened, named_after) and
                    len(raw) == opened.st_size and len(raw) <= MAX_MANIFEST and
                    metadata(opened) == metadata(after) == metadata(named_after),
                    "manifest changed during read or exceeds its size budget")
    except OSError:
        raise ProbeError("unable to read the local manifest") from None
    try:
        return strict_json(raw.decode("utf-8"))
    except UnicodeError:
        raise ProbeError("manifest is not UTF-8") from None


def load_manifest(data):
    require(isinstance(data, list) and MIN_VALIDATORS <= len(data) <= MAX_VALIDATORS,
            f"manifest must list {MIN_VALIDATORS}–{MAX_VALIDATORS} validators")
    validators, endpoints, key_names = set(), set(), set()
    result = []
    for entry in data:
        require(isinstance(entry, dict) and set(entry) <= {"validator", "url", "api_key_env"},
                "manifest entries accept only validator, url, api_key_env")
        validator = entry.get("validator")
        require(canonical_validator(validator), "invalid validator identity or checksum")
        require(validator not in validators, "duplicate validator identity")
        url = entry.get("url")
        canonical_url, endpoint = canonical_rpc_origin(url)
        require(endpoint not in endpoints, "duplicate RPC endpoint")
        key_env = entry.get("api_key_env")
        require(isinstance(key_env, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key_env) is not None,
                "api_key_env must name an operator-local environment variable")
        require(key_env not in key_names, "duplicate api_key_env")
        validators.add(validator)
        endpoints.add(endpoint)
        key_names.add(key_env)
        result.append({"validator": validator, "url": canonical_url, "api_key_env": key_env})
    return result


def credential(name):
    value = os.environ.get(name)
    require(nonempty(value), "missing configured RPC key environment variable")
    # Reject values urllib's header parser could normalize or include in a
    # ValueError. Generated keys are printable ASCII tokens without spaces.
    require(1 <= len(value) <= MAX_API_KEY_BYTES and
            all(33 <= ord(ch) <= 126 for ch in value),
            "invalid configured RPC key format")
    return value


def validate_credentials(entries):
    values = set()
    for entry in entries:
        value = credential(entry["api_key_env"])
        require(value not in values, "validator credentials must be distinct")
        values.add(value)


def fetch(entry, path, body, timeout):
    headers = {"Accept": "application/json"}
    name = entry["api_key_env"]
    if name:
        headers["x-api-key"] = credential(name)
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    # Never send operator credentials through a proxy inherited from the
    # environment, and never follow redirects to another origin. HTTP reason
    # phrases and transport exceptions can contain arbitrary remote text
    # (including a reflected credential), so only expose our own diagnostics.
    try:
        request = urllib.request.Request(entry["url"] + path, data=payload, headers=headers)
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except OSError:
            pass
        require(type(code) is int and 100 <= code <= 599, "RPC returned an invalid HTTP status")
        raise ProbeError(f"RPC HTTP request failed with status {code}") from None
    except (OSError, ValueError, http.client.HTTPException):
        raise ProbeError("RPC transport request failed") from None
    require(len(raw) <= MAX_RESPONSE, "oversized response")
    result = strict_json(raw)
    require(isinstance(result, dict), "expected JSON object")
    return result


def validate_chain_response(chain):
    require(chain.get("jsonrpc") == "2.0" and type(chain.get("id")) is int and chain["id"] == 1
            and chain.get("error") is None and isinstance(chain.get("result"), str),
            "chain ID not available or response does not match request")
    require(chain["result"] == hex(TESTNET_CHAIN_ID), "not the ZaraX testnet chain ID")


def observed_quorum_state(status, height, validator):
    """Canonicalize reported next-height voter metadata, not a consensus verifier."""
    active = status.get("active_validators")
    suspended = status.get("suspended_validators")
    weights = status.get("validator_weights")
    require(isinstance(active, list) and 1 <= len(active) <= MAX_VALIDATORS and
            all(canonical_validator(v) for v in active) and len(set(active)) == len(active),
            "invalid active validator set")
    require(isinstance(suspended, list) and all(canonical_validator(v) for v in suspended) and
            len(set(suspended)) == len(suspended), "invalid suspended validator set")
    require(isinstance(weights, dict) and all(canonical_validator(v) for v in weights),
            "invalid validator weight map")
    normalized = {v: number(w, "validator weight") for v, w in weights.items()}
    suspended_set = set(suspended)
    eligible = [v for v in active if v not in suspended_set]
    require(validator in eligible and bool(eligible), "expected validator is suspended or absent")
    epoch_blocks = number(status.get("epoch_blocks"), "epoch_blocks")
    epoch = number(status.get("epoch"), "epoch")
    max_u64 = (1 << 64) - 1
    require(0 < epoch_blocks <= max_u64 and height <= max_u64 and
            epoch == min(height + 1, max_u64) // epoch_blocks,
            "inconsistent next-height epoch metadata")
    weighted = status.get("weighted_quorum")
    require(type(weighted) is bool, "invalid weighted quorum mode")
    total = number(status.get("total_weight"), "total weight")
    threshold = number(status.get("quorum_threshold_weight"), "quorum threshold")
    require(total > 0 and threshold == (2 * total) // 3 + 1,
            "inconsistent reported quorum threshold")
    if epoch == 0:
        require(not normalized and not suspended and not weighted,
                "unexpected genesis epoch weight metadata")
    else:
        require(all(normalized.get(v, 0) > 0 for v in eligible),
                "missing positive epoch validator weight")
        require(sum(normalized[v] for v in eligible) < 2**128,
                "epoch voter weights overflow")
    if weighted:
        require(normalized and total <= sum(normalized[v] for v in eligible),
                "inconsistent reported effective voting weight")
    else:
        require(total == len(eligible), "equal-weight quorum total does not match eligible voter count")
    # Order of the active committee matters for proposer selection. Keep
    # it even when every endpoint reports the same unordered membership.
    return {"ordered_validators": active.copy(), "suspended_validators": sorted(suspended),
            "validator_weights": {v: str(normalized[v]) for v in sorted(normalized)},
            "epoch": epoch, "epoch_blocks": epoch_blocks, "weighted_quorum": weighted,
            "total_weight": str(total), "quorum_threshold_weight": str(threshold)}


def extract_sample(entry, chain, before, roots, after):
    validate_chain_response(chain)
    for status in (before, after):
        require("tip_error" in status and status["tip_error"] is None, "node reported a tip error")
        require("epoch_error" in status and status["epoch_error"] is None, "node reported an epoch error")
        require(status.get("validator") == entry["validator"] and status.get("is_validator") is True,
                "RPC is not the expected active validator")
    heights = [number(v.get("height"), "height") for v in (before, roots, after)]
    if len(set(heights)) != 1:
        raise RetrySample("tip moved during observation")
    require(heights[0] > 0, "no non-genesis finalized block")
    hashes = [v.get("tip_hash") for v in (before, roots, after)]
    require(all(network_hash(v) for v in hashes), "noncanonical block hash")
    require(len(set(hashes)) == 1, "conflicting block hash at same height")
    require(roots.get("state_hash_scheme") == STATE_HASH_SCHEME,
            "unexpected committed state hash scheme")
    state_root = roots.get("merkle_root")
    require(network_hash(state_root) and roots.get("merkle_root_committed") is True and
            roots.get("stored_module_state_hash") == state_root and
            roots.get("module_state_hash") == state_root and
            before.get("module_state_hash") == state_root and after.get("module_state_hash") == state_root,
            "live root does not match the finalized stored root")
    for field in ("config_hash", "genesis_hash"):
        require(network_hash(before.get(field)) and after.get(field) == before[field], f"invalid or changed {field}")
    require(nonempty(before.get("node_id")) and after.get("node_id") == before["node_id"], "invalid or changed node_id")
    active = before.get("active_validators")
    active_after = after.get("active_validators")
    require(all(isinstance(v, list) and 1 <= len(v) <= MAX_VALIDATORS and
                all(canonical_validator(item) for item in v) and
                len(v) == len(set(v)) for v in (active, active_after)) and
            set(active) == set(active_after), "invalid or changed active validator set")
    require(entry["validator"] in active, "expected validator not in active set")
    quorum_state = observed_quorum_state(before, heights[0], entry["validator"])
    require(observed_quorum_state(after, heights[0], entry["validator"]) == quorum_state,
            "quorum metadata changed at the same height")
    for status in (before, after):
        require(number(status.get("peers_connected"), "peers_connected") > 0, "validator has no connected peers")
    return {"validator": entry["validator"], "node_id": before["node_id"],
            "height": heights[0], "tip_hash": hashes[0], "root": state_root,
            "config_hash": before["config_hash"], "genesis_hash": before["genesis_hash"],
            "active_validators": sorted(active), "quorum_state": quorum_state}


def sample(entry, timeout):
    chain = fetch(entry, "/", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, timeout)
    # Reject a wrong network before making the remaining observations.
    validate_chain_response(chain)
    before = fetch(entry, "/p2p/status", None, timeout)
    roots = fetch(entry, "/module/state-hash", None, timeout)
    after = fetch(entry, "/p2p/status", None, timeout)
    return extract_sample(entry, chain, before, roots, after)


def extract_genesis_sample(entry, chain, before, roots, after, expected_config,
                           expected_genesis, expected_root, expected_validators):
    """Observe isolated height-zero state, without claiming certified finality."""
    validate_chain_response(chain)
    for status in (before, after):
        require("tip_error" in status and status["tip_error"] is None and
                "epoch_error" in status and status["epoch_error"] is None,
                "node reported a tip or epoch error during genesis preflight")
        require(status.get("validator") == entry["validator"] and status.get("is_validator") is True,
                "RPC is not the expected active validator")
        require(number(status.get("height"), "height") == 0 and
                status.get("tip_hash") == expected_genesis and
                status.get("genesis_hash") == expected_genesis and
                status.get("config_hash") == expected_config,
                "genesis height or independently supplied identity mismatch")
        require(number(status.get("peers_connected"), "peers_connected") == 0 and
                number(status.get("pending_module_ops"), "pending_module_ops") == 0,
                "genesis preflight requires isolated validators with no pending module ops")
        active = status.get("active_validators")
        require(isinstance(active, list) and 1 <= len(active) <= MAX_VALIDATORS and
                all(canonical_validator(v) for v in active) and
                len(active) == len(set(active)) and set(active) == expected_validators,
                "genesis preflight requires the complete agreed validator set")
        require(status.get("module_state_hash") == expected_root,
                "node does not match independently supplied initial state root")
    require(nonempty(before.get("node_id")) and after.get("node_id") == before["node_id"],
            "invalid or changed node_id")
    quorum_state = observed_quorum_state(before, 0, entry["validator"])
    require(observed_quorum_state(after, 0, entry["validator"]) == quorum_state,
            "genesis quorum metadata changed")
    require(number(roots.get("height"), "height") == 0 and roots.get("tip_hash") == expected_genesis,
            "genesis root observation is not at height zero")
    require(roots.get("state_hash_scheme") == STATE_HASH_SCHEME and
            roots.get("merkle_root_committed") is True and
            roots.get("merkle_root") == expected_root and roots.get("module_state_hash") == expected_root and
            number(roots.get("pending_module_ops"), "pending_module_ops") == 0,
            "initial root or state scheme mismatch")
    # Height zero may have no stored block-payload commitment at all. A
    # live root observed over RPC is not a certified genesis commitment.
    require("stored_module_state_hash" in roots and
            roots["stored_module_state_hash"] in (None, expected_root),
            "stored initial root conflicts with the agreed root")
    return {"validator": entry["validator"], "node_id": before["node_id"], "height": 0,
            "tip_hash": expected_genesis, "root": expected_root, "config_hash": expected_config,
            "genesis_hash": expected_genesis, "active_validators": sorted(expected_validators),
            "stored_root_available": roots["stored_module_state_hash"] is not None,
            "quorum_state": quorum_state}


def sample_genesis(entry, timeout, expected_config, expected_genesis, expected_root, expected_validators):
    chain = fetch(entry, "/", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, timeout)
    validate_chain_response(chain)
    before = fetch(entry, "/p2p/status", None, timeout)
    roots = fetch(entry, "/module/state-hash", None, timeout)
    after = fetch(entry, "/p2p/status", None, timeout)
    return extract_genesis_sample(entry, chain, before, roots, after, expected_config,
                                  expected_genesis, expected_root, expected_validators)


def run_genesis_preflight(entries, seconds, timeout, expected_config, expected_genesis, expected_root):
    require(all(network_hash(h) for h in (expected_config, expected_genesis, expected_root)),
            "expected configuration/genesis/initial root must be canonical 0x-prefixed SHA-256 hex")
    expected = {e["validator"] for e in entries}
    require(len(entries) == len(expected) and MIN_VALIDATORS <= len(entries) <= MAX_VALIDATORS,
            "invalid complete genesis validator manifest")
    end = time.monotonic() + seconds
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(entries), 32)) as pool:
        budget = min(timeout, max(0.1, seconds / 4))
        futures = [pool.submit(sample_genesis, e, budget, expected_config, expected_genesis,
                               expected_root, expected) for e in entries]
        evidence = [future.result() for future in futures]
    require(time.monotonic() < end, "genesis preflight exceeded its observation window")
    require({e["validator"] for e in evidence} == expected and
            len({e["node_id"] for e in evidence}) == len(expected),
            "missing validator or duplicate node ID")
    require(all(e["quorum_state"] == evidence[0]["quorum_state"] for e in evidence),
            "inconsistent initial quorum metadata across validators")
    return evidence


def assess(samples, expected, observed):
    require(len(samples) == len(expected) and {s["validator"] for s in samples} == expected,
            "missing or unexpected validator samples")
    require(len({s["node_id"] for s in samples}) == len(expected), "duplicate node IDs")
    require(len({s["config_hash"] for s in samples}) == 1, "config hash mismatch")
    require(len({s["genesis_hash"] for s in samples}) == 1, "genesis hash mismatch")
    for s in samples:
        # A conflicting root at the same height fails even if other nodes are lagging.
        value = (s["tip_hash"], s["root"], s["quorum_state"])
        require(observed.setdefault(s["height"], value) == value,
                f"conflicting finalized commitments or quorum metadata at height {s['height']}")
    if len({s["height"] for s in samples}) != 1:
        raise RetrySample("validators have different finalized heights")
    active = samples[0]["active_validators"]
    require(all(s["active_validators"] == active for s in samples) and expected <= set(active),
            "active validator set mismatch")
    return {k: samples[0][k] for k in ("height", "tip_hash", "root", "config_hash", "genesis_hash", "active_validators", "quorum_state")}


def run(entries, checks, seconds, interval, timeout, expected_config, expected_genesis,
        *, soak_max_gap=None):
    require(network_hash(expected_config) and network_hash(expected_genesis),
            "expected configuration/genesis hashes must be canonical 0x-prefixed SHA-256 hex")
    if soak_max_gap is not None:
        require(0 < interval < soak_max_gap < seconds <= MAX_SOAK_SECONDS,
                "soak requires interval < maximum progress gap < duration <= 7 days")
    start = time.monotonic()
    end = start + seconds
    last_progress = start
    expected = {e["validator"] for e in entries}
    observed, evidence, node_ids, last_heights = {}, [], {}, {}
    last_wait = "no observations"

    def enforce_progress_deadline():
        if soak_max_gap is not None:
            require(min(time.monotonic(), end) - last_progress <= soak_max_gap,
                    f"soak exceeded {soak_max_gap}s without a new matching finalized height")
            require(len(observed) <= MAX_SOAK_HEIGHTS, "soak observation bound exceeded")

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(entries), 32)) as pool:
        while time.monotonic() < end:
            enforce_progress_deadline()
            request_timeout = min(timeout, max(0.1, (end - time.monotonic()) / 4))
            futures = [pool.submit(sample, e, request_timeout) for e in entries]
            try:
                samples, retry = [], None
                for future in futures:
                    try:
                        samples.append(future.result())
                    except RetrySample as exc:
                        retry = exc
                # Check every coherent partial observation even if another
                # validator's tip moved, so a retry cannot hide a conflict.
                for node in samples:
                    require(node["config_hash"] == expected_config and node["genesis_hash"] == expected_genesis,
                            "node does not match independently supplied testnet identity")
                    validator = node["validator"]
                    require(node_ids.setdefault(validator, node["node_id"]) == node["node_id"],
                            "validator node ID changed during test")
                    require(node["height"] >= last_heights.get(validator, 0), "validator tip regressed")
                    last_heights[validator] = node["height"]
                    value = (node["tip_hash"], node["root"], node["quorum_state"])
                    require(observed.setdefault(node["height"], value) == value,
                            f"conflicting finalized commitments or quorum metadata at height {node['height']}")
                require(len(set(node_ids.values())) == len(node_ids), "duplicate node IDs")
                if retry is not None:
                    raise retry
                accepted = assess(samples, expected, observed)
                # Never let a newly matching observation erase a gap that
                # already exceeded the configured bound.
                enforce_progress_deadline()
                if time.monotonic() >= end:
                    break
                if not evidence or accepted["height"] > evidence[-1]["height"]:
                    if evidence:
                        require(accepted["config_hash"] == evidence[0]["config_hash"] and
                                accepted["genesis_hash"] == evidence[0]["genesis_hash"],
                                "network identity changed during test")
                    last_progress = time.monotonic()
                    if soak_max_gap is not None:
                        accepted["observation_elapsed_s"] = round(last_progress - start, 3)
                    evidence.append(accepted)
                    print(f"Observed matching finalized height {accepted['height']}", file=sys.stderr)
                    if soak_max_gap is None and len(evidence) >= checks:
                        return evidence
                elif accepted["height"] < evidence[-1]["height"]:
                    raise ProbeError("all validators regressed to an earlier height")
                else:
                    last_wait = "waiting for a new finalized height"
            except RetrySample as e:
                last_wait = str(e)
            # Retryable moving tips still count toward the progress gap.
            enforce_progress_deadline()
            # Any network error is a failed check, not evidence of convergence.
            time.sleep(min(interval, max(0, end - time.monotonic())))
    enforce_progress_deadline()
    if soak_max_gap is not None and len(evidence) >= checks and time.monotonic() >= end:
        return evidence
    raise ProbeError(f"timed out after {len(evidence)}/{checks} matched heights: {last_wait}")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", help="JSON list of validator, url, and distinct api_key_env")
    parser.add_argument("--expected-config-hash", required=True, help="config hash from agreed testnet spec")
    parser.add_argument("--expected-genesis-hash", required=True, help="genesis hash from agreed testnet spec")
    parser.add_argument("--genesis-preflight-root", default=None,
                        help="observe isolated height-zero testnet state against an independently agreed initial root; not certified finality")
    parser.add_argument("--checks", type=int, default=3)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--interval", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=8)
    parser.add_argument("--soak-max-gap", type=int, default=None,
                        help="observe the entire --seconds duration; fail if no new matching finalized height within this many seconds")
    return parser.parse_args()


def validate_cli_bounds(args):
    require(3 <= args.checks <= MAX_SOAK_HEIGHTS and
            0 < args.seconds <= MAX_SOAK_SECONDS and min(args.interval, args.timeout) > 0,
            "require 3..100000 distinct heights, positive time bounds and duration <= 7 days")
    if args.genesis_preflight_root is not None:
        require(network_hash(args.genesis_preflight_root) and
                network_hash(args.expected_config_hash) and network_hash(args.expected_genesis_hash),
                "genesis preflight requires three canonical independently supplied hashes")
        require(args.soak_max_gap is None and args.checks == 3,
                "genesis preflight cannot be combined with soak or custom distinct-height checks")


def run_cli(args):
    try:
        validate_cli_bounds(args)
        entries = load_manifest(read_manifest(args.manifest))
        validate_credentials(entries)
        started_at = dt.datetime.now(dt.timezone.utc).isoformat()
        started_monotonic = time.monotonic()
        if args.genesis_preflight_root is not None:
            evidence = run_genesis_preflight(entries, args.seconds, args.timeout,
                                             args.expected_config_hash, args.expected_genesis_hash,
                                             args.genesis_preflight_root)
            print(json.dumps({"result": "pass", "mode": "isolated_genesis_preflight",
                              "chain_id": TESTNET_CHAIN_ID, "state_hash_scheme": STATE_HASH_SCHEME,
                              "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                              "elapsed_observation_s": round(time.monotonic() - started_monotonic, 3),
                              "validator_count": len(entries), "initial_root": args.genesis_preflight_root,
                              "genesis_hash": args.expected_genesis_hash, "config_hash": args.expected_config_hash,
                              "observations": evidence,
                              "limitations": "Isolated height-zero RPC observations only; not a certified genesis commitment, cryptographic remote attestation, independent ownership, finality, or approval to start the network"}, indent=2))
            return 0
        evidence = run(entries, args.checks, args.seconds, args.interval, args.timeout,
                       args.expected_config_hash, args.expected_genesis_hash,
                       soak_max_gap=args.soak_max_gap)
        print(json.dumps({"result": "pass", "chain_id": TESTNET_CHAIN_ID,
                          "state_hash_scheme": STATE_HASH_SCHEME,
                          "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                          "started_at_utc": started_at,
                          "elapsed_observation_s": round(time.monotonic() - started_monotonic, 3),
                          "validator_count": len(entries), "validators": [e["validator"] for e in entries],
                          "mode": "full_duration_soak" if args.soak_max_gap is not None else "distinct_height_sample",
                          "requested_duration_s": args.seconds if args.soak_max_gap is not None else None,
                          "max_progress_gap_s": args.soak_max_gap,
                          "matched_height_count": len(evidence),
                          "sampling_interval_s": args.interval,
                          "request_timeout_s": args.timeout,
                          "observations": evidence,
                          "limitations": "Sampled RPC convergence/progress only; not continuous or cryptographically authenticated evidence, independent ownership, Byzantine safety, or mainnet approval"}, indent=2))
    except ProbeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError):
        print("FAIL: unable to read or process the local probe inputs", file=sys.stderr)
        return 1
    return 0


def probe_worker(args):
    # Exit status from the child is authoritative. The worker is read-only;
    # killing it cannot leave a partially submitted transaction or state write.
    raise SystemExit(run_cli(args))


def stop_worker(worker):
    worker.terminate()
    worker.join(WORKER_STOP_GRACE_SECONDS)
    if worker.is_alive():
        worker.kill()
        worker.join(WORKER_STOP_GRACE_SECONDS)


def supervise_worker(target, args, budget):
    # Socket/urllib timeouts bound inactivity, not total DNS/header/body time.
    # A separate spawned process lets us bound the operator CLI even when a
    # ThreadPoolExecutor would otherwise wait for a slow peer indefinitely.
    worker = multiprocessing.get_context("spawn").Process(target=target, args=args)
    worker.start()
    try:
        worker.join(budget)
        if worker.is_alive():
            stop_worker(worker)
            print("FAIL: probe exceeded its overall time budget", file=sys.stderr)
            return 124
        return worker.exitcode if worker.exitcode is not None and worker.exitcode >= 0 else 1
    except KeyboardInterrupt:
        if worker.is_alive():
            stop_worker(worker)
        print("FAIL: probe interrupted", file=sys.stderr)
        return 130
    finally:
        if not worker.is_alive():
            worker.close()


def main():
    args = parse_args()
    try:
        validate_cli_bounds(args)
        # Include bounded startup/shutdown grace in addition to the existing
        # observation window. Only exit zero plus complete JSON is success.
        return supervise_worker(probe_worker, (args,), args.seconds + CLI_GRACE_SECONDS)
    except ProbeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("FAIL: unable to start isolated probe worker", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
