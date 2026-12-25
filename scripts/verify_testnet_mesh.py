#!/usr/bin/env python3
"""Read-only, fail-closed convergence evidence for ten configured testnet validators.

This is an operator-side probe, NOT a proof of independent ownership, safety
under faults, or mainnet readiness. It never submits a transaction, restarts a
node, or queries mainnet deliberately. Use individual operator RPCs or SSH
forwarded loopback ports; do not expose validator RPC ports to the internet.
"""
import argparse
import concurrent.futures
import datetime as dt
import json
import os
import sys
import time
import urllib.request
from urllib.parse import urlsplit

TESTNET_CHAIN_ID = 1_313_376_901
MIN_VALIDATORS = 10
MAX_RESPONSE = 2 * 1024 * 1024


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
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ProbeError(f"invalid {field}")
    try:
        result = int(value)
    except ValueError:
        raise ProbeError(f"invalid {field}") from None
    require(result >= 0, f"invalid {field}")
    return result


def load_manifest(data):
    require(isinstance(data, list) and len(data) >= MIN_VALIDATORS,
            f"manifest must list at least {MIN_VALIDATORS} validators")
    validators, endpoints = set(), set()
    result = []
    for entry in data:
        require(isinstance(entry, dict) and set(entry) <= {"validator", "url", "api_key_env"},
                "manifest entries accept only validator, url, api_key_env")
        validator = entry.get("validator")
        require(nonempty(validator) and validator.startswith("nusa1"), "invalid validator identity")
        require(validator not in validators, "duplicate validator identity")
        url = entry.get("url")
        require(nonempty(url), "missing RPC URL")
        parsed = urlsplit(url)
        require(parsed.hostname and not parsed.username and not parsed.password and
                not parsed.query and not parsed.fragment and parsed.path in ("", "/"),
                "RPC URL must be an origin without credentials, query or path")
        require(parsed.scheme == "https" or (parsed.scheme == "http" and
                parsed.hostname in ("127.0.0.1", "localhost", "::1")),
                "RPC requires HTTPS or a loopback SSH tunnel")
        endpoint = (parsed.scheme, parsed.hostname, parsed.port or
                    (443 if parsed.scheme == "https" else 80))
        require(endpoint not in endpoints, "duplicate RPC endpoint")
        key_env = entry.get("api_key_env")
        require(key_env is None or nonempty(key_env), "invalid api_key_env")
        validators.add(validator)
        endpoints.add(endpoint)
        result.append({"validator": validator, "url": url.rstrip("/"), "api_key_env": key_env})
    return result


def fetch(entry, path, body, timeout):
    headers = {"Accept": "application/json"}
    name = entry["api_key_env"]
    if name:
        key = os.environ.get(name)
        require(nonempty(key), f"missing configured key environment variable {name}")
        headers["x-api-key"] = key
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(entry["url"] + path, data=payload, headers=headers)
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE + 1)
    require(len(raw) <= MAX_RESPONSE, "oversized response")
    result = json.loads(raw)
    require(isinstance(result, dict), "expected JSON object")
    return result


def extract_sample(entry, chain, before, roots, after):
    require(chain.get("error") is None and isinstance(chain.get("result"), str),
            "chain ID not available")
    try:
        chain_id = int(chain["result"], 16)
    except ValueError:
        raise ProbeError("invalid chain ID") from None
    require(chain_id == TESTNET_CHAIN_ID, "not the ZaraX testnet chain ID")
    for status in (before, after):
        require(status.get("tip_error") is None, "node reported a tip error")
        require(status.get("validator") == entry["validator"] and status.get("is_validator") is True,
                "RPC is not the expected active validator")
    heights = [number(v.get("height"), "height") for v in (before, roots, after)]
    if len(set(heights)) != 1:
        raise RetrySample("tip moved during observation")
    require(heights[0] > 0, "no non-genesis finalized block")
    hashes = [v.get("tip_hash") for v in (before, roots, after)]
    require(all(nonempty(v) for v in hashes) and len(set(hashes)) == 1,
            "conflicting block hash at same height")
    state_root = roots.get("merkle_root")
    require(nonempty(state_root) and roots.get("merkle_root_committed") is True and
            roots.get("stored_module_state_hash") == state_root and
            roots.get("module_state_hash") == state_root and
            before.get("module_state_hash") == state_root and after.get("module_state_hash") == state_root,
            "live root does not match the finalized stored root")
    for field in ("config_hash", "genesis_hash", "node_id"):
        require(nonempty(before.get(field)) and after.get(field) == before[field], f"invalid or changed {field}")
    active = before.get("active_validators")
    active_after = after.get("active_validators")
    require(all(isinstance(v, list) and all(nonempty(item) for item in v) and
                len(v) == len(set(v)) for v in (active, active_after)) and
            set(active) == set(active_after), "invalid or changed active validator set")
    require(entry["validator"] in active, "expected validator not in active set")
    for status in (before, after):
        require(number(status.get("peers_connected"), "peers_connected") > 0, "validator has no connected peers")
    return {"validator": entry["validator"], "node_id": before["node_id"],
            "height": heights[0], "tip_hash": hashes[0], "root": state_root,
            "config_hash": before["config_hash"], "genesis_hash": before["genesis_hash"],
            "active_validators": sorted(active)}


def sample(entry, timeout):
    chain = fetch(entry, "/", {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}, timeout)
    # Reject a wrong network before making the remaining observations.
    if chain.get("error") is not None or chain.get("result") != hex(TESTNET_CHAIN_ID):
        raise ProbeError("not the ZaraX testnet chain ID")
    before = fetch(entry, "/p2p/status", None, timeout)
    roots = fetch(entry, "/module/state-hash", None, timeout)
    after = fetch(entry, "/p2p/status", None, timeout)
    return extract_sample(entry, chain, before, roots, after)


def assess(samples, expected, observed):
    require(len(samples) == len(expected) and {s["validator"] for s in samples} == expected,
            "missing or unexpected validator samples")
    require(len({s["node_id"] for s in samples}) == len(expected), "duplicate node IDs")
    require(len({s["config_hash"] for s in samples}) == 1, "config hash mismatch")
    require(len({s["genesis_hash"] for s in samples}) == 1, "genesis hash mismatch")
    for s in samples:
        # A conflicting root at the same height fails even if other nodes are lagging.
        value = (s["tip_hash"], s["root"])
        require(observed.setdefault(s["height"], value) == value,
                f"conflicting finalized commitments at height {s['height']}")
    if len({s["height"] for s in samples}) != 1:
        raise RetrySample("validators have different finalized heights")
    active = samples[0]["active_validators"]
    require(all(s["active_validators"] == active for s in samples) and expected <= set(active),
            "active validator set mismatch")
    return {k: samples[0][k] for k in ("height", "tip_hash", "root", "config_hash", "genesis_hash", "active_validators")}


def run(entries, checks, seconds, interval, timeout):
    end = time.monotonic() + seconds
    expected = {e["validator"] for e in entries}
    observed, evidence = {}, []
    last_wait = "no observations"
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(entries), 32)) as pool:
        while time.monotonic() < end:
            futures = [pool.submit(sample, e, timeout) for e in entries]
            try:
                samples = [f.result() for f in futures]
                accepted = assess(samples, expected, observed)
                if not evidence or accepted["height"] > evidence[-1]["height"]:
                    if evidence:
                        require(accepted["config_hash"] == evidence[0]["config_hash"] and
                                accepted["genesis_hash"] == evidence[0]["genesis_hash"],
                                "network identity changed during test")
                    evidence.append(accepted)
                    print(f"Observed matching finalized height {accepted['height']}", file=sys.stderr)
                    if len(evidence) >= checks:
                        return evidence
                elif accepted["height"] < evidence[-1]["height"]:
                    raise ProbeError("all validators regressed to an earlier height")
                else:
                    last_wait = "waiting for a new finalized height"
            except RetrySample as e:
                last_wait = str(e)
            # Any network error is a failed check, not evidence of convergence.
            time.sleep(min(interval, max(0, end - time.monotonic())))
    raise ProbeError(f"timed out after {len(evidence)}/{checks} matched heights: {last_wait}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", help="JSON list of validator, url, and optional api_key_env")
    parser.add_argument("--checks", type=int, default=3)
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--interval", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=8)
    args = parser.parse_args()
    try:
        require(args.checks >= 3 and min(args.seconds, args.interval, args.timeout) > 0,
                "require at least 3 distinct heights and positive time bounds")
        with open(args.manifest, encoding="utf-8") as f:
            entries = load_manifest(json.load(f))
        evidence = run(entries, args.checks, args.seconds, args.interval, args.timeout)
        print(json.dumps({"result": "pass", "chain_id": TESTNET_CHAIN_ID,
                          "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                          "validator_count": len(entries), "validators": [e["validator"] for e in entries],
                          "observations": evidence,
                          "limitations": "RPC convergence only; not independent ownership, Byzantine safety, or mainnet approval"}, indent=2))
    except (ProbeError, OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
