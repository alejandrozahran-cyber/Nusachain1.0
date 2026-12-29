#!/usr/bin/env python3
"""Compare strict paired TPS results. Not a marketing score or safety gate.

Both input runs must use identical workload parameters and complete every
transaction, with matching receipts and converged state as recorded by the
producer. This report does not authenticate the input or prove those facts.
Performance variance is reported, not silently normalized or used to weaken
correctness.
"""
import argparse
import json
import math
import re


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object member")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("nonfinite JSON constant")


def finite_number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def positive_number(value):
    return finite_number(value) and value > 0


def valid_binary_hashes(value):
    return (isinstance(value, dict)
            and set(value) == {"nusa-node", "gen_nusa_tx", "sign_module_request"}
            and all(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
                    for digest in value.values()))


def compare(baseline, candidate):
    for doc in (baseline, candidate):
        if (not isinstance(doc, dict)
                or type(doc.get("sender_pool")) is not int
                or not 1 <= doc["sender_pool"] <= 2500
                or doc.get("native_signature") not in ("ed25519", "hybrid")
                or not isinstance(doc.get("results"), list)
                or not valid_binary_hashes(doc.get("binary_sha256"))):
            raise ValueError("invalid benchmark metadata")
    for key in ("profile", "sender_pool", "native_signature"):
        if key not in baseline or baseline[key] != candidate.get(key):
            raise ValueError(f"mismatched benchmark {key}")
    if baseline["profile"] != "release":
        raise ValueError("release comparison required")
    def scenarios(doc):
        result = {}
        for row in doc["results"]:
            if (not isinstance(row, dict)
                    or row.get("topology") not in ("single", "3val", "4val")
                    or row.get("kind") not in ("native", "module")
                    or (doc["native_signature"] == "hybrid" and row["kind"] != "native")
                    or type(row.get("concurrency")) is not int
                    or not 1 <= row["concurrency"] <= 800
                    or any(type(row.get(field)) is not int for field in (
                        "submitted", "finalized", "admission_rejected", "unresolved",
                        "finalized_failed_receipt"))):
                raise ValueError("invalid scenario fields")
            if row["kind"] == "native" and (
                    type(row.get("sender_pool")) is not int
                    or row["sender_pool"] != doc["sender_pool"]
                    or row.get("native_signature") != doc["native_signature"]):
                raise ValueError("native scenario metadata mismatch")
            key = (row["topology"], row["kind"], row["concurrency"], row["submitted"])
            if key in result:
                raise ValueError("duplicate scenario")
            if (row["submitted"] <= 0 or row["finalized"] != row["submitted"]
                    or row["admission_rejected"] or row["unresolved"]
                    or row["finalized_failed_receipt"]
                    or row["converged_all_nodes"] is not True
                    or row["accounting_ok"] is not True):
                raise ValueError(f"scenario did not pass correctness: {key}")
            tps = row["finalized_tps"]
            elapsed = row.get("elapsed_s")
            if not positive_number(tps) or not positive_number(elapsed):
                raise ValueError(f"invalid finalized TPS or elapsed time: {key}")
            # Producer rounds elapsed to milliseconds and TPS to hundredths.
            # Validate against the interval consistent with that rounding, rather
            # than requiring exact equality between two separately rounded values.
            earliest = max(elapsed - 0.0005, 0)
            latest = elapsed + 0.0005
            if (tps + 0.005000001 < row["finalized"] / latest
                    or (earliest > 0 and tps - 0.005000001
                        > row["finalized"] / earliest)):
                raise ValueError(f"finalized TPS contradicts elapsed time: {key}")
            retries = row.get("rpc_retries")
            p95 = row.get("rpc_latency_p95_ms")
            if ((retries is not None and (type(retries) is not int or retries < 0))
                    or (p95 is not None and (not finite_number(p95) or p95 < 0))):
                raise ValueError(f"invalid RPC telemetry: {key}")
            result[key] = row
        if not result:
            raise ValueError("no scenarios")
        return result
    left, right = scenarios(baseline), scenarios(candidate)
    if left.keys() != right.keys():
        raise ValueError("workloads differ")
    return [{
        "topology": key[0], "kind": key[1], "concurrency": key[2], "submitted": key[3],
        "baseline_tps": left[key]["finalized_tps"], "candidate_tps": right[key]["finalized_tps"],
        "change_pct": round((right[key]["finalized_tps"] / left[key]["finalized_tps"] - 1) * 100, 2),
        "baseline_rpc_retries": left[key].get("rpc_retries"),
        "candidate_rpc_retries": right[key].get("rpc_retries"),
        "baseline_rpc_p95_ms": left[key].get("rpc_latency_p95_ms"),
        "candidate_rpc_p95_ms": right[key].get("rpc_latency_p95_ms"),
    } for key in sorted(left)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    args = parser.parse_args()
    with open(args.baseline, encoding="utf-8") as f:
        baseline = json.load(f, object_pairs_hook=strict_object, parse_constant=reject_constant)
    with open(args.candidate, encoding="utf-8") as f:
        candidate = json.load(f, object_pairs_hook=strict_object, parse_constant=reject_constant)
    comparison = compare(baseline, candidate)
    print(json.dumps({"comparison": comparison,
                      "baseline_binary_sha256": baseline["binary_sha256"],
                      "candidate_binary_sha256": candidate["binary_sha256"],
                      "scope": "shared host, finite paired workload; input hashes and results are reported, not independently authenticated; not mainnet capacity"},
                     indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
