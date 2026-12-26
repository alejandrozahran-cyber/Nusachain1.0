#!/usr/bin/env python3
"""Compare strict paired TPS results. Not a marketing score or safety gate.

Both input runs must use identical workload parameters and complete every
transaction, with matching receipts and converged state. Performance variance
is reported, not silently normalized or used to weaken correctness.
"""
import argparse
import json
import math


def compare(baseline, candidate):
    for key in ("profile", "sender_pool", "native_signature"):
        if key not in baseline or baseline[key] != candidate.get(key):
            raise ValueError(f"mismatched benchmark {key}")
    if baseline["profile"] != "release":
        raise ValueError("release comparison required")
    def scenarios(doc):
        result = {}
        for row in doc["results"]:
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
            if not isinstance(tps, (int, float)) or not math.isfinite(tps) or tps <= 0:
                raise ValueError(f"invalid finalized TPS: {key}")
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
    with open(args.baseline) as f:
        baseline = json.load(f)
    with open(args.candidate) as f:
        candidate = json.load(f)
    print(json.dumps({"comparison": compare(baseline, candidate),
                      "scope": "shared host, finite paired workload; not mainnet capacity"}, indent=2))


if __name__ == "__main__":
    main()
