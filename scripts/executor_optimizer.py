#!/usr/bin/env python3
"""Honest executor optimizer: measure, verify equivalence, then recommend.

Replaces the quarantined generator scripts (archive/scripts/optimize-*.sh)
that used to write fake executor code into src/core/. This tool never
generates code and never invents numbers. It runs the real in-memory
benchmark example (examples/benchmark_comparison.rs) on identical signed
tx sets, checks that every executor variant produced identical
success/failure counts (equivalence), and only then recommends the
fastest variant — and only when its margin over the sequential baseline
exceeds a threshold. Otherwise it recommends staying sequential.

Methodology label: in-memory execution on this machine. This is NOT
finalized network TPS; the official finalized measure is
scripts/benchmark_tps.py against a running node.

Usage:
  python3 scripts/executor_optimizer.py [--tx-count N] [--release]
  python3 scripts/executor_optimizer.py --from-output bench.txt
  python3 scripts/executor_optimizer.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
LINE_RE = re.compile(
    r"^(?P<name>\S.*?)\s+(?P<ok>\d+)\s+ok\s*/\s*(?P<failed>\d+)\s+failed"
    r"\s+(?P<ms>[\d.]+)\s+ms\s+(?P<tps>[\d,]+(?:\.\d+)?)\s+tx/s\s*$"
)
BASELINE = "sequential executor"
DEFAULT_MARGIN_PCT = 5.0


@dataclass
class VariantResult:
    name: str
    successful: int
    failed: int
    elapsed_ms: float
    tx_per_sec: float


def parse_benchmark_output(text: str) -> List[VariantResult]:
    results: List[VariantResult] = []
    for line in text.splitlines():
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        results.append(
            VariantResult(
                name=m.group("name").strip(),
                successful=int(m.group("ok")),
                failed=int(m.group("failed")),
                elapsed_ms=float(m.group("ms")),
                tx_per_sec=float(m.group("tps").replace(",", "")),
            )
        )
    return results


def check_equivalence(results: List[VariantResult]) -> bool:
    """All variants must agree on success/failure counts."""
    if len(results) < 2:
        return False
    first = (results[0].successful, results[0].failed)
    return all((r.successful, r.failed) == first for r in results)


def recommend(
    results: List[VariantResult], margin_pct: float = DEFAULT_MARGIN_PCT
) -> dict:
    if not results:
        return {"recommendation": None, "reason": "no benchmark results parsed"}
    if not check_equivalence(results):
        return {
            "recommendation": None,
            "reason": "equivalence check failed: variants disagree on "
            "success/failure counts; do not switch executor",
            "equivalent": False,
        }
    baseline = next((r for r in results if r.name == BASELINE), results[0])
    fastest = max(results, key=lambda r: r.tx_per_sec)
    margin = (
        (fastest.tx_per_sec - baseline.tx_per_sec) / baseline.tx_per_sec * 100.0
        if baseline.tx_per_sec > 0
        else 0.0
    )
    if fastest.name == baseline.name or margin < margin_pct:
        return {
            "recommendation": baseline.name,
            "reason": f"fastest variant margin {margin:.1f}% is below the "
            f"{margin_pct:.0f}% threshold; stay on the sequential baseline",
            "equivalent": True,
            "margin_pct": round(margin, 2),
        }
    return {
        "recommendation": fastest.name,
        "reason": f"{fastest.name} is {margin:.1f}% faster than "
        f"{baseline.name} in-memory with identical outcomes",
        "equivalent": True,
        "margin_pct": round(margin, 2),
    }


def run_benchmark(tx_count: int, release: bool) -> str:
    cmd = ["cargo", "run", "--locked", "--example", "benchmark_comparison"]
    if release:
        cmd.insert(2, "--release")
    cmd += ["--", str(tx_count)]
    proc = subprocess.run(
        cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=1800
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"benchmark failed ({proc.returncode}): {proc.stderr[-2000:]}"
        )
    return proc.stdout


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tx-count", type=int, default=2000)
    ap.add_argument("--release", action="store_true")
    ap.add_argument("--from-output", type=Path, help="parse saved benchmark output")
    ap.add_argument("--margin-pct", type=float, default=DEFAULT_MARGIN_PCT)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.from_output:
        text = args.from_output.read_text()
        source = f"saved output {args.from_output}"
    else:
        text = run_benchmark(args.tx_count, args.release)
        source = (
            f"cargo example benchmark_comparison tx_count={args.tx_count} "
            f"profile={'release' if args.release else 'debug'}"
        )

    results = parse_benchmark_output(text)
    verdict = recommend(results, args.margin_pct)
    report = {
        "tool": "executor_optimizer",
        "methodology": "in-memory execution on identical signed tx sets; "
        "NOT finalized network TPS (see scripts/benchmark_tps.py)",
        "source": source,
        "results": [asdict(r) for r in results],
        **verdict,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Methodology: {report['methodology']}")
        print(f"Source: {source}")
        for r in results:
            print(
                f"  {r.name:<22} {r.successful:>6} ok / {r.failed} failed "
                f"{r.elapsed_ms:>9.2f} ms {r.tx_per_sec:>12.0f} tx/s"
            )
        print(f"Equivalent outcomes: {verdict.get('equivalent')}")
        print(f"Recommendation: {verdict.get('recommendation')}")
        print(f"Reason: {verdict.get('reason')}")
    return 0 if verdict.get("recommendation") else 2


if __name__ == "__main__":
    sys.exit(main())
