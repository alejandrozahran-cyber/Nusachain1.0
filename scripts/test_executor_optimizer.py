"""Tests for scripts/executor_optimizer.py (honest executor optimizer)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from executor_optimizer import (  # noqa: E402
    check_equivalence,
    parse_benchmark_output,
    recommend,
)

SAMPLE = """In-memory execution benchmark (2000 signed native transfers)
Label: in-memory execution, not finalized network TPS

sequential executor      2000 ok / 0 failed      6.26 ms       319297 tx/s
batched executor         2000 ok / 0 failed     10.69 ms       187065 tx/s
"""

SAMPLE_FAST_BATCHED = """sequential executor      2000 ok / 0 failed     20.00 ms       100000 tx/s
batched executor         2000 ok / 0 failed     10.00 ms       200000 tx/s
"""

SAMPLE_DIVERGENT = """sequential executor      2000 ok / 0 failed      6.26 ms       319297 tx/s
batched executor         1999 ok / 1 failed      5.00 ms       400000 tx/s
"""


class TestExecutorOptimizer(unittest.TestCase):
    def test_parse(self):
        results = parse_benchmark_output(SAMPLE)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].name, "sequential executor")
        self.assertEqual(results[0].successful, 2000)
        self.assertAlmostEqual(results[1].tx_per_sec, 187065)

    def test_equivalence_holds(self):
        self.assertTrue(check_equivalence(parse_benchmark_output(SAMPLE)))

    def test_stays_sequential_when_batched_slower(self):
        verdict = recommend(parse_benchmark_output(SAMPLE))
        self.assertEqual(verdict["recommendation"], "sequential executor")
        self.assertTrue(verdict["equivalent"])

    def test_recommends_fastest_above_margin(self):
        verdict = recommend(parse_benchmark_output(SAMPLE_FAST_BATCHED))
        self.assertEqual(verdict["recommendation"], "batched executor")
        self.assertGreaterEqual(verdict["margin_pct"], 5.0)

    def test_divergent_outcomes_block_recommendation(self):
        verdict = recommend(parse_benchmark_output(SAMPLE_DIVERGENT))
        self.assertIsNone(verdict["recommendation"])
        self.assertFalse(verdict["equivalent"])

    def test_empty_output(self):
        verdict = recommend(parse_benchmark_output("nothing here"))
        self.assertIsNone(verdict["recommendation"])


if __name__ == "__main__":
    unittest.main()
