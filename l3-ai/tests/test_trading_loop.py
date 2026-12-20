"""Tests for the L3 trading loop: dry-run default, risk limits, kill switch.

All clients are mocked; no network is touched.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest
from unittest import mock

_ROOT = Path(__file__).resolve().parents[1]
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import trading_bot  # noqa: E402


class FakeClient:
    def __init__(self, dry_run=True):
        self.dry_run = dry_run


class FakeBot:
    def __init__(self, signal="BUY", confidence=0.8, price=2.0, dry_run=True):
        self.client = FakeClient(dry_run=dry_run)
        self.signal = signal
        self.confidence = confidence
        self.price = price
        self.fetch_calls = 0
        self.trades = []

    def fetch_market_snapshot(self):
        self.fetch_calls += 1
        return {
            "analysis": {"signal": self.signal, "confidence": self.confidence},
            "spot_price": self.price,
            "oracle_price_usd": self.price,
        }

    def effective_max_trade_amount(self):
        return 500_000

    def execute_trade(self, mode="dex", token_in="NUSA", amount_in=0, dry_run=None):
        self.trades.append(
            {"mode": mode, "token_in": token_in, "amount_in": amount_in,
             "dry_run": dry_run}
        )
        return {"dry_run": dry_run, "receipt": "mock"}


def make_loop(bot, **kw):
    kw.setdefault("interval_secs", 0.01)
    kw.setdefault("sleeper", lambda s: None)
    kw.setdefault("logger", lambda event: None)
    return trading_bot.TradingLoop(bot, **kw)


class TestTradingLoop(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("TRADING_LIVE_ENABLED", None)
        os.environ.pop("TRADING_KILL_SWITCH", None)

    def tearDown(self):
        self._env.stop()

    def test_dry_run_by_default_never_submits_live(self):
        bot = FakeBot(dry_run=True)
        loop = make_loop(bot, max_position=1_000_000)
        result = loop.run_once()
        self.assertEqual(result["action"], "buy")
        self.assertTrue(result["dry_run"])
        self.assertEqual(len(bot.trades), 1)
        self.assertTrue(bot.trades[0]["dry_run"])

    def test_live_requires_env_and_live_client(self):
        # Live client but no env enable -> still dry-run.
        bot = FakeBot(dry_run=False)
        loop = make_loop(bot, max_position=1_000_000)
        self.assertFalse(loop.live_enabled)
        loop.run_once()
        self.assertTrue(bot.trades[0]["dry_run"])
        # Env enable + live client -> live.
        os.environ["TRADING_LIVE_ENABLED"] = "true"
        bot2 = FakeBot(dry_run=False)
        loop2 = make_loop(bot2, max_position=1_000_000)
        self.assertTrue(loop2.live_enabled)
        loop2.run_once()
        self.assertFalse(bot2.trades[0]["dry_run"])
        # Env enable but dry-run client -> still dry-run.
        bot3 = FakeBot(dry_run=True)
        loop3 = make_loop(bot3, max_position=1_000_000)
        self.assertFalse(loop3.live_enabled)

    def test_max_position_rejection(self):
        bot = FakeBot()
        loop = make_loop(bot, max_position=400_000)
        first = loop.run_once()
        self.assertEqual(first["action"], "buy")
        self.assertEqual(loop.position_amount, 400_000)
        second = loop.run_once()
        self.assertEqual(second["action"], "rejected_max_position")
        self.assertEqual(len(bot.trades), 1)

    def test_kill_switch_halts_before_fetch(self):
        os.environ["TRADING_KILL_SWITCH"] = "true"
        bot = FakeBot()
        loop = make_loop(bot)
        result = loop.run_once()
        self.assertEqual(result["action"], "halted")
        self.assertEqual(bot.fetch_calls, 0)
        self.assertEqual(bot.trades, [])
        # Stays halted.
        self.assertEqual(loop.run_once()["action"], "halted")

    def test_max_daily_loss_halts(self):
        bot = FakeBot(price=2.0)
        loop = make_loop(bot, max_position=10**15, max_daily_loss=0.5)
        loop.run_once()  # buy 500_000 base units at 2.0
        self.assertGreater(loop.position_amount, 0)
        # Price crashes: unrealized loss exceeds the daily budget.
        bot.price = 0.0
        bot.signal = "HOLD"
        # price 0 is treated as missing for PnL; use a tiny positive price
        # with a large position instead.
        loop.position_amount = 10**12  # 1 NUSA
        loop.position_entry_price = 2.0
        bot.price = 1.0  # unrealized -1.0 quote > 0.5 limit
        result = loop.run_once()
        self.assertEqual(result["action"], "halted")
        self.assertIn("max daily loss", result["reason"])

    def test_sell_realizes_pnl_and_reduces_position(self):
        bot = FakeBot(price=2.0)
        loop = make_loop(bot, max_position=10**15)
        loop.run_once()
        held = loop.position_amount
        self.assertGreater(held, 0)
        bot.signal = "SELL"
        bot.price = 3.0
        result = loop.run_once()
        self.assertEqual(result["action"], "sell")
        self.assertLess(loop.position_amount, held)
        self.assertGreater(loop.realized_pnl, 0)

    def test_run_respects_max_iterations(self):
        bot = FakeBot(signal="HOLD", confidence=0.0)
        loop = make_loop(bot)
        iterations = loop.run(max_iterations=3)
        self.assertEqual(iterations, 3)
        self.assertEqual(bot.fetch_calls, 3)
        self.assertEqual(bot.trades, [])


if __name__ == "__main__":
    unittest.main()
