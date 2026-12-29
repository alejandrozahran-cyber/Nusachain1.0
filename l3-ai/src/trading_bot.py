"""ZaraX Layer-3 AI Trading Bot (Connected to L1 DEX/Oracle & L2 Rollups)."""

from __future__ import annotations

from collections import deque
from enum import Enum
import math
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

try:
    from fastapi import FastAPI, HTTPException  # type: ignore
    import uvicorn  # type: ignore
except ImportError:  # pragma: no cover - host unittest without fastapi
    FastAPI = None  # type: ignore
    HTTPException = Exception  # type: ignore
    uvicorn = None  # type: ignore

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from nusa_client import BASE_UNITS_PER_NUSA, NusaClient, parse_bool_env  # noqa: E402
from security import (  # noqa: E402
    AnalyzeRequest,
    ApiKeyAuthMiddleware,
    MAX_BODY_BYTES,
    MaxBodySizeMiddleware,
    StrictJSONMiddleware,
    TradeRequest,
    sanitize_path_segment,
    validate_hex_data,
)

MAX_HISTORY_LEN = 1000
MAX_ALLOWED_SLIPPAGE_BPS = 500
_RISK_MULTIPLIERS = {
    "low": 0.25,
    "medium": 0.50,
    "high": 1.00,
}


class Strategy(Enum):
    MOMENTUM = "momentum"
    MEAN_REVERSION = "mean_reversion"


class LiveTradeHalted(RuntimeError):
    """Live trade admission is blocked pending operator reconciliation."""


class LiveTradeOutcomeUnknown(LiveTradeHalted):
    """Submission was attempted but the outcome is not safely confirmed."""


class AITradingBot:
    """Autonomous L3 trading agent querying live L1/L2 state and signing real txs."""

    def __init__(
        self,
        client: NusaClient,
        max_trade_amount: Optional[int] = None,
        max_daily_volume: Optional[int] = None,
        risk_level: Optional[str] = None,
        max_slippage_bps: Optional[int] = None,
        max_oracle_deviation_bps: Optional[int] = None,
    ) -> None:
        self.client = client
        self.default_pool_id = os.getenv("TRADING_POOL_ID", "").strip()
        self.default_rollup_id = os.getenv("TRADING_ROLLUP_ID", "").strip()

        raw_slippage = (
            max_slippage_bps
            if max_slippage_bps is not None
            else int(os.getenv("TRADING_MAX_SLIPPAGE_BPS", "100"))
        )
        if raw_slippage <= 0 or raw_slippage > MAX_ALLOWED_SLIPPAGE_BPS:
            raise ValueError(
                f"max_slippage_bps must be in 1..={MAX_ALLOWED_SLIPPAGE_BPS}"
            )
        self.max_slippage_bps = int(raw_slippage)

        raw_risk = (
            risk_level
            if risk_level is not None
            else os.getenv("TRADING_RISK_LEVEL", "medium")
        ).strip().lower()
        if raw_risk not in _RISK_MULTIPLIERS:
            raise ValueError(
                f"invalid risk_level {raw_risk!r}; expected one of {sorted(_RISK_MULTIPLIERS)}"
            )
        self.risk_level = raw_risk
        self.risk_fraction = _RISK_MULTIPLIERS[self.risk_level]

        self.max_trade_amount = int(
            max_trade_amount
            if max_trade_amount is not None
            else os.getenv("MAX_TRADE_AMOUNT", "1000000")
        )
        self.max_daily_volume = int(
            max_daily_volume
            if max_daily_volume is not None
            else os.getenv("MAX_DAILY_VOLUME", "10000000")
        )
        if self.max_trade_amount <= 0 or self.max_daily_volume <= 0:
            raise ValueError("MAX_TRADE_AMOUNT and MAX_DAILY_VOLUME must be > 0")

        self.max_oracle_deviation_bps = int(
            max_oracle_deviation_bps
            if max_oracle_deviation_bps is not None
            else os.getenv("MAX_ORACLE_DEVIATION_BPS", "500")
        )
        if self.max_oracle_deviation_bps <= 0:
            raise ValueError("MAX_ORACLE_DEVIATION_BPS must be > 0")

        self._lock = threading.Lock()
        self.price_history: Deque[float] = deque(maxlen=MAX_HISTORY_LEN)
        self.trade_history: Deque[Dict[str, Any]] = deque(maxlen=MAX_HISTORY_LEN)
        self._daily_volumes: List[Tuple[int, int]] = []
        # Scope is one process, shared by the HTTP API and loop. This is not
        # durable cross-restart or cross-process reconciliation.
        self._live_submission_lock = threading.Lock()
        self._live_outcome_unknown = False

    def effective_max_trade_amount(self) -> int:
        return max(1, int(self.max_trade_amount * self.risk_fraction))

    def _rolling_daily_volume_locked(self, now_ts: int) -> int:
        cutoff = now_ts - 86_400
        self._daily_volumes = [(t, amt) for (t, amt) in self._daily_volumes if t >= cutoff]
        return sum(amt for _, amt in self._daily_volumes)

    @staticmethod
    def _pool_spot_price(pool_data: Dict[str, Any]) -> Optional[float]:
        prices = pool_data.get("prices")
        if isinstance(prices, dict) and prices.get("token_a_to_b") is not None:
            try:
                p = float(prices["token_a_to_b"])
                if math.isfinite(p) and p > 0:
                    return p
            except (TypeError, ValueError):
                pass
        res_a = int(pool_data.get("reserve_a", 0))
        res_b = int(pool_data.get("reserve_b", 0))
        if res_a <= 0 or res_b <= 0:
            return None
        default_decimals = {"ZRAX": 12, "ZRAXD": 12, "USDC": 6, "USDT": 6}
        if "decimals_a" in pool_data and "decimals_b" in pool_data:
            dec_a = int(pool_data["decimals_a"])
            dec_b = int(pool_data["decimals_b"])
        elif "token_a" in pool_data and "token_b" in pool_data:
            dec_a = default_decimals.get(str(pool_data["token_a"]).upper(), 12)
            dec_b = default_decimals.get(str(pool_data["token_b"]).upper(), 12)
        else:
            dec_a = 0
            dec_b = 0
        return (res_b / (10 ** dec_b)) / (res_a / (10 ** dec_a))

    def analyze_market(self, price_history: List[float]) -> Dict[str, Any]:
        if len(price_history) < 20:
            return {"signal": "HOLD", "confidence": 0.0}

        sma_20 = sum(price_history[-20:]) / 20.0
        current_price = float(price_history[-1])

        signal = "HOLD"
        confidence = 0.5
        if current_price > sma_20:
            signal = "BUY"
            confidence = 0.8
        elif current_price < sma_20:
            signal = "SELL"
            confidence = 0.8

        return {
            "signal": signal,
            "confidence": confidence,
            "current_price": current_price,
            "sma_20": sma_20,
        }

    def fetch_market_snapshot(
        self,
        pool_id: Optional[str] = None,
        rollup_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        target_pool = (pool_id or self.default_pool_id).strip()
        target_rollup = (rollup_id or self.default_rollup_id).strip()
        if target_pool:
            sanitize_path_segment(target_pool, "pool_id")
        if target_rollup:
            sanitize_path_segment(target_rollup, "rollup_id")

        l1_balance = self.client.get_balance()
        pools_resp = self.client.get_dex_pools()
        pools = pools_resp.get("pools") or []

        selected_pool: Optional[Dict[str, Any]] = None
        if target_pool:
            for pool in pools:
                if pool.get("pool_id") == target_pool:
                    selected_pool = pool
                    break
        elif pools:
            selected_pool = pools[0]

        oracle_price: Optional[float] = None
        try:
            oracle_resp = self.client.get_oracle_price("ZRAX")
            raw_oracle = oracle_resp.get("price_usd")
            if raw_oracle is not None:
                oracle_price = float(raw_oracle)
        except Exception:
            oracle_price = None

        spot_price: Optional[float] = None
        if selected_pool is not None:
            spot_price = self._pool_spot_price(selected_pool)

        observed_price = spot_price if spot_price is not None else oracle_price
        with self._lock:
            if observed_price is not None and math.isfinite(observed_price) and observed_price > 0:
                self.price_history.append(observed_price)
            hist_snapshot = list(self.price_history)

        l2_state: Optional[Dict[str, Any]] = None
        if target_rollup:
            try:
                l2_state = self.client.get_rollup_state(target_rollup)
            except Exception:
                l2_state = None

        analysis = self.analyze_market(hist_snapshot)
        return {
            "trader": self.client.keypair.address,
            "dry_run": self.client.dry_run,
            "risk_level": self.risk_level,
            "effective_max_trade_amount": self.effective_max_trade_amount(),
            "l1_balance_base_units": str(l1_balance),
            "l1_balance_nusa": l1_balance / BASE_UNITS_PER_NUSA,
            "selected_pool": selected_pool,
            "pool_count": len(pools),
            "oracle_price_usd": oracle_price,
            "spot_price": spot_price,
            "analysis": analysis,
            "l2_rollup_id": target_rollup or None,
            "l2_state": l2_state,
        }

    def _check_oracle_circuit_breaker(self, pool_id: str, token_in: str) -> None:
        pool = self.client.get_dex_pool(pool_id)
        pool_data = pool.get("pool") if isinstance(pool.get("pool"), dict) else pool
        spot_price = self._pool_spot_price(pool_data)
        if spot_price is None or not math.isfinite(spot_price) or spot_price <= 0:
            raise RuntimeError("oracle circuit breaker: pool reserves must be positive")

        token_a = str(pool_data.get("token_a") or "ZRAX").upper()
        token_b = str(pool_data.get("token_b") or "USDC").upper()

        def _fetch_usd(asset: str) -> float:
            if asset in ("USD", "USDC", "USDT"):
                return 1.0
            try:
                oracle_resp = self.client.get_oracle_price(asset)
            except Exception as exc:
                raise RuntimeError(f"oracle circuit breaker: failed to fetch oracle price for {asset}: {exc}") from exc
            raw_oracle = oracle_resp.get("price_usd")
            if raw_oracle is None:
                raise RuntimeError(f"oracle circuit breaker: oracle price_usd unavailable for {asset}")
            val = float(raw_oracle)
            if not math.isfinite(val) or val <= 0:
                raise RuntimeError(f"oracle circuit breaker: invalid oracle price for {asset}")
            return val

        price_a = _fetch_usd(token_a)
        price_b = _fetch_usd(token_b)
        oracle_price = price_a / price_b

        deviation_bps = abs(spot_price - oracle_price) / oracle_price * 10_000.0
        if deviation_bps > self.max_oracle_deviation_bps:
            raise RuntimeError(
                f"oracle circuit breaker: AMM spot ({spot_price:.6f}) deviates "
                f"{deviation_bps:.1f} bps from L1 oracle ({oracle_price:.6f}), "
                f"limit {self.max_oracle_deviation_bps} bps"
            )

    @staticmethod
    def _is_rollup_submission_receipt(receipt: Any) -> bool:
        return (isinstance(receipt, dict) and receipt.get("success") is True
                and receipt.get("pending") is not True
                and receipt.get("dry_run") is not True
                and isinstance(receipt.get("data"), str)
                and bool(receipt["data"].strip()))

    def _is_dex_submission_receipt(
        self, receipt: Any, pool: str, token_in: str, amount_in: int,
        min_out: int, quoted_token_out: Optional[str],
    ) -> bool:
        if (not isinstance(receipt, dict) or receipt.get("success") is not True
                or receipt.get("pending") is True or receipt.get("dry_run") is True
                or receipt.get("pool_id") != pool
                or receipt.get("trader") != self.client.keypair.address
                or not isinstance(receipt.get("token_in"), str)
                or receipt["token_in"].upper() != token_in.upper()
                or not isinstance(receipt.get("token_out"), str)
                or not receipt["token_out"].strip()
                or receipt["token_out"].upper() == token_in.upper()
                or (quoted_token_out is not None
                    and receipt["token_out"].upper() != quoted_token_out)):
            return False
        # The Rust DEX receipt returns exact decimal strings. Do not accept
        # floats or booleans, or infer the executed amount from a quote.
        raw_in, raw_out = receipt.get("amount_in"), receipt.get("amount_out")
        if not all(isinstance(v, str) and 1 <= len(v) <= 39
                   and v.isascii() and v.isdecimal() for v in (raw_in, raw_out)):
            return False
        return int(raw_in) == amount_in and min_out <= int(raw_out) < (1 << 128)

    def _submit_trade(
        self, *, dry_run: bool, call: Callable[[], Any],
        confirmed: Callable[[Any], bool],
    ) -> Any:
        if dry_run:
            return call()
        # Serialise only the live submission/receipt path. A busy request
        # has not been submitted and can release its risk reservation.
        if not self._live_submission_lock.acquire(blocking=False):
            raise LiveTradeHalted("another live submission is in progress")
        try:
            with self._lock:
                if self._live_outcome_unknown:
                    raise LiveTradeHalted("live trading halted for manual reconciliation")
            _require_live_trading_policy()
            try:
                receipt = call()
                if not confirmed(receipt):
                    raise ValueError("unconfirmed submission receipt")
            except Exception:
                # The transport may have committed the operation before a
                # timeout, malformed response or error. Keep the reservation
                # and stop accepting new live attempts in this process.
                with self._lock:
                    self._live_outcome_unknown = True
                raise LiveTradeOutcomeUnknown(
                    "live trade outcome unknown; submission halted for manual reconciliation"
                ) from None
            return receipt
        finally:
            self._live_submission_lock.release()

    def execute_trade(
        self,
        mode: str = "dex",
        pool_id: Optional[str] = None,
        rollup_id: Optional[str] = None,
        token_in: str = "ZRAX",
        amount_in: int = 0,
        to_address: Optional[str] = None,
        data: bytes = b"",
        min_amount_out: Optional[int] = None,
        dry_run: Optional[bool] = None,
    ) -> Dict[str, Any]:
        if isinstance(amount_in, bool) or not isinstance(amount_in, int) or amount_in <= 0:
            raise ValueError("amount_in must be > 0 (base units)")

        # Monotonic dry_run: HTTP/callers may never turn off client.dry_run=True.
        effective_dry_run = self.client.dry_run or bool(dry_run)
        if not effective_dry_run:
            _require_live_trading_policy()
        ts = int(time.time())

        max_tx = self.effective_max_trade_amount()
        if amount_in > max_tx:
            raise ValueError(
                f"amount_in {amount_in} exceeds risk-adjusted MAX_TRADE_AMOUNT ({max_tx} for risk_level={self.risk_level})"
            )

        reservation = (ts, int(amount_in))
        with self._lock:
            daily_vol = self._rolling_daily_volume_locked(ts)
            if daily_vol + amount_in > self.max_daily_volume:
                raise ValueError(
                    f"trade would exceed MAX_DAILY_VOLUME ({daily_vol + amount_in} > {self.max_daily_volume})"
                )
            if not effective_dry_run and self._live_outcome_unknown:
                raise LiveTradeHalted("live trading halted for manual reconciliation")
            self._daily_volumes.append(reservation)

        try:
            if mode == "rollup":
                target_rollup = (rollup_id or self.default_rollup_id).strip()
                if not target_rollup:
                    raise ValueError("rollup_id is required for mode='rollup'")
                sanitize_path_segment(target_rollup, "rollup_id")
                recipient = (to_address or self.client.keypair.address).strip()
                # Fail closed on unauthorized recipients.
                if to_address is not None or not effective_dry_run or self.client.allowed_recipients:
                    self.client.validate_recipient(recipient, dry_run=effective_dry_run)

                receipt = self._submit_trade(
                    dry_run=effective_dry_run,
                    call=lambda: self.client.submit_rollup_tx(
                        rollup_id=target_rollup, to_addr=recipient,
                        value=int(amount_in), data=data, dry_run=effective_dry_run,
                    ),
                    confirmed=self._is_rollup_submission_receipt,
                )
                record = {
                    "timestamp": ts,
                    "mode": "rollup",
                    "rollup_id": target_rollup,
                    "to": recipient,
                    "amount_in": str(amount_in),
                    "dry_run": effective_dry_run,
                    "receipt": receipt,
                }
                with self._lock:
                    self.trade_history.append(record)
                return record

            if mode != "dex":
                raise ValueError(f"Unsupported trade mode: {mode}")

            sanitize_path_segment(token_in, "token_in")
            target_pool = (pool_id or self.default_pool_id).strip()
            if not target_pool:
                pools = self.client.get_dex_pools().get("pools") or []
                if not pools:
                    raise RuntimeError("No DEX liquidity pools available on L1")
                target_pool = str(pools[0]["pool_id"])
            sanitize_path_segment(target_pool, "pool_id")

            self._check_oracle_circuit_breaker(target_pool, token_in)

            quoted_out: Optional[int] = None
            quoted_token_out: Optional[str] = None
            if min_amount_out is None:
                quote = self.client.get_dex_quote(target_pool, token_in, int(amount_in))
                quoted_out = int(quote.get("amount_out", 0))
                if quote.get("token_out"):
                    quoted_token_out = str(quote["token_out"]).upper()
                if quoted_out <= 0:
                    raise ValueError("swap rejected: quoted_out <= 0")
                slippage_factor = max(0, 10_000 - self.max_slippage_bps)
                min_amount_out = (quoted_out * slippage_factor) // 10_000
                if min_amount_out <= 1:
                    raise ValueError("swap rejected: computed min_amount_out <= 1 violates slippage floor")
            else:
                if int(min_amount_out) <= 1:
                    raise ValueError("swap rejected: min_amount_out <= 1 violates slippage floor")

            receipt = self._submit_trade(
                dry_run=effective_dry_run,
                call=lambda: self.client.submit_dex_swap(
                    pool_id=target_pool, token_in=token_in, amount_in=int(amount_in),
                    min_amount_out=int(min_amount_out), dry_run=effective_dry_run,
                ),
                confirmed=lambda result: self._is_dex_submission_receipt(
                    result, target_pool, token_in, int(amount_in), int(min_amount_out),
                    quoted_token_out,
                ),
            )
            # Batch 26: surface token_out / amounts so callers can
            # verify swap DIRECTION and update positions from the
            # receipt, never from the request alone. The live DEX
            # receipt carries token_out + amount_out; a dry-run
            # receipt carries neither, so the quote is reported
            # separately as quoted_amount_out (simulated).
            receipt_token_out = (
                str(receipt["token_out"]).upper()
                if isinstance(receipt, dict) and receipt.get("token_out")
                else None
            )
            record = {
                "timestamp": ts,
                "mode": "dex",
                "pool_id": target_pool,
                "token_in": str(token_in).upper(),
                "token_out": receipt_token_out or quoted_token_out,
                "amount_in": str(amount_in),
                "min_amount_out": str(min_amount_out),
                "quoted_amount_out": (
                    str(quoted_out) if quoted_out is not None else None
                ),
                "amount_out": (
                    str(receipt["amount_out"])
                    if isinstance(receipt, dict) and receipt.get("amount_out") is not None
                    else None
                ),
                "dry_run": effective_dry_run,
                "receipt": receipt,
            }
            with self._lock:
                self.trade_history.append(record)
            return record
        except LiveTradeOutcomeUnknown:
            # A live attempt may already have committed; retaining its
            # accounted exposure is safer than freeing the risk budget.
            raise
        except Exception:
            with self._lock:
                try:
                    self._daily_volumes.remove(reservation)
                except ValueError:
                    pass
            raise

    def get_performance(self) -> Dict[str, Any]:
        l1_balance: Optional[str] = None
        rpc_error: Optional[str] = None
        try:
            l1_balance = str(self.client.get_balance())
        except Exception as exc:
            rpc_error = str(exc)

        with self._lock:
            trades_snapshot = list(self.trade_history)
            live_outcome_unknown = self._live_outcome_unknown

        return {
            "live_outcome_unknown": live_outcome_unknown,
            "trader": self.client.keypair.address,
            "dry_run": self.client.dry_run,
            "risk_level": self.risk_level,
            "l1_balance_base_units": l1_balance,
            "total_trades": len(trades_snapshot),
            "trades": trades_snapshot[-50:],
            "rpc_error": rpc_error,
        }


def _env_bool(name: str, default: bool = False) -> bool:
    return parse_bool_env(name, default)


def _require_live_trading_policy() -> None:
    """Common gate for API/manual and automated live trading."""
    try:
        enabled = _env_bool("TRADING_LIVE_ENABLED", False)
        killed = _env_bool("TRADING_KILL_SWITCH", False)
    except ValueError:
        raise PermissionError("invalid live trading policy; refusing submission") from None
    if killed or not enabled:
        raise PermissionError("live trading disabled or kill switch active")


class TradingLoop:
    """Autonomous polling loop around AITradingBot.

    Safety model (fail-closed):
    - Dry-run by default. Live submission requires BOTH
      TRADING_LIVE_ENABLED=true in the environment AND a client whose
      dry_run is False (which itself requires an explicit private key).
      The loop passes dry_run=True to execute_trade in every other case,
      and execute_trade/client dry-run is monotonic on top of that.
    - Kill switch: TRADING_KILL_SWITCH=true (checked every iteration,
      so flipping it stops the next iteration) halts before any fetch.
    - Hard limits: max open position (base units), max daily loss
      (quote units, realized + unrealized mark-to-market), plus the
      bot's existing per-trade and daily-volume limits.
    - Structured JSON logging, one line per iteration.
    """

    def __init__(
        self,
        bot: "AITradingBot",
        interval_secs: Optional[float] = None,
        max_position: Optional[int] = None,
        max_daily_loss: Optional[float] = None,
        min_confidence: float = 0.7,
        clock=time.time,
        sleeper=time.sleep,
        logger=None,
    ) -> None:
        self.bot = bot
        self.interval_secs = float(
            interval_secs
            if interval_secs is not None
            else os.getenv("TRADING_LOOP_INTERVAL_SECS", "60")
        )
        if self.interval_secs <= 0:
            raise ValueError("TRADING_LOOP_INTERVAL_SECS must be > 0")
        self.max_position = int(
            max_position
            if max_position is not None
            else os.getenv("TRADING_MAX_POSITION", "1000000")
        )
        if self.max_position <= 0:
            raise ValueError("TRADING_MAX_POSITION must be > 0")
        self.max_daily_loss = float(
            max_daily_loss
            if max_daily_loss is not None
            else os.getenv("TRADING_MAX_DAILY_LOSS", "100")
        )
        if self.max_daily_loss <= 0:
            raise ValueError("TRADING_MAX_DAILY_LOSS must be > 0")
        self.min_confidence = float(min_confidence)
        self.clock = clock
        self.sleeper = sleeper
        self.logger = logger
        self.position_amount = 0  # base units currently held (simulated in dry-run)
        self.position_entry_price: Optional[float] = None
        self.realized_pnl = 0.0  # quote units
        self.halted = False
        self.halt_reason: Optional[str] = None

    @property
    def live_enabled(self) -> bool:
        return _env_bool("TRADING_LIVE_ENABLED", False) and not self.bot.client.dry_run

    def _log(self, event: Dict[str, Any]) -> None:
        if self.logger is not None:
            self.logger(event)
        else:
            import json as _json

            print(_json.dumps({"service": "nusa-l3-trading-loop", **event}), flush=True)

    def _unrealized_pnl(self, price: Optional[float]) -> float:
        if price is None or self.position_amount <= 0 or self.position_entry_price is None:
            return 0.0
        return (price - self.position_entry_price) * (
            self.position_amount / BASE_UNITS_PER_NUSA
        )

    def _halt(self, reason: str) -> Dict[str, Any]:
        self.halted = True
        self.halt_reason = reason
        event = {"event": "halted", "reason": reason, "ts": int(self.clock())}
        self._log(event)
        return {"action": "halted", "reason": reason}

    @staticmethod
    def _pool_tokens(snapshot: Dict[str, Any]) -> Tuple[str, Optional[str], int]:
        """(base, quote, quote_decimals) for the selected pool.

        Base is ZRAX (the tracked position); quote is the other
        side of the pool. Returns quote=None when the selected
        pool does not contain ZRAX at all — trading it would book
        a ZRAX position from a non-ZRAX swap. With no pool in the
        snapshot (unit tests / oracle-only), defaults to the
        canonical ZRAX/USDC pair (USDC = 6 decimals).
        """
        pool = snapshot.get("selected_pool")
        if not isinstance(pool, dict) or not pool.get("token_a"):
            return "ZRAX", "USDC", 6
        token_a = str(pool.get("token_a") or "").upper()
        token_b = str(pool.get("token_b") or "").upper()
        default_decimals = {"ZRAX": 12, "ZRAXD": 12, "USDC": 6, "USDT": 6}
        if token_a == "ZRAX" and token_b:
            dec = int(pool.get("decimals_b", default_decimals.get(token_b, 12)))
            return "ZRAX", token_b, dec
        if token_b == "ZRAX" and token_a:
            dec = int(pool.get("decimals_a", default_decimals.get(token_a, 12)))
            return "ZRAX", token_a, dec
        return "ZRAX", None, 6

    @staticmethod
    def _confirmed_fill(
        record: Any, expected_token_out: str
    ) -> Optional[Tuple[Optional[int], bool]]:
        """Validate a swap receipt before touching the position.

        Returns (amount_out, simulated), or None when a LIVE
        receipt does not confirm the expected direction/amount
        (caller must halt, position untouched). Dry-run records
        are simulated fills: amount_out comes from the quote when
        present, else None (caller substitutes its target).
        """
        if not isinstance(record, dict):
            return None
        receipt = record.get("receipt")
        receipt = receipt if isinstance(receipt, dict) else {}
        if receipt.get("success") is False or record.get("success") is False:
            return None
        token_out = receipt.get("token_out") or record.get("token_out")
        if token_out is not None and str(token_out).upper() != expected_token_out:
            return None
        raw_out = receipt.get("amount_out", record.get("amount_out"))
        amount_out: Optional[int] = None
        if raw_out is not None:
            try:
                amount_out = int(str(raw_out))
            except (TypeError, ValueError):
                return None
            if amount_out <= 0:
                return None
        dry = bool(record.get("dry_run", receipt.get("dry_run", False)))
        if dry:
            if amount_out is None and record.get("quoted_amount_out") is not None:
                try:
                    quoted = int(str(record["quoted_amount_out"]))
                    amount_out = quoted if quoted > 0 else None
                except (TypeError, ValueError):
                    amount_out = None
            return amount_out, True
        # Live: only a receipt amount_out in the expected token
        # confirms the fill. No amount_out / wrong token_out =
        # unknown position -> halt, never guess.
        if amount_out is None or token_out is None:
            return None
        return amount_out, False

    def _halt_unconfirmed(
        self, result: Dict[str, Any], side: str, record: Any
    ) -> Dict[str, Any]:
        reason = (
            f"{side} receipt did not confirm expected token_out/amount_out; "
            "position left unchanged, loop halted for manual reconciliation"
        )
        halted = self._halt(reason)
        result.update(
            action=f"{side}_receipt_unconfirmed", receipt=record,
            position_amount=self.position_amount,
        )
        self._log({"event": "iteration", **result, "ts": int(self.clock())})
        return {**result, **halted, "action": f"{side}_receipt_unconfirmed"}

    def run_once(self) -> Dict[str, Any]:
        if self.halted:
            return {"action": "halted", "reason": self.halt_reason}
        try:
            if _env_bool("TRADING_KILL_SWITCH", False):
                return self._halt("kill switch TRADING_KILL_SWITCH is on")
            # Reject a malformed live switch before any market access.
            dry_run = not self.live_enabled
        except ValueError:
            return self._halt("invalid trading safety switch")

        snapshot = self.bot.fetch_market_snapshot()
        analysis = snapshot.get("analysis") or {}
        signal = analysis.get("signal", "HOLD")
        confidence = float(analysis.get("confidence") or 0.0)
        price = snapshot.get("spot_price") or snapshot.get("oracle_price_usd")
        try:
            if _env_bool("TRADING_KILL_SWITCH", False):
                return self._halt("kill switch TRADING_KILL_SWITCH is on")
            dry_run = dry_run or not self.live_enabled
        except ValueError:
            return self._halt("invalid trading safety switch")

        total_pnl = self.realized_pnl + self._unrealized_pnl(price)
        if total_pnl <= -self.max_daily_loss:
            return self._halt(
                f"max daily loss reached: pnl {total_pnl:.4f} <= -{self.max_daily_loss}"
            )

        result: Dict[str, Any] = {
            "action": "hold",
            "signal": signal,
            "confidence": confidence,
            "price": price,
            "position_amount": self.position_amount,
            "realized_pnl": self.realized_pnl,
            "dry_run": dry_run,
        }
        if confidence < self.min_confidence or price is None:
            self._log({"event": "iteration", **result, "ts": int(self.clock())})
            return result

        # Batch 26 direction + receipt rules. Position is ZRAX
        # (base, 12 decimals) priced in the pool quote token
        # (e.g. USDC, 6 decimals):
        # - BUY spends the QUOTE token: token_in=quote,
        #   token_out=ZRAX. (Previously BUY also sent token_in=ZRAX,
        #   i.e. it sold ZRAX while booking a long position.)
        # - SELL spends ZRAX: token_in=ZRAX, token_out=quote.
        # - Position/PnL change ONLY after a receipt confirms the
        #   swap: live trades require receipt token_out matching
        #   the expected direction and amount_out > 0 (BUY position
        #   grows by the receipt amount_out, not the request);
        #   an unconfirmed live receipt halts the loop with the
        #   position untouched. Dry-run receipts carry no
        #   amount_out, so dry-run uses the quote/request as an
        #   explicitly simulated fill.
        base_token, quote_token, quote_decimals = self._pool_tokens(snapshot)
        if signal in ("BUY", "SELL") and quote_token is None:
            result["action"] = "rejected_no_nusa_pool"
            self._log({"event": "iteration", **result, "ts": int(self.clock())})
            return result

        if signal == "BUY":
            room = self.max_position - self.position_amount
            target_base = min(room, self.bot.effective_max_trade_amount())
            if target_base <= 0:
                result["action"] = "rejected_max_position"
                self._log({"event": "iteration", **result, "ts": int(self.clock())})
                return result
            # Quote amount that buys ~target_base ZRAX at spot.
            amount_in = max(
                1,
                math.ceil(
                    (target_base / BASE_UNITS_PER_NUSA)
                    * float(price)
                    * (10 ** quote_decimals)
                ),
            )
            record = self.bot.execute_trade(
                mode="dex", token_in=quote_token, amount_in=int(amount_in),
                dry_run=dry_run,
            )
            fill = self._confirmed_fill(record, expected_token_out=base_token)
            if fill is None:
                return self._halt_unconfirmed(result, "buy", record)
            amount_out, simulated = fill
            if amount_out is None:  # dry-run without quote: simulated target
                amount_out = int(target_base)
            cost_quote = amount_in / (10 ** quote_decimals)
            fill_price = (
                cost_quote / (amount_out / BASE_UNITS_PER_NUSA)
                if amount_out > 0 and not simulated
                else float(price)
            )
            prev_value = (self.position_entry_price or fill_price) * self.position_amount
            self.position_amount += int(amount_out)
            self.position_entry_price = (
                prev_value + fill_price * amount_out
            ) / self.position_amount
            result.update(
                action="buy", token_in=quote_token, token_out=base_token,
                amount_in=int(amount_in), amount_out=int(amount_out),
                simulated=simulated, receipt=record,
                position_amount=self.position_amount,
            )
        elif signal == "SELL" and self.position_amount > 0:
            amount = min(self.position_amount, self.bot.effective_max_trade_amount())
            record = self.bot.execute_trade(
                mode="dex", token_in=base_token, amount_in=int(amount),
                dry_run=dry_run,
            )
            fill = self._confirmed_fill(record, expected_token_out=quote_token)
            if fill is None:
                return self._halt_unconfirmed(result, "sell", record)
            amount_out, simulated = fill
            entry = self.position_entry_price or price
            if amount_out is not None and not simulated:
                proceeds = amount_out / (10 ** quote_decimals)
                self.realized_pnl += proceeds - entry * (
                    amount / BASE_UNITS_PER_NUSA
                )
            else:
                self.realized_pnl += (price - entry) * (
                    amount / BASE_UNITS_PER_NUSA
                )
            self.position_amount -= int(amount)
            if self.position_amount == 0:
                self.position_entry_price = None
            result.update(
                action="sell", token_in=base_token, token_out=quote_token,
                amount_in=int(amount),
                amount_out=(int(amount_out) if amount_out is not None else None),
                simulated=simulated, receipt=record,
                position_amount=self.position_amount,
                realized_pnl=self.realized_pnl,
            )

        self._log({"event": "iteration", **result, "ts": int(self.clock())})
        return result

    def run(
        self,
        max_iterations: Optional[int] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> int:
        """Poll until halted, stopped, or max_iterations reached."""
        iterations = 0
        while not self.halted:
            if stop_event is not None and stop_event.is_set():
                break
            if max_iterations is not None and iterations >= max_iterations:
                break
            try:
                self.run_once()
            except LiveTradeHalted as exc:
                self._halt(str(exc))
            except Exception as exc:  # keep loop alive on transient RPC errors
                self._log(
                    {"event": "iteration_error", "error": str(exc),
                     "ts": int(self.clock())}
                )
            iterations += 1
            if self.halted:
                break
            if max_iterations is not None and iterations >= max_iterations:
                break
            if stop_event is not None:
                stop_event.wait(self.interval_secs)
            else:
                self.sleeper(self.interval_secs)
        return iterations


nusa_client = NusaClient()
bot = AITradingBot(nusa_client)
trading_loop = TradingLoop(bot)

if FastAPI is not None:
    app = FastAPI(title="ZRAX AI Trading", version="0.3.0")
    app.add_middleware(StrictJSONMiddleware, max_bytes=MAX_BODY_BYTES)
    app.add_middleware(ApiKeyAuthMiddleware, api_key_env="L3_API_KEY")
    app.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_BODY_BYTES)

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "healthy",
            "service": "nusa-l3-trading",
            "dry_run": nusa_client.dry_run,
            "loop_halted": trading_loop.halted,
            "loop_live_enabled": trading_loop.live_enabled,
            "position_amount": trading_loop.position_amount,
        }

    @app.get("/market")
    def market(
        pool_id: Optional[str] = None,
        rollup_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        try:
            return bot.fetch_market_snapshot(pool_id=pool_id, rollup_id=rollup_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/performance")
    def performance() -> Dict[str, Any]:
        return bot.get_performance()

    @app.post("/analyze")
    def analyze(payload: AnalyzeRequest) -> Dict[str, Any]:
        if payload.prices is None:
            with bot._lock:
                prices = list(bot.price_history)
        else:
            prices = [float(p) for p in payload.prices]
        return bot.analyze_market(prices)

    @app.post("/trade")
    def trade(payload: TradeRequest) -> Dict[str, Any]:
        data_bytes = validate_hex_data(payload.data)
        try:
            return bot.execute_trade(
                mode=payload.mode,
                pool_id=payload.pool_id,
                rollup_id=payload.rollup_id,
                token_in=payload.token_in,
                amount_in=payload.amount_in,
                to_address=payload.to_address,
                data=data_bytes,
                min_amount_out=payload.min_amount_out,
                dry_run=payload.dry_run,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
else:  # pragma: no cover
    app = None


if __name__ == "__main__":
    # TRADING_BOT_MODE: api (default, HTTP only), loop (polling only),
    # both (loop thread + HTTP). The loop itself is dry-run unless
    # TRADING_LIVE_ENABLED=true and the client is live (see TradingLoop).
    mode = os.getenv("TRADING_BOT_MODE", "api").strip().lower()
    if mode not in ("api", "loop", "both"):
        raise RuntimeError(f"invalid TRADING_BOT_MODE {mode!r}; expected api|loop|both")
    if mode in ("loop", "both") or _env_bool("TRADING_LOOP_ENABLED", False):
        if mode == "loop":
            trading_loop.run()
        else:
            threading.Thread(
                target=trading_loop.run, name="trading-loop", daemon=True
            ).start()
    if mode in ("api", "both"):
        if uvicorn is None or app is None:
            raise RuntimeError("fastapi and uvicorn are required to run the HTTP server")
        port = int(os.getenv("NUSA_AI_PORT", "8000"))
        uvicorn.run(app, host="0.0.0.0", port=port)
