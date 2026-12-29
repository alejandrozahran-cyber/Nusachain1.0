"""Shared security primitives, strict payload validation, and ASGI middlewares for L3 AI services."""

from __future__ import annotations

import hmac
from email.message import Message
import json
import math
import os
import re
import urllib.parse
from typing import Any, Awaitable, Callable, Dict, FrozenSet, List, Optional, Tuple

try:
    from pydantic import BaseModel, ConfigDict, field_validator  # type: ignore
    _HAS_PYDANTIC = True
except ImportError:  # pragma: no cover - minimal host fallback
    BaseModel = object  # type: ignore
    ConfigDict = None  # type: ignore
    field_validator = None  # type: ignore
    _HAS_PYDANTIC = False


MAX_BODY_BYTES: int = 256 * 1024  # 256 KiB
MAX_JSON_DEPTH: int = 64  # current endpoint schemas need only shallow objects/arrays
MAX_DATA_HEX_BYTES: int = 32 * 1024  # 32 KiB decoded (64 KiB hex chars)
MAX_CONTRACT_CODE_CHARS: int = 128 * 1024
PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]*$")


def sanitize_path_segment(value: str, label: str = "param") -> str:
    """Validate and URL-encode a single path parameter (`^[A-Za-z0-9._-]{1,64}$`)."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if value in (".", "..") or ".." in value:
        raise ValueError(f"{label} contains forbidden traversal sequence")
    if not PATH_SEGMENT_RE.fullmatch(value):
        raise ValueError(
            f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$, got invalid value"
        )
    return urllib.parse.quote(value, safe="")


def parse_allowed_recipients(raw: Optional[str] = None) -> FrozenSet[str]:
    """Parse `ALLOWED_RECIPIENTS` CSV into a trimmed frozenset."""
    source = os.getenv("ALLOWED_RECIPIENTS", "") if raw is None else raw
    items = [part.strip() for part in source.split(",") if part.strip()]
    return frozenset(items)


def validate_hex_data(value: Any, max_bytes: int = MAX_DATA_HEX_BYTES) -> bytes:
    """Strictly parse optional bounded hex string; reject integers, lists, or non-strings."""
    if value is None:
        return b""
    if not isinstance(value, str):
        raise ValueError("data must be a hex string (non-string types such as int are rejected)")
    cleaned = value.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) > max_bytes * 2:
        raise ValueError(f"data exceeds maximum length ({max_bytes} bytes)")
    if len(cleaned) % 2 != 0:
        raise ValueError("data hex string must have an even number of digits")
    if not HEX_CHARS_RE.match(cleaned):
        raise ValueError("data must be valid hex")
    return bytes.fromhex(cleaned)


def _extract_header(headers: Any, target: str) -> str:
    target_lower = target.lower()
    if isinstance(headers, dict):
        for k, v in headers.items():
            ks = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
            if ks.lower() == target_lower:
                return (
                    v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
                ).strip()
        return ""
    for k, v in headers:
        ks = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
        if ks.lower() == target_lower:
            return (
                v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
            ).strip()
    return ""


def verify_api_key(headers: Any, expected_key: Optional[str]) -> bool:
    """Fail-closed constant-time API key / Bearer verification (`hmac.compare_digest`)."""
    expected = (expected_key or "").strip()
    if not expected:
        return False

    auth_hdr = _extract_header(headers, "authorization")
    api_key_hdr = _extract_header(headers, "x-api-key")

    provided = ""
    if auth_hdr:
        parts = auth_hdr.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            provided = parts[1].strip()
    elif api_key_hdr:
        provided = api_key_hdr

    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


async def _send_json_error(
    send: Callable[[Dict[str, Any]], Awaitable[None]],
    status: int,
    detail: str,
) -> None:
    body = json.dumps({"error": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class ApiKeyAuthMiddleware:
    """Pure ASGI middleware requiring Bearer or X-API-Key auth on all non-/health routes."""

    def __init__(
        self,
        app: Any,
        api_key: Optional[str] = None,
        api_key_env: str = "L3_API_KEY",
    ) -> None:
        self.app = app
        self.explicit_api_key = api_key
        self.api_key_env = api_key_env

    def _expected_key(self) -> str:
        if self.explicit_api_key is not None:
            return self.explicit_api_key.strip()
        return os.getenv(self.api_key_env, "").strip()

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") == "/health" and scope.get("method", "GET").upper() == "GET":
            await self.app(scope, receive, send)
            return
        if not verify_api_key(scope.get("headers") or [], self._expected_key()):
            await _send_json_error(send, 401, "unauthorized: missing or invalid API key")
            return
        await self.app(scope, receive, send)


class _BodyTooLarge(Exception):
    pass


class MaxBodySizeMiddleware:
    """Pure ASGI middleware enforcing a strict max HTTP body size (default 256 KiB -> 413)."""

    def __init__(self, app: Any, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        cl_raw = _extract_header(scope.get("headers") or [], "content-length")
        if cl_raw:
            try:
                content_length = int(cl_raw)
            except ValueError:
                await _send_json_error(send, 400, "invalid content-length header")
                return
            if content_length < 0:
                await _send_json_error(send, 400, "invalid content-length header")
                return
            if content_length > self.max_bytes:
                await _send_json_error(
                    send,
                    413,
                    f"payload too large (max {self.max_bytes} bytes)",
                )
                return

        total_read = 0
        response_started = False

        async def tracked_send(message: Dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        async def limited_receive() -> Dict[str, Any]:
            nonlocal total_read
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body") or b""
                total_read += len(chunk)
                if total_read > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, tracked_send)
        except _BodyTooLarge:
            if not response_started:
                await _send_json_error(
                    send,
                    413,
                    f"payload too large (max {self.max_bytes} bytes)",
                )


class _AmbiguousJSON(ValueError):
    pass


def _strict_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _AmbiguousJSON("duplicate JSON member")
        result[key] = value
    return result


def _reject_nonfinite_constant(_value: str) -> Any:
    raise _AmbiguousJSON("non-finite JSON constant")


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise _AmbiguousJSON("non-finite JSON number")
    return number


def validate_json_strings(value: Any) -> None:
    # Decoding UTF-8 alone does not reject escaped lone surrogate code
    # points. Reject these before schema validation or error serialization.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            item.encode("utf-8")
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def bound_json_depth(raw: bytes, max_depth: int = MAX_JSON_DEPTH) -> None:
    # Scan structural ASCII bytes before decoding/parsing. String content
    # (including escaped quotes/backslashes) is ignored. The JSON parser
    # remains responsible for actual nesting/syntax correctness.
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # quote
                in_string = False
        elif byte == 34:
            in_string = True
        elif byte in (91, 123):  # [ {
            depth += 1
            if depth > max_depth:
                raise _AmbiguousJSON("JSON nesting exceeds limit")
        elif byte in (93, 125):  # ] }
            depth -= 1
            if depth < 0:
                raise _AmbiguousJSON("invalid JSON nesting")


class StrictJSONMiddleware:
    """Reject ambiguous JSON before the protected endpoint sees a request.

    Placed inside authentication and streaming body-limit middleware. Buffer
    one bounded JSON body only, validate it, then replay the exact original
    bytes to FastAPI (including its normal schema validation). Empty bodies
    remain permitted for optional-body routes.
    """

    def __init__(self, app: Any, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method", "").upper() != "POST":
            await self.app(scope, receive, send)
            return
        content_type = Message()
        content_type["content-type"] = _extract_header(scope.get("headers") or [], "content-type")
        if (content_type.get_content_maintype() != "application"
                or not (content_type.get_content_subtype() == "json"
                        or content_type.get_content_subtype().endswith("+json"))):
            await self.app(scope, receive, send)
            return

        body = bytearray()
        while True:
            event = await receive()
            if event.get("type") == "http.disconnect":
                return
            if event.get("type") != "http.request":
                return
            chunk = event.get("body") or b""
            if len(chunk) > self.max_bytes - len(body):
                await _send_json_error(send, 413, f"payload too large (max {self.max_bytes} bytes)")
                return
            body.extend(chunk)
            if not event.get("more_body", False):
                break

        raw = bytes(body)
        del body
        if raw:
            try:
                bound_json_depth(raw)
                parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object,
                                    parse_constant=_reject_nonfinite_constant,
                                    parse_float=_finite_json_float)
                validate_json_strings(parsed)
                del parsed
            except (ValueError, RecursionError):
                await _send_json_error(send, 400, "invalid or ambiguous JSON")
                return

        delivered = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": raw, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


def _validate_positive_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return val


if _HAS_PYDANTIC:
    class AnalyzeRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        prices: Optional[List[float]] = None

        @field_validator("prices")
        @classmethod
        def _check_prices(cls, v: Optional[List[float]]) -> Optional[List[float]]:
            if v is not None:
                if len(v) > 2000:
                    raise ValueError("prices exceeds maximum length (2000)")
                if any(not math.isfinite(p) for p in v):
                    raise ValueError("prices must contain finite numbers only")
            return v

    class TradeRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        mode: str = "dex"
        pool_id: Optional[str] = None
        rollup_id: Optional[str] = None
        token_in: str = "ZRAX"
        amount_in: int
        to_address: Optional[str] = None
        data: Optional[str] = None
        min_amount_out: Optional[int] = None
        dry_run: Optional[bool] = None

        @field_validator("mode")
        @classmethod
        def _check_mode(cls, v: str) -> str:
            if v not in ("dex", "rollup"):
                raise ValueError("mode must be 'dex' or 'rollup'")
            return v

        @field_validator("pool_id", "rollup_id")
        @classmethod
        def _check_opt_id(cls, v: Optional[str]) -> Optional[str]:
            if v is not None:
                sanitize_path_segment(v, "identifier")
            return v

        @field_validator("token_in")
        @classmethod
        def _check_token(cls, v: str) -> str:
            sanitize_path_segment(v, "token_in")
            return v

        @field_validator("amount_in")
        @classmethod
        def _check_amount(cls, v: int) -> int:
            return _validate_positive_int(v, "amount_in")

        @field_validator("min_amount_out")
        @classmethod
        def _check_min_out(cls, v: Optional[int]) -> Optional[int]:
            if v is not None and v <= 1:
                raise ValueError("min_amount_out must be > 1")
            return v

        @field_validator("data")
        @classmethod
        def _check_data(cls, v: Optional[str]) -> Optional[str]:
            validate_hex_data(v)
            return v

    class AuditRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        contract_code: str = ""
        address: str = "unknown"
        data: Optional[str] = None

        @field_validator("contract_code")
        @classmethod
        def _check_code(cls, v: str) -> str:
            if len(v) > MAX_CONTRACT_CODE_CHARS:
                raise ValueError("contract_code exceeds max allowed size")
            return v

        @field_validator("address")
        @classmethod
        def _check_addr(cls, v: str) -> str:
            if len(v) > 128:
                raise ValueError("address exceeds max allowed length")
            return v

        @field_validator("data")
        @classmethod
        def _check_data(cls, v: Optional[str]) -> Optional[str]:
            validate_hex_data(v)
            return v

    class ScanRequest(BaseModel):
        model_config = ConfigDict(extra="forbid", strict=True)
        dry_run: Optional[bool] = None
        rollup_ids: Optional[List[str]] = None

        @field_validator("rollup_ids")
        @classmethod
        def _check_rollups(cls, v: Optional[List[str]]) -> Optional[List[str]]:
            if v is not None:
                if not 1 <= len(v) <= 100:
                    raise ValueError("rollup_ids must contain 1..100 IDs or be omitted")
                for item in v:
                    sanitize_path_segment(item, "rollup_id")
            return v

else:  # pragma: no cover - host fallback without third-party pydantic
    class _StrictBase:
        _ALLOWED_FIELDS: Tuple[str, ...] = ()

        @classmethod
        def model_validate(cls, data: Dict[str, Any]) -> Any:
            if not isinstance(data, dict):
                raise ValueError("request body must be a JSON object")
            extra = set(data.keys()) - set(cls._ALLOWED_FIELDS)
            if extra:
                raise ValueError(f"unexpected fields: {sorted(extra)}")
            return cls(**data)

    class AnalyzeRequest(_StrictBase):
        _ALLOWED_FIELDS = ("prices",)

        def __init__(self, prices: Optional[Any] = None) -> None:
            if prices is not None:
                if not isinstance(prices, list) or len(prices) > 2000:
                    raise ValueError("prices must be a list of <= 2000 numbers")
                out: List[float] = []
                for p in prices:
                    if isinstance(p, bool) or not isinstance(p, (int, float)):
                        raise ValueError("prices entries must be numbers")
                    out.append(float(p))
                self.prices: Optional[List[float]] = out
            else:
                self.prices = None

    class TradeRequest(_StrictBase):
        _ALLOWED_FIELDS = (
            "mode",
            "pool_id",
            "rollup_id",
            "token_in",
            "amount_in",
            "to_address",
            "data",
            "min_amount_out",
            "dry_run",
        )

        def __init__(
            self,
            mode: Any = "dex",
            pool_id: Any = None,
            rollup_id: Any = None,
            token_in: Any = "ZRAX",
            amount_in: Any = 0,
            to_address: Any = None,
            data: Any = None,
            min_amount_out: Any = None,
            dry_run: Any = None,
        ) -> None:
            if not isinstance(mode, str) or mode not in ("dex", "rollup"):
                raise ValueError("mode must be 'dex' or 'rollup'")
            if pool_id is not None:
                sanitize_path_segment(pool_id, "pool_id")
            if rollup_id is not None:
                sanitize_path_segment(rollup_id, "rollup_id")
            sanitize_path_segment(token_in, "token_in")
            _validate_positive_int(amount_in, "amount_in")
            if min_amount_out is not None:
                if isinstance(min_amount_out, bool) or not isinstance(min_amount_out, int) or min_amount_out <= 1:
                    raise ValueError("min_amount_out must be an int > 1")
            if to_address is not None and not isinstance(to_address, str):
                raise ValueError("to_address must be a string")
            if dry_run is not None and not isinstance(dry_run, bool):
                raise ValueError("dry_run must be a boolean")
            validate_hex_data(data)
            self.mode = mode
            self.pool_id = pool_id
            self.rollup_id = rollup_id
            self.token_in = token_in
            self.amount_in = amount_in
            self.to_address = to_address
            self.data = data
            self.min_amount_out = min_amount_out
            self.dry_run = dry_run

    class AuditRequest(_StrictBase):
        _ALLOWED_FIELDS = ("contract_code", "address", "data")

        def __init__(
            self,
            contract_code: Any = "",
            address: Any = "unknown",
            data: Any = None,
        ) -> None:
            if not isinstance(contract_code, str) or len(contract_code) > MAX_CONTRACT_CODE_CHARS:
                raise ValueError("contract_code must be a bounded string")
            if not isinstance(address, str) or len(address) > 128:
                raise ValueError("address must be a bounded string")
            validate_hex_data(data)
            self.contract_code = contract_code
            self.address = address
            self.data = data

    class ScanRequest(_StrictBase):
        _ALLOWED_FIELDS = ("dry_run", "rollup_ids")

        def __init__(
            self,
            dry_run: Any = None,
            rollup_ids: Any = None,
        ) -> None:
            if dry_run is not None and not isinstance(dry_run, bool):
                raise ValueError("dry_run must be a boolean")
            if rollup_ids is not None:
                if not isinstance(rollup_ids, list) or not 1 <= len(rollup_ids) <= 100:
                    raise ValueError("rollup_ids must contain 1..100 IDs or be omitted")
                for item in rollup_ids:
                    sanitize_path_segment(item, "rollup_id")
            self.dry_run = dry_run
            self.rollup_ids = rollup_ids

